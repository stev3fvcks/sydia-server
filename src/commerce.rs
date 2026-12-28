//! Paid packages, accounts, orders, entitlements, signed receipts and the
//! in-house push service.
//!
//! State lives in `<data_dir>/.sydia/commerce/state.json` (mode 0600) behind a
//! process-wide mutex and is written atomically after every mutation. The
//! receipt signing key is Ed25519 and lives next to it in `receipt.key`
//! (mode 0600, generated on first start).
//!
//! Security model (see also `SECURITY.md` and `README.md`):
//! * pricing is server-side only — a `.deb` control file can never set or
//!   change a price;
//! * paid packages are excluded from the public `Packages*` indexes and their
//!   pool files are not publicly downloadable (see `store.rs` / `apt.rs`);
//! * downloads of paid archives require an account bearer token with a matching
//!   entitlement;
//! * payment webhooks must carry a valid HMAC-SHA256 signature and the exact
//!   order amount; marking an order paid is idempotent;
//! * entitlements carry an Ed25519-signed receipt that clients can verify
//!   offline with the public key from `GET /store/v1/meta`;
//! * account and device tokens are stored as SHA-256 digests and compared in
//!   constant time.

use crate::config::{CommerceConfig, DEFAULT_CURRENCY};
use crate::deb;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

pub const MAX_PRICE_CENTS: u64 = 100_000_000;
pub const MAX_PUSH_MESSAGES: usize = 500;
pub const MAX_DEVICE_TOPICS: usize = 64;
pub const MAX_PUSH_TITLE: usize = 120;
pub const MAX_PUSH_BODY: usize = 1000;
pub const MAX_PUSH_DATA_BYTES: usize = 4096;

/// Failure modes of the commerce / push layer. All messages are static.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommerceError {
    Disabled,
    Unauthorized,
    NotFound,
    AlreadyOwned,
    AmountMismatch,
    Invalid(&'static str),
    Io(String),
}

impl std::fmt::Display for CommerceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommerceError::Disabled => f.write_str("commerce is disabled"),
            CommerceError::Unauthorized => f.write_str("invalid credentials"),
            CommerceError::NotFound => f.write_str("not found"),
            CommerceError::AlreadyOwned => f.write_str("already owned"),
            CommerceError::AmountMismatch => f.write_str("amount mismatch"),
            CommerceError::Invalid(m) => f.write_str(m),
            CommerceError::Io(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for CommerceError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub token_sha256: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Product {
    pub repo: String,
    pub name: String,
    pub price_cents: u64,
    pub currency: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    Pending,
    Paid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Order {
    pub id: String,
    pub account_id: String,
    pub repo: String,
    pub product: String,
    pub amount_cents: u64,
    pub currency: String,
    pub status: OrderStatus,
    pub created_at: DateTime<Utc>,
    pub paid_at: Option<DateTime<Utc>>,
    pub provider_txn_id: Option<String>,
    #[serde(default)]
    pub simulated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptPayload {
    pub v: u8,
    pub account_id: String,
    pub repo: String,
    pub product: String,
    pub order_id: String,
    pub issued_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    pub payload: ReceiptPayload,
    /// Base64 (standard) Ed25519 signature over `serde_json::to_vec(&payload)`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entitlement {
    pub account_id: String,
    pub repo: String,
    pub product: String,
    pub order_id: String,
    pub acquired_at: DateTime<Utc>,
    pub receipt: Receipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushDevice {
    pub device_id: String,
    pub token_sha256: String,
    pub name: Option<String>,
    pub topics: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushMessage {
    pub seq: u64,
    pub repo: String,
    /// `None` means broadcast to every device; otherwise devices subscribed to
    /// this exact topic (or to `*`) receive it.
    pub topic: Option<String>,
    pub title: String,
    pub body: String,
    pub data: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct AccountCredentials {
    pub account_id: String,
    pub account_token: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceCredentials {
    pub device_id: String,
    pub push_token: String,
    pub topics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
    accounts: BTreeMap<String, Account>,
    orders: BTreeMap<String, Order>,
    entitlements: Vec<Entitlement>,
    products: BTreeMap<String, BTreeMap<String, Product>>,
    devices: BTreeMap<String, PushDevice>,
    messages: VecDeque<PushMessage>,
    next_seq: u64,
}

pub struct Commerce {
    enabled: bool,
    currency: String,
    allow_simulated: bool,
    webhook_secret: Option<String>,
    state_path: PathBuf,
    state: Mutex<State>,
    signing_key: SigningKey,
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let mut rng = OsRng;
    rng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn ensure_private_dir(dir: &Path) -> Result<(), CommerceError> {
    fs::create_dir_all(dir).map_err(|e| CommerceError::Io(e.to_string()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| CommerceError::Io(e.to_string()))?;
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), CommerceError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| CommerceError::Io(e.to_string()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| CommerceError::Io(e.to_string()))?;
    fs::rename(&tmp, path).map_err(|e| CommerceError::Io(e.to_string()))?;
    Ok(())
}

fn validate_topics(topics: &[String]) -> Result<Vec<String>, CommerceError> {
    if topics.len() > MAX_DEVICE_TOPICS {
        return Err(CommerceError::Invalid("too many topics"));
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for topic in topics {
        if !crate::config::is_valid_topic(topic) || topic.ends_with(".*") {
            return Err(CommerceError::Invalid("invalid push topic"));
        }
        if seen.insert(topic.as_str()) {
            out.push(topic.clone());
        }
    }
    Ok(out)
}

fn validate_push_text(what: &'static str, value: &str, max: usize) -> Result<(), CommerceError> {
    if value.trim().is_empty() || value.len() > max {
        return Err(CommerceError::Invalid(what));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(CommerceError::Invalid(what));
    }
    Ok(())
}

impl Commerce {
    /// Open (or create) the commerce state. With commerce disabled this returns
    /// an in-memory instance whose methods answer [`CommerceError::Disabled`].
    pub fn open(data_dir: &Path, config: &CommerceConfig) -> Result<Self, CommerceError> {
        if !config.enabled {
            let mut bytes = [0u8; 32];
            OsRng.fill_bytes(&mut bytes);
            return Ok(Commerce {
                enabled: false,
                currency: DEFAULT_CURRENCY.to_string(),
                allow_simulated: false,
                webhook_secret: None,
                state_path: PathBuf::new(),
                state: Mutex::new(State::default()),
                signing_key: SigningKey::from_bytes(&bytes),
            });
        }

        let dir = data_dir.join(".sydia").join("commerce");
        ensure_private_dir(&dir)?;
        let key_path = dir.join("receipt.key");
        let signing_key = if key_path.is_file() {
            let text =
                fs::read_to_string(&key_path).map_err(|e| CommerceError::Io(e.to_string()))?;
            let bytes = hex::decode(text.trim())
                .map_err(|_| CommerceError::Io("bad receipt key".into()))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| CommerceError::Io("bad receipt key".into()))?;
            SigningKey::from_bytes(&arr)
        } else {
            let mut bytes = [0u8; 32];
            OsRng.fill_bytes(&mut bytes);
            let key = SigningKey::from_bytes(&bytes);
            write_private_file(&key_path, hex::encode(bytes).as_bytes())?;
            key
        };

        let webhook_secret = match &config.payment_webhook_secret {
            Some(secret) => Some(secret.clone()),
            None => match &config.payment_webhook_secret_file {
                Some(path) => {
                    let text = fs::read_to_string(path).map_err(|e| {
                        CommerceError::Io(format!("payment webhook secret file: {e}"))
                    })?;
                    let secret = text.trim().to_string();
                    if secret.len() < 32 {
                        return Err(CommerceError::Io(
                            "payment webhook secret file must contain at least 32 characters"
                                .into(),
                        ));
                    }
                    Some(secret)
                }
                None if config.allow_simulated_payments => None,
                None => {
                    return Err(CommerceError::Io(
                        "no payment webhook secret configured".into(),
                    ))
                }
            },
        };

        let state_path = dir.join("state.json");
        let state: State = if state_path.is_file() {
            let data = fs::read(&state_path).map_err(|e| CommerceError::Io(e.to_string()))?;
            serde_json::from_slice(&data)
                .map_err(|_| CommerceError::Io("corrupt commerce state".into()))?
        } else {
            State::default()
        };

        Ok(Commerce {
            enabled: true,
            currency: config.currency.clone(),
            allow_simulated: config.allow_simulated_payments,
            webhook_secret,
            state_path,
            state: Mutex::new(state),
            signing_key,
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn currency(&self) -> &str {
        &self.currency
    }

    pub fn allow_simulated_payments(&self) -> bool {
        self.allow_simulated
    }

    pub fn verifying_key_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD
            .encode(self.signing_key.verifying_key().to_bytes())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn save(&self, state: &State) -> Result<(), CommerceError> {
        let data = serde_json::to_vec(state).map_err(|e| CommerceError::Io(e.to_string()))?;
        write_private_file(&self.state_path, &data)
    }

    fn require_enabled(&self) -> Result<(), CommerceError> {
        if self.enabled {
            Ok(())
        } else {
            Err(CommerceError::Disabled)
        }
    }

    // MARK: - Accounts

    pub fn create_account(&self) -> Result<AccountCredentials, CommerceError> {
        self.require_enabled()?;
        let token = random_hex(32);
        let account = Account {
            id: format!("acc_{}", random_hex(12)),
            token_sha256: hash_token(&token),
            created_at: Utc::now(),
        };
        let mut state = self.lock();
        state.accounts.insert(account.id.clone(), account.clone());
        self.save(&state)?;
        Ok(AccountCredentials {
            account_id: account.id,
            account_token: token,
        })
    }

    /// Resolve an account bearer token to its account id (constant-time scan).
    pub fn authenticate_account(&self, token: &str) -> Result<String, CommerceError> {
        self.require_enabled()?;
        if token.is_empty() || token.len() > 256 {
            return Err(CommerceError::Unauthorized);
        }
        let digest = hash_token(token);
        let state = self.lock();
        for account in state.accounts.values() {
            if ct_eq_str(&account.token_sha256, &digest) {
                return Ok(account.id.clone());
            }
        }
        Err(CommerceError::Unauthorized)
    }

    pub fn account_exists(&self, account_id: &str) -> bool {
        self.lock().accounts.contains_key(account_id)
    }

    // MARK: - Products / pricing

    pub fn set_product(
        &self,
        repo: &str,
        name: &str,
        price_cents: u64,
    ) -> Result<Product, CommerceError> {
        self.require_enabled()?;
        if !deb::is_valid_package_name(name) {
            return Err(CommerceError::Invalid("invalid package name"));
        }
        if price_cents == 0 || price_cents > MAX_PRICE_CENTS {
            return Err(CommerceError::Invalid("price_cents out of range"));
        }
        let mut state = self.lock();
        let created_at = state
            .products
            .get(repo)
            .and_then(|m| m.get(name))
            .map(|p| p.created_at)
            .unwrap_or_else(Utc::now);
        let product = Product {
            repo: repo.to_string(),
            name: name.to_string(),
            price_cents,
            currency: self.currency.clone(),
            created_at,
        };
        state
            .products
            .entry(repo.to_string())
            .or_default()
            .insert(name.to_string(), product.clone());
        self.save(&state)?;
        Ok(product)
    }

    pub fn remove_product(&self, repo: &str, name: &str) -> Result<bool, CommerceError> {
        self.require_enabled()?;
        let mut state = self.lock();
        let removed = state
            .products
            .get_mut(repo)
            .map(|m| m.remove(name).is_some())
            .unwrap_or(false);
        if removed {
            self.save(&state)?;
        }
        Ok(removed)
    }

    pub fn product(&self, repo: &str, name: &str) -> Option<Product> {
        if !self.enabled {
            return None;
        }
        self.lock()
            .products
            .get(repo)
            .and_then(|m| m.get(name))
            .cloned()
    }

    pub fn is_paid(&self, repo: &str, name: &str) -> bool {
        self.product(repo, name).is_some()
    }

    pub fn list_products(&self, repo: &str) -> Vec<Product> {
        if !self.enabled {
            return Vec::new();
        }
        self.lock()
            .products
            .get(repo)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    // MARK: - Orders & entitlements

    pub fn create_order(
        &self,
        account_id: &str,
        repo: &str,
        product_name: &str,
    ) -> Result<Order, CommerceError> {
        self.require_enabled()?;
        let mut state = self.lock();
        if !state.accounts.contains_key(account_id) {
            return Err(CommerceError::Unauthorized);
        }
        let product = state
            .products
            .get(repo)
            .and_then(|m| m.get(product_name))
            .cloned()
            .ok_or(CommerceError::NotFound)?;
        if state
            .entitlements
            .iter()
            .any(|e| e.account_id == account_id && e.repo == repo && e.product == product_name)
        {
            return Err(CommerceError::AlreadyOwned);
        }
        let order = Order {
            id: format!("ord_{}", random_hex(12)),
            account_id: account_id.to_string(),
            repo: repo.to_string(),
            product: product.name.clone(),
            amount_cents: product.price_cents,
            currency: product.currency.clone(),
            status: OrderStatus::Pending,
            created_at: Utc::now(),
            paid_at: None,
            provider_txn_id: None,
            simulated: false,
        };
        state.orders.insert(order.id.clone(), order.clone());
        self.save(&state)?;
        Ok(order)
    }

    pub fn order(&self, account_id: &str, order_id: &str) -> Result<Order, CommerceError> {
        self.require_enabled()?;
        let state = self.lock();
        match state.orders.get(order_id) {
            Some(order) if order.account_id == account_id => Ok(order.clone()),
            _ => Err(CommerceError::NotFound),
        }
    }

    pub fn orders_for_account(&self, account_id: &str) -> Vec<Order> {
        if !self.enabled {
            return Vec::new();
        }
        let state = self.lock();
        state
            .orders
            .values()
            .filter(|o| o.account_id == account_id)
            .cloned()
            .collect()
    }

    pub fn all_orders(&self, repo: Option<&str>) -> Vec<Order> {
        if !self.enabled {
            return Vec::new();
        }
        let state = self.lock();
        state
            .orders
            .values()
            .filter(|o| repo.map(|r| o.repo == r).unwrap_or(true))
            .cloned()
            .collect()
    }

    /// Mark an order paid and issue the entitlement + signed receipt.
    ///
    /// Idempotent: paying a paid order returns the existing entitlement.
    /// `amount_cents` must equal the order amount exactly.
    pub fn mark_paid(
        &self,
        order_id: &str,
        provider_txn_id: Option<String>,
        amount_cents: Option<u64>,
        simulated: bool,
    ) -> Result<(Order, Entitlement), CommerceError> {
        self.require_enabled()?;
        let mut state = self.lock();
        let order = state
            .orders
            .get(order_id)
            .cloned()
            .ok_or(CommerceError::NotFound)?;
        if order.status == OrderStatus::Paid {
            if let Some(existing) = state
                .entitlements
                .iter()
                .find(|e| e.order_id == order_id)
                .cloned()
            {
                return Ok((order, existing));
            }
        }
        if amount_cents != Some(order.amount_cents) {
            return Err(CommerceError::AmountMismatch);
        }
        let now = Utc::now();
        let paid_order = Order {
            status: OrderStatus::Paid,
            paid_at: Some(now),
            provider_txn_id: provider_txn_id.map(|t| t.chars().take(200).collect()),
            simulated: simulated || order.simulated,
            ..order.clone()
        };
        state
            .orders
            .insert(paid_order.id.clone(), paid_order.clone());

        let entitlement = if let Some(existing) = state
            .entitlements
            .iter()
            .find(|e| e.order_id == order_id)
            .cloned()
        {
            existing
        } else {
            let payload = ReceiptPayload {
                v: 1,
                account_id: order.account_id.clone(),
                repo: order.repo.clone(),
                product: order.product.clone(),
                order_id: order.id.clone(),
                issued_at: now.to_rfc3339(),
            };
            let bytes =
                serde_json::to_vec(&payload).map_err(|e| CommerceError::Io(e.to_string()))?;
            let signature: Signature = self.signing_key.sign(&bytes);
            let entitlement = Entitlement {
                account_id: order.account_id.clone(),
                repo: order.repo.clone(),
                product: order.product.clone(),
                order_id: order.id.clone(),
                acquired_at: now,
                receipt: Receipt {
                    payload,
                    signature: base64::engine::general_purpose::STANDARD
                        .encode(signature.to_bytes()),
                },
            };
            state.entitlements.push(entitlement.clone());
            entitlement
        };
        self.save(&state)?;
        Ok((paid_order, entitlement))
    }

    pub fn entitlements(&self, account_id: &str) -> Vec<Entitlement> {
        if !self.enabled {
            return Vec::new();
        }
        self.lock()
            .entitlements
            .iter()
            .filter(|e| e.account_id == account_id)
            .cloned()
            .collect()
    }

    pub fn has_entitlement(&self, account_id: &str, repo: &str, product: &str) -> bool {
        if !self.enabled {
            return false;
        }
        self.lock()
            .entitlements
            .iter()
            .any(|e| e.account_id == account_id && e.repo == repo && e.product == product)
    }

    /// Verify a receipt signature with this server's public key (used in tests
    /// and by `sydia-server-mcp` style tooling).
    pub fn verify_receipt(receipt: &Receipt, verifying_key_b64: &str) -> bool {
        let Ok(key_bytes) = base64::engine::general_purpose::STANDARD.decode(verifying_key_b64)
        else {
            return false;
        };
        let Ok(key_arr) = <[u8; 32]>::try_from(key_bytes) else {
            return false;
        };
        let Ok(key) = VerifyingKey::from_bytes(&key_arr) else {
            return false;
        };
        let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(&receipt.signature)
        else {
            return false;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_arr);
        let Ok(payload) = serde_json::to_vec(&receipt.payload) else {
            return false;
        };
        key.verify_strict(&payload, &signature).is_ok()
    }

    /// Constant-time check of a payment webhook signature
    /// (`hex(HMAC-SHA256(secret, body))`).
    pub fn verify_webhook_signature(&self, body: &[u8], presented_hex: &str) -> bool {
        let Some(secret) = &self.webhook_secret else {
            return false;
        };
        let expected = hex::encode(hmac_sha256(secret.as_bytes(), body));
        ct_eq_str(&expected, &presented_hex.trim().to_ascii_lowercase())
    }

    pub fn webhook_configured(&self) -> bool {
        self.webhook_secret.is_some()
    }

    // MARK: - Push devices & messages

    pub fn register_device(
        &self,
        name: Option<String>,
        topics: Vec<String>,
    ) -> Result<DeviceCredentials, CommerceError> {
        self.require_enabled()?;
        let topics = validate_topics(&topics)?;
        let name = match name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.len() > 64 || trimmed.chars().any(|c| c.is_control()) {
                    return Err(CommerceError::Invalid("invalid device name"));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };
        let token = random_hex(32);
        let now = Utc::now();
        let device = PushDevice {
            device_id: format!("dev_{}", random_hex(12)),
            token_sha256: hash_token(&token),
            name,
            topics: topics.clone(),
            created_at: now,
            updated_at: now,
        };
        let mut state = self.lock();
        state
            .devices
            .insert(device.device_id.clone(), device.clone());
        self.save(&state)?;
        Ok(DeviceCredentials {
            device_id: device.device_id,
            push_token: token,
            topics,
        })
    }

    pub fn authenticate_device(&self, token: &str) -> Result<String, CommerceError> {
        self.require_enabled()?;
        if token.is_empty() || token.len() > 256 {
            return Err(CommerceError::Unauthorized);
        }
        let digest = hash_token(token);
        let state = self.lock();
        for device in state.devices.values() {
            if ct_eq_str(&device.token_sha256, &digest) {
                return Ok(device.device_id.clone());
            }
        }
        Err(CommerceError::Unauthorized)
    }

    pub fn set_device_topics(
        &self,
        device_id: &str,
        topics: Vec<String>,
    ) -> Result<Vec<String>, CommerceError> {
        self.require_enabled()?;
        let topics = validate_topics(&topics)?;
        let mut state = self.lock();
        let device = state
            .devices
            .get_mut(device_id)
            .ok_or(CommerceError::NotFound)?;
        device.topics = topics.clone();
        device.updated_at = Utc::now();
        self.save(&state)?;
        Ok(topics)
    }

    pub fn remove_device(&self, device_id: &str) -> Result<(), CommerceError> {
        self.require_enabled()?;
        let mut state = self.lock();
        if state.devices.remove(device_id).is_none() {
            return Err(CommerceError::NotFound);
        }
        self.save(&state)?;
        Ok(())
    }

    /// Queue a push notification. `topic: None` (or `Some("*")`) broadcasts to
    /// every device.
    pub fn send_push(
        &self,
        repo: &str,
        topic: Option<String>,
        title: &str,
        body: &str,
        data: Option<serde_json::Value>,
    ) -> Result<PushMessage, CommerceError> {
        self.require_enabled()?;
        validate_push_text("invalid notification title", title, MAX_PUSH_TITLE)?;
        validate_push_text("invalid notification body", body, MAX_PUSH_BODY)?;
        let topic = match topic.as_deref() {
            None | Some("*") => None,
            Some(t) => {
                if !crate::config::is_valid_topic(t) || t.ends_with(".*") {
                    return Err(CommerceError::Invalid("invalid push topic"));
                }
                Some(t.to_string())
            }
        };
        if let Some(value) = &data {
            if !value.is_object() {
                return Err(CommerceError::Invalid("data must be a JSON object"));
            }
            let size = serde_json::to_vec(value)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if size > MAX_PUSH_DATA_BYTES {
                return Err(CommerceError::Invalid("data is too large"));
            }
        }
        let mut state = self.lock();
        let seq = state.next_seq + 1;
        let message = PushMessage {
            seq,
            repo: repo.to_string(),
            topic,
            title: title.to_string(),
            body: body.to_string(),
            data,
            created_at: Utc::now(),
        };
        state.next_seq = seq;
        state.messages.push_back(message.clone());
        while state.messages.len() > MAX_PUSH_MESSAGES {
            state.messages.pop_front();
        }
        self.save(&state)?;
        Ok(message)
    }

    /// Messages visible to a device after `after_seq` (oldest first).
    pub fn messages_for(
        &self,
        device_id: &str,
        after_seq: u64,
    ) -> Result<Vec<PushMessage>, CommerceError> {
        self.require_enabled()?;
        let state = self.lock();
        let device = state
            .devices
            .get(device_id)
            .ok_or(CommerceError::NotFound)?;
        let all = device.topics.iter().any(|t| t == "*");
        let messages = state
            .messages
            .iter()
            .filter(|m| m.seq > after_seq)
            .filter(|m| match &m.topic {
                None => true,
                Some(topic) => all || device.topics.iter().any(|t| t == topic),
            })
            .cloned()
            .collect();
        Ok(messages)
    }

    pub fn device_count(&self) -> usize {
        if !self.enabled {
            return 0;
        }
        self.lock().devices.len()
    }
}

/// HMAC-SHA256 (RFC 2104) using the already-present `sha2` crate.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= key_block[i];
        outer_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Names of the paid packages of a repository, persisted next to the metadata
/// (`<repo>/.sydia/paid.json`) so index generation and public pool serving can
/// exclude them without holding the commerce lock.
pub fn paid_names_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".sydia").join("paid.json")
}

pub fn read_paid_names(repo_root: &Path) -> BTreeSet<String> {
    let path = paid_names_path(repo_root);
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
        .map(|list| {
            list.into_iter()
                .filter(|n| deb::is_valid_package_name(n))
                .collect()
        })
        .unwrap_or_default()
}

pub fn write_paid_names(repo_root: &Path, names: &BTreeSet<String>) -> std::io::Result<()> {
    let path = paid_names_path(repo_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec(&names.iter().cloned().collect::<Vec<_>>())
        .map_err(std::io::Error::other)?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Validate a plugin push request topic against the plugin's allow-list.
pub fn plugin_topic_allowed(allowed: &[String], topic: &str) -> bool {
    for entry in allowed {
        if entry == "*" || entry == topic {
            return true;
        }
        if let Some(prefix) = entry.strip_suffix(".*") {
            if topic == prefix || topic.starts_with(&format!("{prefix}.")) {
                return true;
            }
        }
    }
    false
}
