//! Configuration file model, parsing and fail-closed validation.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 128 * 1024 * 1024;
/// Upper bound for `max_upload_bytes` (uploads are buffered in memory).
pub const MAX_UPLOAD_BYTES_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum config file size we are willing to read.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Default title of the optional repository website at `/`.
pub const DEFAULT_WEBSITE_TITLE: &str = "Sydia Repository";
/// Default currency for paid packages (ISO 4217, uppercase).
pub const DEFAULT_CURRENCY: &str = "USD";
/// Event names a plugin webhook can subscribe to.
pub const PLUGIN_EVENTS: [&str; 2] = ["order.paid", "entitlement.granted"];
/// Default payment provider (`webhook` = generic HMAC webhook adapter).
pub const DEFAULT_PAYMENT_PROVIDER: &str = "webhook";
/// Default maximum devices bound to one account.
pub const DEFAULT_MAX_DEVICES_PER_ACCOUNT: usize = 5;

const MAX_RELEASE_TEXT_LEN: usize = 200;
const MAX_LIST_ITEMS: usize = 64;
const MAX_WEBSITE_URL_LEN: usize = 200;

/// Configuration validation error. Messages never contain secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err(msg: impl Into<String>) -> ConfigError {
    ConfigError(msg.into())
}

/// Repository name: `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn is_valid_repo_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first_ok
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Suite / component / architecture identifier:
/// `^[A-Za-z0-9][A-Za-z0-9._-]*$` (max 64 chars).
///
/// Leading dots are impossible by construction, so values such as `..` can
/// never be produced.
pub fn is_valid_ident(value: &str) -> bool {
    let b = value.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A single-line, printable text field that is copied into `Release`.
fn validate_release_text(what: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(err(format!("{what} must not be empty")));
    }
    if value.len() > MAX_RELEASE_TEXT_LEN {
        return Err(err(format!(
            "{what} must be at most {MAX_RELEASE_TEXT_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(err(format!(
            "{what} must not contain control characters or line breaks"
        )));
    }
    Ok(())
}

fn validate_path_field(what: &str, path: &Path) -> Result<(), ConfigError> {
    let s = path
        .to_str()
        .ok_or_else(|| err(format!("{what} must be valid UTF-8")))?;
    if s.is_empty() || s.contains('\0') {
        return Err(err(format!("{what} must be a non-empty path")));
    }
    Ok(())
}

/// Validate a configured operator URL: HTTPS required, plain HTTP allowed only
/// for loopback hosts, no whitespace/control characters/userinfo.
fn validate_operator_url(what: &str, url: &str) -> Result<(), ConfigError> {
    if url.is_empty() || url.len() > 500 || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(err(format!(
            "{what} must be a single valid URL (max 500 chars)"
        )));
    }
    let (rest, http) = if let Some(r) = url.strip_prefix("https://") {
        (r, false)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, true)
    } else {
        return Err(err(format!(
            "{what} must start with https:// (http:// only on loopback)"
        )));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err(format!("{what} must have a host and no userinfo")));
    }
    if http {
        let host = authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(host == "localhost" || host == "127.0.0.1" || host == "[::1]") {
            return Err(err(format!(
                "{what}: http:// is allowed only for loopback hosts"
            )));
        }
    }
    Ok(())
}

fn validate_commerce(commerce: &CommerceConfig) -> Result<(), ConfigError> {
    let c = &commerce.currency;
    if c.len() != 3 || !c.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(err(
            "commerce.currency must be a 3-letter uppercase ISO 4217 code",
        ));
    }
    if commerce.max_devices_per_account == 0 || commerce.max_devices_per_account > 50 {
        return Err(err(
            "commerce.max_devices_per_account must be between 1 and 50",
        ));
    }
    let provider = commerce.payment_provider.as_str();
    if provider != "webhook" && provider != "stripe" {
        return Err(err(
            "commerce.payment_provider must be \"webhook\" or \"stripe\"",
        ));
    }
    if let Some(secret) = &commerce.payment_webhook_secret {
        validate_secret("commerce.payment_webhook_secret", secret, 32)?;
    }
    if let Some(file) = &commerce.payment_webhook_secret_file {
        validate_path_field("commerce.payment_webhook_secret_file", file)?;
    }
    if let Some(secret) = &commerce.stripe_secret_key {
        validate_secret("commerce.stripe_secret_key", secret, 16)?;
    }
    if let Some(file) = &commerce.stripe_secret_key_file {
        validate_path_field("commerce.stripe_secret_key_file", file)?;
    }
    if let Some(secret) = &commerce.stripe_webhook_secret {
        validate_secret("commerce.stripe_webhook_secret", secret, 16)?;
    }
    if let Some(file) = &commerce.stripe_webhook_secret_file {
        validate_path_field("commerce.stripe_webhook_secret_file", file)?;
    }
    if let Some(url) = &commerce.checkout_success_url {
        validate_operator_url("commerce.checkout_success_url", url)?;
    }
    if let Some(url) = &commerce.checkout_cancel_url {
        validate_operator_url("commerce.checkout_cancel_url", url)?;
    }
    if let Some(base) = &commerce.stripe_api_base {
        validate_operator_url("commerce.stripe_api_base", base)?;
        if base.ends_with('/') {
            return Err(err("commerce.stripe_api_base must not end with '/'"));
        }
    }
    if commerce.enabled {
        match provider {
            "webhook" => {
                let has_webhook_secret = commerce.payment_webhook_secret.is_some()
                    || commerce.payment_webhook_secret_file.is_some();
                if !has_webhook_secret && !commerce.allow_simulated_payments {
                    return Err(err(
                        "commerce.enabled requires payment_webhook_secret or payment_webhook_secret_file (or allow_simulated_payments = true for local development only)",
                    ));
                }
            }
            "stripe" => {
                if commerce.stripe_secret_key.is_none() && commerce.stripe_secret_key_file.is_none()
                {
                    return Err(err(
                        "commerce.payment_provider = \"stripe\" requires stripe_secret_key or stripe_secret_key_file",
                    ));
                }
                if commerce.stripe_webhook_secret.is_none()
                    && commerce.stripe_webhook_secret_file.is_none()
                {
                    return Err(err(
                        "commerce.payment_provider = \"stripe\" requires stripe_webhook_secret or stripe_webhook_secret_file",
                    ));
                }
                if commerce.checkout_success_url.is_none() {
                    return Err(err(
                        "commerce.payment_provider = \"stripe\" requires checkout_success_url",
                    ));
                }
                if commerce.checkout_cancel_url.is_none() {
                    return Err(err(
                        "commerce.payment_provider = \"stripe\" requires checkout_cancel_url",
                    ));
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn validate_secret(what: &str, value: &str, min_len: usize) -> Result<(), ConfigError> {
    if value.len() < min_len {
        return Err(err(format!("{what} must be at least {min_len} characters")));
    }
    if value.len() > 4096 {
        return Err(err(format!("{what} must be at most 4096 characters")));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(err(format!(
            "{what} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

/// Push topic: `*` (everything), or `[A-Za-z0-9][A-Za-z0-9._-]*` up to 128 chars,
/// or a prefix ending in `.*`.
pub fn is_valid_topic(topic: &str) -> bool {
    if topic == "*" {
        return true;
    }
    let core = topic.strip_suffix(".*").unwrap_or(topic);
    let b = core.as_bytes();
    !b.is_empty()
        && core.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn validate_plugins(
    plugins: &[PluginConfig],
    repo_names: &HashSet<&str>,
) -> Result<(), ConfigError> {
    let mut names = HashSet::new();
    for plugin in plugins {
        if !is_valid_repo_name(&plugin.name) {
            return Err(err(format!(
                "invalid plugin name '{}': must match ^[a-z0-9][a-z0-9-]{{0,31}}$",
                plugin.name
            )));
        }
        if !names.insert(plugin.name.as_str()) {
            return Err(err(format!("duplicate plugin name '{}'", plugin.name)));
        }
        if !repo_names.contains(plugin.repo.as_str()) {
            return Err(err(format!(
                "plugin '{}' references unknown repo '{}'",
                plugin.name, plugin.repo
            )));
        }
        if let Some(url) = &plugin.url {
            if url.is_empty()
                || url.len() > 300
                || url.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(err(format!(
                    "plugin '{}': url must be a single valid URL (max 300 chars)",
                    plugin.name
                )));
            }
            let (rest, http) = if let Some(r) = url.strip_prefix("https://") {
                (r, false)
            } else if let Some(r) = url.strip_prefix("http://") {
                (r, true)
            } else {
                return Err(err(format!(
                    "plugin '{}': url must start with https:// (http:// only on loopback)",
                    plugin.name
                )));
            };
            let authority = rest.split('/').next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') {
                return Err(err(format!(
                    "plugin '{}': url must have a host and no userinfo",
                    plugin.name
                )));
            }
            if http {
                let host = authority
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !(host == "localhost" || host == "127.0.0.1" || host == "[::1]") {
                    return Err(err(format!(
                        "plugin '{}': http:// is allowed only for loopback hosts",
                        plugin.name
                    )));
                }
            }
            match &plugin.secret {
                Some(secret) => {
                    validate_secret(&format!("plugin '{}': secret", plugin.name), secret, 16)?
                }
                None => {
                    return Err(err(format!(
                        "plugin '{}': secret is required when url is configured",
                        plugin.name
                    )))
                }
            }
        } else if plugin.secret.is_some() {
            return Err(err(format!(
                "plugin '{}': secret requires url",
                plugin.name
            )));
        }
        for event in &plugin.events {
            if !PLUGIN_EVENTS.contains(&event.as_str()) {
                return Err(err(format!(
                    "plugin '{}': unknown event '{}' (allowed: {})",
                    plugin.name,
                    event,
                    PLUGIN_EVENTS.join(", ")
                )));
            }
        }
        if let Some(token) = &plugin.push_token {
            validate_secret(&format!("plugin '{}': push_token", plugin.name), token, 24)?;
            if plugin.topics.is_empty() {
                return Err(err(format!(
                    "plugin '{}': topics must list at least one allowed push topic when push_token is set",
                    plugin.name
                )));
            }
        }
        for topic in &plugin.topics {
            if !is_valid_topic(topic) {
                return Err(err(format!(
                    "plugin '{}': invalid push topic '{}'",
                    plugin.name, topic
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoConfig {
    pub name: String,
    pub origin: String,
    pub label: String,
    pub description: String,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    pub architectures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigningConfig {
    /// GPG key id / fingerprint passed to `gpg --local-user`.
    pub key_id: String,
}

/// Configuration of the optional repository website served at `/` to web
/// clients (`Accept: text/html`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebsiteConfig {
    /// Off by default: without this, `/` answers with a JSON 404.
    pub enabled: bool,
    pub title: String,
    pub description: Option<String>,
    /// Public origin used in copyable instructions, e.g. `https://repo.sydia.dev`
    /// (no trailing slash). Must be `https://`, or `http://` on a loopback host.
    pub base_url: Option<String>,
}

impl Default for WebsiteConfig {
    fn default() -> Self {
        WebsiteConfig {
            enabled: false,
            title: DEFAULT_WEBSITE_TITLE.to_string(),
            description: None,
            base_url: None,
        }
    }
}

/// Paid packages, accounts, orders, entitlements, signed receipts and the
/// in-house push service. Disabled by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommerceConfig {
    pub enabled: bool,
    /// ISO 4217 currency code used for new products (default `USD`).
    pub currency: String,
    /// `webhook` (generic HMAC adapter) or `stripe` (Stripe Checkout).
    pub payment_provider: String,
    /// HMAC-SHA256 secret for `POST /store/v1/webhooks/payments` (min 32 chars).
    pub payment_webhook_secret: Option<String>,
    /// File containing the payment webhook secret (alternative to the inline value).
    pub payment_webhook_secret_file: Option<PathBuf>,
    /// Stripe secret API key (`sk_live_…` / `sk_test_…`), inline or from a file.
    pub stripe_secret_key: Option<String>,
    pub stripe_secret_key_file: Option<PathBuf>,
    /// Stripe webhook signing secret (`whsec_…`), inline or from a file.
    pub stripe_webhook_secret: Option<String>,
    pub stripe_webhook_secret_file: Option<PathBuf>,
    /// Redirect URLs for Stripe Checkout; `{order_id}` is replaced when present.
    pub checkout_success_url: Option<String>,
    pub checkout_cancel_url: Option<String>,
    /// Stripe API base URL override (default `https://api.stripe.com`; tests only).
    pub stripe_api_base: Option<String>,
    /// Maximum account-bound devices (download authorization), default 5.
    pub max_devices_per_account: usize,
    /// Require a bound device token (`X-Sydia-Device-Token`) for paid downloads.
    pub require_device_for_download: bool,
    /// Local development only: exposes `POST /store/v1/orders/{id}/simulate-pay`.
    /// Never enable this on a public server.
    pub allow_simulated_payments: bool,
}

impl Default for CommerceConfig {
    fn default() -> Self {
        CommerceConfig {
            enabled: false,
            currency: DEFAULT_CURRENCY.to_string(),
            payment_provider: DEFAULT_PAYMENT_PROVIDER.to_string(),
            payment_webhook_secret: None,
            payment_webhook_secret_file: None,
            stripe_secret_key: None,
            stripe_secret_key_file: None,
            stripe_webhook_secret: None,
            stripe_webhook_secret_file: None,
            checkout_success_url: None,
            checkout_cancel_url: None,
            stripe_api_base: None,
            max_devices_per_account: DEFAULT_MAX_DEVICES_PER_ACCOUNT,
            require_device_for_download: true,
            allow_simulated_payments: false,
        }
    }
}

/// A webhook / external-backend plugin. The server POSTs HMAC-signed events to
/// `url`; an optional `push_token` lets the plugin send push notifications
/// through `POST /store/v1/plugins/{name}/push` for the allowed `topics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PluginConfig {
    pub name: String,
    pub repo: String,
    pub url: Option<String>,
    pub secret: Option<String>,
    pub events: Vec<String>,
    pub push_token: Option<String>,
    pub topics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    pub max_upload_bytes: u64,
    pub admin_token_file: Option<PathBuf>,
    pub repos: Vec<RepoConfig>,
    pub signing: Option<SigningConfig>,
    pub website: WebsiteConfig,
    pub commerce: CommerceConfig,
    pub plugins: Vec<PluginConfig>,
    /// Optional name of one configured repository that is additionally served
    /// at the URL root: `/dists/...`, `/pool/...`, `/InRelease`, `/sydia-archive-keyring.gpg`.
    /// The official repository uses `root_repo = "main"` so clients can use
    /// `https://repo.sydia.dev/` directly, without a `/main/` path segment.
    pub root_repo: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default = "default_listen")]
    listen: String,
    data_dir: PathBuf,
    #[serde(default = "default_max_upload_bytes")]
    max_upload_bytes: u64,
    #[serde(default)]
    admin_token_file: Option<PathBuf>,
    #[serde(default)]
    repos: Vec<RepoConfigFile>,
    #[serde(default)]
    signing: Option<SigningConfigFile>,
    #[serde(default)]
    website: Option<WebsiteConfigFile>,
    #[serde(default)]
    root_repo: Option<String>,
    #[serde(default)]
    commerce: Option<CommerceConfigFile>,
    #[serde(default)]
    plugins: Vec<PluginConfigFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommerceConfigFile {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    payment_provider: Option<String>,
    #[serde(default)]
    payment_webhook_secret: Option<String>,
    #[serde(default)]
    payment_webhook_secret_file: Option<PathBuf>,
    #[serde(default)]
    stripe_secret_key: Option<String>,
    #[serde(default)]
    stripe_secret_key_file: Option<PathBuf>,
    #[serde(default)]
    stripe_webhook_secret: Option<String>,
    #[serde(default)]
    stripe_webhook_secret_file: Option<PathBuf>,
    #[serde(default)]
    checkout_success_url: Option<String>,
    #[serde(default)]
    checkout_cancel_url: Option<String>,
    #[serde(default)]
    stripe_api_base: Option<String>,
    #[serde(default)]
    max_devices_per_account: Option<usize>,
    #[serde(default)]
    require_device_for_download: Option<bool>,
    #[serde(default)]
    allow_simulated_payments: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginConfigFile {
    name: String,
    repo: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    events: Option<Vec<String>>,
    #[serde(default)]
    push_token: Option<String>,
    #[serde(default)]
    topics: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebsiteConfigFile {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoConfigFile {
    name: String,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    description: Option<String>,
    suites: Vec<String>,
    components: Vec<String>,
    architectures: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningConfigFile {
    #[serde(default)]
    key_id: Option<String>,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

fn default_max_upload_bytes() -> u64 {
    DEFAULT_MAX_UPLOAD_BYTES
}

impl Config {
    /// Read, parse and validate a TOML config file.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let meta = std::fs::metadata(path)
            .map_err(|e| err(format!("cannot read config file {}: {e}", path.display())))?;
        if !meta.is_file() {
            return Err(err(format!(
                "config path {} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(err(format!(
                "config file {} is too large (limit {MAX_CONFIG_BYTES} bytes)",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| err(format!("cannot read config file {}: {e}", path.display())))?;
        Config::from_toml_str(&text)
    }

    /// Parse and validate a TOML config document.
    pub fn from_toml_str(text: &str) -> Result<Config, ConfigError> {
        let file: ConfigFile =
            toml::from_str(text).map_err(|e| err(format!("invalid config: {e}")))?;
        Config::from_file(file)
    }

    fn from_file(file: ConfigFile) -> Result<Config, ConfigError> {
        let repos = file
            .repos
            .into_iter()
            .map(|r| {
                let origin = r.origin.unwrap_or_else(|| r.name.clone());
                let label = r.label.unwrap_or_else(|| r.name.clone());
                let description = r
                    .description
                    .unwrap_or_else(|| "Packages published with Sydia".to_string());
                RepoConfig {
                    name: r.name,
                    origin,
                    label,
                    description,
                    suites: r.suites,
                    components: r.components,
                    architectures: r.architectures,
                }
            })
            .collect();
        // An empty `[signing]` table (all keys commented out) means unsigned.
        let signing = match file.signing {
            Some(SigningConfigFile {
                key_id: Some(key_id),
            }) => Some(SigningConfig { key_id }),
            Some(SigningConfigFile { key_id: None }) | None => None,
        };
        // Omitting `[website]` keeps the website disabled.
        let website = match file.website {
            Some(w) => WebsiteConfig {
                enabled: w.enabled,
                title: w.title.unwrap_or_else(|| DEFAULT_WEBSITE_TITLE.to_string()),
                description: w.description,
                base_url: w.base_url.map(|u| u.trim_end_matches('/').to_string()),
            },
            None => WebsiteConfig::default(),
        };
        let commerce = match file.commerce {
            Some(c) => CommerceConfig {
                enabled: c.enabled,
                currency: c.currency.unwrap_or_else(|| DEFAULT_CURRENCY.to_string()),
                payment_provider: c
                    .payment_provider
                    .unwrap_or_else(|| DEFAULT_PAYMENT_PROVIDER.to_string()),
                payment_webhook_secret: c.payment_webhook_secret,
                payment_webhook_secret_file: c.payment_webhook_secret_file,
                stripe_secret_key: c.stripe_secret_key,
                stripe_secret_key_file: c.stripe_secret_key_file,
                stripe_webhook_secret: c.stripe_webhook_secret,
                stripe_webhook_secret_file: c.stripe_webhook_secret_file,
                checkout_success_url: c.checkout_success_url,
                checkout_cancel_url: c.checkout_cancel_url,
                stripe_api_base: c.stripe_api_base,
                max_devices_per_account: c
                    .max_devices_per_account
                    .unwrap_or(DEFAULT_MAX_DEVICES_PER_ACCOUNT),
                require_device_for_download: c.require_device_for_download.unwrap_or(true),
                allow_simulated_payments: c.allow_simulated_payments,
            },
            None => CommerceConfig::default(),
        };
        let plugins = file
            .plugins
            .into_iter()
            .map(|p| PluginConfig {
                name: p.name,
                repo: p.repo,
                url: p.url,
                secret: p.secret,
                events: match p.events {
                    Some(events) if !events.is_empty() => events,
                    _ => PLUGIN_EVENTS.iter().map(|s| s.to_string()).collect(),
                },
                push_token: p.push_token,
                topics: p.topics.unwrap_or_default(),
            })
            .collect();
        let config = Config {
            listen: file.listen,
            data_dir: file.data_dir,
            max_upload_bytes: file.max_upload_bytes,
            admin_token_file: file.admin_token_file,
            repos,
            signing,
            website,
            root_repo: file.root_repo,
            commerce,
            plugins,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate every field. Called for configs loaded from disk as well as
    /// configs built programmatically (e.g. in tests).
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.listen
            .parse::<SocketAddr>()
            .map_err(|_| err("listen must be a socket address such as 127.0.0.1:8787"))?;

        if self.max_upload_bytes == 0 {
            return Err(err("max_upload_bytes must be greater than zero"));
        }
        if self.max_upload_bytes > MAX_UPLOAD_BYTES_LIMIT {
            return Err(err(format!(
                "max_upload_bytes must not exceed {MAX_UPLOAD_BYTES_LIMIT}"
            )));
        }

        let data_dir = self
            .data_dir
            .to_str()
            .ok_or_else(|| err("data_dir must be valid UTF-8"))?;
        if data_dir.is_empty() {
            return Err(err("data_dir must not be empty"));
        }
        if data_dir.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(err("data_dir must not contain control characters"));
        }

        if let Some(token_file) = &self.admin_token_file {
            let s = token_file
                .to_str()
                .ok_or_else(|| err("admin_token_file must be valid UTF-8"))?;
            if s.is_empty() || s.contains('\0') {
                return Err(err("admin_token_file must be a non-empty path"));
            }
        }

        if self.repos.is_empty() {
            return Err(err("at least one [[repos]] entry is required"));
        }
        let mut names = HashSet::new();
        for repo in &self.repos {
            validate_repo(repo)?;
            if !names.insert(repo.name.as_str()) {
                return Err(err(format!("duplicate repository name '{}'", repo.name)));
            }
        }

        if let Some(signing) = &self.signing {
            let key_id = signing.key_id.trim();
            if key_id.is_empty() {
                return Err(err("signing.key_id must not be empty"));
            }
            if key_id.len() > 200 {
                return Err(err("signing.key_id must be at most 200 bytes"));
            }
            if key_id.chars().any(|c| c.is_control()) {
                return Err(err("signing.key_id must not contain control characters"));
            }
            if key_id.starts_with('-') {
                return Err(err("signing.key_id must not start with '-'"));
            }
            if key_id != signing.key_id {
                return Err(err(
                    "signing.key_id must not have leading or trailing whitespace",
                ));
            }
        }

        validate_website(&self.website)?;
        validate_commerce(&self.commerce)?;
        validate_plugins(&self.plugins, &names)?;

        if let Some(root) = &self.root_repo {
            if !is_valid_repo_name(root) {
                return Err(err(
                    "root_repo must be a valid repository name (^[a-z0-9][a-z0-9-]{0,31}$)",
                ));
            }
            if !names.contains(root.as_str()) {
                return Err(err(
                    "root_repo must name one of the repositories in [[repos]]",
                ));
            }
        }

        Ok(())
    }
}

/// Validate the optional website configuration. All text ends up in HTML and
/// is escaped at render time; validation additionally rejects control
/// characters, over-long strings and non-HTTPS base URLs.
fn validate_website(website: &WebsiteConfig) -> Result<(), ConfigError> {
    validate_release_text("website.title", &website.title)?;
    if let Some(description) = &website.description {
        validate_release_text("website.description", description)?;
    }
    if let Some(base_url) = &website.base_url {
        validate_website_base_url(base_url)?;
    }
    Ok(())
}

fn validate_website_base_url(base_url: &str) -> Result<(), ConfigError> {
    if base_url.is_empty() {
        return Err(err("website.base_url must not be empty"));
    }
    if base_url.len() > MAX_WEBSITE_URL_LEN {
        return Err(err(format!(
            "website.base_url must be at most {MAX_WEBSITE_URL_LEN} bytes"
        )));
    }
    if base_url.ends_with('/') {
        return Err(err("website.base_url must not end with '/'"));
    }
    if base_url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(err(
            "website.base_url must not contain whitespace or control characters",
        ));
    }
    let (rest, allow_http) = if let Some(rest) = base_url.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        (rest, true)
    } else {
        return Err(err(
            "website.base_url must start with https:// (or http:// on loopback)",
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err("website.base_url must have a host and no userinfo"));
    }
    if allow_http {
        let host = authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let loopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
        if !loopback {
            return Err(err(
                "website.base_url may use http:// only for localhost, 127.0.0.1 or [::1]",
            ));
        }
    }
    Ok(())
}

fn validate_repo(repo: &RepoConfig) -> Result<(), ConfigError> {
    if !is_valid_repo_name(&repo.name) {
        return Err(err(format!(
            "invalid repository name '{}': must match ^[a-z0-9][a-z0-9-]{{0,31}}$",
            repo.name
        )));
    }
    let n = &repo.name;
    validate_release_text(&format!("repos[{n}].origin"), &repo.origin)?;
    validate_release_text(&format!("repos[{n}].label"), &repo.label)?;
    validate_release_text(&format!("repos[{n}].description"), &repo.description)?;

    validate_ident_list(n, "suites", &repo.suites)?;
    validate_ident_list(n, "components", &repo.components)?;
    validate_ident_list(n, "architectures", &repo.architectures)?;
    Ok(())
}

fn validate_ident_list(repo: &str, field: &str, values: &[String]) -> Result<(), ConfigError> {
    if values.is_empty() {
        return Err(err(format!(
            "repos[{repo}].{field} must contain at least one entry"
        )));
    }
    if values.len() > MAX_LIST_ITEMS {
        return Err(err(format!(
            "repos[{repo}].{field} must contain at most {MAX_LIST_ITEMS} entries"
        )));
    }
    let mut seen = HashSet::new();
    for value in values {
        if !is_valid_ident(value) {
            return Err(err(format!(
                "repos[{repo}].{field} contains an invalid value: must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"
            )));
        }
        if !seen.insert(value.as_str()) {
            return Err(err(format!(
                "repos[{repo}].{field} contains duplicate value '{value}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_toml() -> String {
        r#"
listen = "127.0.0.1:8787"
data_dir = "/tmp/sydia-test-data"
max_upload_bytes = 1048576

[[repos]]
name = "main"
origin = "Sydia"
label = "Sydia"
description = "Packages published with Sydia"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64", "iphoneos-arm"]
"#
        .to_string()
    }

    #[test]
    fn parses_valid_config_and_applies_defaults() {
        let cfg = Config::from_toml_str(&base_toml()).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8787");
        assert_eq!(cfg.max_upload_bytes, 1048576);
        assert_eq!(cfg.repos.len(), 1);
        assert_eq!(cfg.repos[0].name, "main");
        assert_eq!(cfg.repos[0].origin, "Sydia");
        assert_eq!(
            cfg.repos[0].architectures,
            vec!["iphoneos-arm64", "iphoneos-arm"]
        );
        assert!(cfg.signing.is_none());
    }

    #[test]
    fn defaults_for_optional_fields() {
        let toml = r#"
data_dir = "/tmp/data"
[[repos]]
name = "beta"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64"]
[signing]
key_id = "ABCDEF0123456789"
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.listen, DEFAULT_LISTEN);
        assert_eq!(cfg.max_upload_bytes, DEFAULT_MAX_UPLOAD_BYTES);
        assert_eq!(cfg.repos[0].origin, "beta");
        assert_eq!(cfg.repos[0].label, "beta");
        assert_eq!(cfg.signing.as_ref().unwrap().key_id, "ABCDEF0123456789");
    }

    #[test]
    fn example_config_parses() {
        let example = include_str!("../sydia-server.example.toml");
        let cfg = Config::from_toml_str(example).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8787");
        assert_eq!(cfg.repos.len(), 1);
        assert_eq!(cfg.repos[0].name, "main");
        // The `[signing]` table in the example has key_id commented out.
        assert!(cfg.signing.is_none());
        // The example must never contain a real token.
        assert!(!example.contains("SYDIA_ADMIN_TOKEN="));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let toml = format!("{}\nunknown_key = true\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn repo_name_rules() {
        for ok in [
            "main",
            "a",
            "0",
            "my-repo-01",
            "a2345678901234567890123456789012",
        ] {
            assert!(is_valid_repo_name(ok), "expected valid repo name: {ok}");
        }
        for bad in [
            "",
            "Main",
            "-main",
            "my_repo",
            "my.repo",
            "a/b",
            "..",
            "main\n",
            "a23456789012345678901234567890123",
            "mäin",
        ] {
            assert!(
                !is_valid_repo_name(bad),
                "expected invalid repo name: {bad:?}"
            );
        }
    }

    #[test]
    fn ident_rules() {
        for ok in ["stable", "iphoneos-arm64", "main", "v1.0_test-2", "A", "0"] {
            assert!(is_valid_ident(ok), "expected valid ident: {ok}");
        }
        for bad in [
            "", ".hidden", "..", "a/b", "a\\b", "a b", "a\0b", "-leading", "_leading", "a..b/",
            "a:b", "süite",
        ] {
            assert!(!is_valid_ident(bad), "expected invalid ident: {bad:?}");
        }
    }

    #[test]
    fn rejects_bad_repo_name_in_config() {
        let toml = base_toml().replace("name = \"main\"", "name = \"Bad_Name\"");
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("invalid repository name"), "{e}");
    }

    #[test]
    fn rejects_bad_suite_component_arch() {
        for (from, to) in [
            ("suites = [\"stable\"]", "suites = [\"../stable\"]"),
            ("components = [\"main\"]", "components = [\"main/sub\"]"),
            ("components = [\"main\"]", "components = [\"..\"]"),
            (
                "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
                "architectures = [\"bad arch\"]",
            ),
            ("suites = [\"stable\"]", "suites = [\"-stable\"]"),
            ("suites = [\"stable\"]", "suites = [\"stable\\u0000\"]"),
            (
                "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
                "architectures = []",
            ),
        ] {
            let toml = base_toml().replace(from, to);
            let res = Config::from_toml_str(&toml);
            assert!(res.is_err(), "expected error for replacement {to}");
        }
    }

    #[test]
    fn rejects_duplicates() {
        let toml = base_toml().replace(
            "architectures = [\"iphoneos-arm64\", \"iphoneos-arm\"]",
            "architectures = [\"iphoneos-arm64\", \"iphoneos-arm64\"]",
        );
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("duplicate"), "{e}");

        let toml =
            base_toml().replace("suites = [\"stable\"]", "suites = [\"stable\", \"stable\"]");
        assert!(Config::from_toml_str(&toml).is_err());

        // Two repos with the same name.
        let repo_block = base_toml();
        let second = r#"
[[repos]]
name = "main"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64"]
"#;
        let toml = format!("{repo_block}{second}");
        let e = Config::from_toml_str(&toml).unwrap_err();
        assert!(e.0.contains("duplicate repository name"), "{e}");
    }

    #[test]
    fn rejects_control_characters_in_release_text() {
        let toml = base_toml().replace(
            "description = \"Packages published with Sydia\"",
            "description = \"evil\\nSHA256: deadbeef\"",
        );
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn rejects_bad_listen_and_upload_limit() {
        let toml = base_toml().replace("127.0.0.1:8787", "not-an-address");
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = base_toml().replace("max_upload_bytes = 1048576", "max_upload_bytes = 0");
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = base_toml().replace(
            "max_upload_bytes = 1048576",
            &format!("max_upload_bytes = {}", u64::MAX),
        );
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn rejects_empty_repo_list_and_bad_key_id() {
        let toml = r#"
data_dir = "/tmp/data"
"#;
        assert!(Config::from_toml_str(toml).is_err());

        let toml = format!("{}\n[signing]\nkey_id = \"--homedir=/tmp\"\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());

        let toml = format!("{}\n[signing]\nkey_id = \"\"\n", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
    }

    #[test]
    fn website_is_disabled_by_default() {
        let cfg = Config::from_toml_str(&base_toml()).unwrap();
        assert!(!cfg.website.enabled);
        assert_eq!(cfg.website.title, DEFAULT_WEBSITE_TITLE);
        assert!(cfg.website.description.is_none());
        assert!(cfg.website.base_url.is_none());
        // An empty [website] table keeps it disabled too.
        let toml = format!("{}\n[website]\n", base_toml());
        let cfg = Config::from_toml_str(&toml).unwrap();
        assert!(!cfg.website.enabled);
    }

    #[test]
    fn parses_website_configuration() {
        let toml = format!(
            "{}\n[website]\nenabled = true\ntitle = \"Sydia Repository\"\ndescription = \"Official Sydia repository\"\nbase_url = \"https://repo.sydia.dev/\"\n",
            base_toml()
        );
        let cfg = Config::from_toml_str(&toml).unwrap();
        assert!(cfg.website.enabled);
        assert_eq!(cfg.website.title, "Sydia Repository");
        assert_eq!(
            cfg.website.description.as_deref(),
            Some("Official Sydia repository")
        );
        // Trailing slashes are normalized away so URLs compose cleanly.
        assert_eq!(
            cfg.website.base_url.as_deref(),
            Some("https://repo.sydia.dev")
        );

        // Loopback http is allowed for local development.
        let toml = format!(
            "{}\n[website]\nenabled = true\nbase_url = \"http://127.0.0.1:8787\"\n",
            base_toml()
        );
        assert!(Config::from_toml_str(&toml).is_ok());
        let toml = format!(
            "{}\n[website]\nenabled = true\nbase_url = \"http://localhost:8787\"\n",
            base_toml()
        );
        assert!(Config::from_toml_str(&toml).is_ok());
    }

    #[test]
    fn rejects_invalid_website_configuration() {
        let with =
            |extra: &str| Config::from_toml_str(&format!("{}\n[website]\n{extra}\n", base_toml()));
        // Remote plain http, bad schemes, userinfo, whitespace and control characters.
        for bad in [
            "enabled = true\nbase_url = \"http://repo.sydia.dev\"",
            "enabled = true\nbase_url = \"ftp://repo.sydia.dev\"",
            "enabled = true\nbase_url = \"https://user:pass@repo.sydia.dev\"",
            "enabled = true\nbase_url = \"https://\"",
            "enabled = true\nbase_url = \"https://repo.sydia.dev/ \"",
            "enabled = true\nbase_url = \"\"",
            "enabled = true\ntitle = \"\"",
            "enabled = true\ntitle = \"line\\nbreak\"",
            "enabled = true\ndescription = \"tab\\there\"",
            "enabled = true\nunknown_key = \"x\"",
        ] {
            assert!(with(bad).is_err(), "expected rejection for: {bad}");
        }
        let long = "x".repeat(201);
        let bad = format!("enabled = true\ntitle = \"{long}\"");
        assert!(with(&bad).is_err());
        let bad = format!("enabled = true\nbase_url = \"https://example.test/{long}\"");
        assert!(with(&bad).is_err());
        // Even when disabled, invalid fields are rejected.
        assert!(with("enabled = false\nbase_url = \"http://example.test\"").is_err());
    }

    #[test]
    fn root_repo_validation() {
        let cfg = Config::from_toml_str(&base_toml()).unwrap();
        assert!(cfg.root_repo.is_none());

        let toml = format!("root_repo = \"main\"\n{}", base_toml());
        let cfg = Config::from_toml_str(&toml).unwrap();
        assert_eq!(cfg.root_repo.as_deref(), Some("main"));

        // Must name a configured repository.
        let toml = format!("root_repo = \"other\"\n{}", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
        // Must be a valid repository name.
        let toml = format!("root_repo = \"Main!\"\n{}", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
        let toml = format!("root_repo = \"\"\n{}", base_toml());
        assert!(Config::from_toml_str(&toml).is_err());
    }
}
