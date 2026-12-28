//! HTTP handlers for the store (paid packages, accounts, orders, entitlements,
//! signed receipts, licensed downloads) and the in-house push service.
//!
//! * Admin endpoints live under `/api/v1/repos/{repo}/store/...` and
//!   `/api/v1/repos/{repo}/push/...` and are protected by the admin bearer
//!   token middleware in `server.rs`.
//! * Public endpoints live under `/store/v1/...`; account and device endpoints
//!   authenticate with the account / push bearer token issued by the server.

use crate::commerce::{CommerceError, Order, OrderStatus, Product};
use crate::error::ApiError;
use crate::server::parse_bearer_token;
use crate::state::AppState;
use crate::stripe::{
    create_checkout_session, parse_event, verify_webhook_signature, CheckoutRequest, StripeEvent,
    WEBHOOK_TOLERANCE_SECONDS,
};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use tokio_util::io::ReaderStream;

const DEB_TYPE: &str = "application/vnd.debian.binary-package";

fn commerce_error(error: CommerceError) -> ApiError {
    match error {
        CommerceError::Disabled => ApiError::new(
            StatusCode::NOT_FOUND,
            "commerce_disabled",
            "Commerce is not enabled on this server",
        ),
        CommerceError::Unauthorized => ApiError::unauthorized(),
        CommerceError::NotFound => ApiError::not_found(),
        CommerceError::AlreadyOwned => ApiError::new(
            StatusCode::CONFLICT,
            "already_owned",
            "You already own this package",
        ),
        CommerceError::DeviceRequired => ApiError::new(
            StatusCode::FORBIDDEN,
            "device_required",
            "Bind this device to your account before downloading",
        ),
        CommerceError::DeviceLimitReached => ApiError::new(
            StatusCode::CONFLICT,
            "device_limit_reached",
            "This account has reached its device limit",
        ),
        CommerceError::AmountMismatch => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "amount_mismatch",
            "Payment amount does not match the order",
        ),
        CommerceError::Invalid(message) => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        CommerceError::Io(detail) => {
            tracing::error!(error = %detail, "commerce storage failure");
            ApiError::internal()
        }
    }
}

fn invalid_json() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Malformed JSON body",
    )
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| invalid_json())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
}

fn authenticate_account(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let token = bearer_token(headers).unwrap_or("");
    state
        .commerce()
        .authenticate_account(token)
        .map_err(commerce_error)
}

fn authenticate_device(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let token = bearer_token(headers).unwrap_or("");
    state
        .commerce()
        .authenticate_device(token)
        .map_err(commerce_error)
}

fn ensure_repo(state: &AppState, repo: &str) -> Result<(), ApiError> {
    if state.store().repo(repo).is_some() {
        Ok(())
    } else {
        Err(ApiError::repo_not_found())
    }
}

/// Enrich a priced product with the latest published package metadata (title,
/// synopsis, version, architecture, size, sha256, dependencies). Paid packages
/// are excluded from the public APT index, so the store catalog is how clients
/// discover them.
fn product_view(state: &AppState, product: &Product) -> Value {
    let mut value = serde_json::to_value(product).unwrap_or_else(|_| json!({}));
    let Some(runtime) = state.store().repo(&product.repo) else {
        return value;
    };
    let Some(meta) = runtime
        .list_packages()
        .into_iter()
        .find(|meta| meta.name == product.name)
    else {
        return value;
    };
    let summary = meta.summary();
    let title = crate::deb822::field_first_line(&meta.fields, "Name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&meta.name)
        .to_string();
    value["title"] = json!(title);
    value["synopsis"] = json!(summary.description);
    value["version"] = json!(meta.version);
    value["architecture"] = json!(meta.architecture);
    value["section"] = json!(summary.section);
    value["size_bytes"] = json!(meta.size);
    value["installed_size_kib"] = json!(meta.installed_size);
    value["sha256"] = json!(meta.sha256);
    value["depends"] = json!(meta.depends);
    value
}

fn product_title(state: &AppState, repo: &str, name: &str) -> String {
    state
        .store()
        .repo(repo)
        .and_then(|runtime| {
            runtime
                .list_packages()
                .into_iter()
                .find(|meta| meta.name == name)
                .map(|meta| {
                    crate::deb822::field_first_line(&meta.fields, "Name")
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .unwrap_or(&meta.name)
                        .to_string()
                })
        })
        .unwrap_or_else(|| name.to_string())
}

/// Persist the paid-package name list for `repo` and rebuild its public
/// indexes so paid packages disappear from / reappear in `Packages*`.
async fn sync_paid_names(state: &AppState, repo: &str) -> Result<Vec<String>, ApiError> {
    ensure_repo(state, repo)?;
    let names: BTreeSet<String> = state
        .commerce()
        .list_products(repo)
        .into_iter()
        .map(|p| p.name)
        .collect();
    let store = state.store().clone();
    let repo_name = repo.to_string();
    let index_names = names.clone();
    let indexes = tokio::task::spawn_blocking(move || -> Result<Vec<String>, ()> {
        let runtime = store.repo(&repo_name).ok_or(())?;
        crate::commerce::write_paid_names(runtime.root(), &index_names).map_err(|_| ())?;
        let report = runtime.rebuild().map_err(|_| ())?;
        Ok(report.indexes)
    })
    .await
    .map_err(|_| ApiError::index_failed())?
    .map_err(|_| ApiError::index_failed())?;
    Ok(indexes)
}

fn emit_paid_events(
    state: &AppState,
    repo: &str,
    order: &Order,
    entitlement: &crate::commerce::Entitlement,
) {
    let order_json = serde_json::to_value(order).unwrap_or(Value::Null);
    state
        .plugins()
        .emit("order.paid", repo, json!({ "order": order_json }));
    let entitlement_json = serde_json::to_value(entitlement).unwrap_or(Value::Null);
    state.plugins().emit(
        "entitlement.granted",
        repo,
        json!({ "entitlement": entitlement_json }),
    );
}

// ---------------------------------------------------------------------------
// Admin endpoints (mounted under /api/v1 behind the admin bearer middleware)
// ---------------------------------------------------------------------------

/// `GET /api/v1/repos/{repo}/store/products`
pub async fn list_products_admin(
    State(state): State<AppState>,
    Path(repo): Path<String>,
) -> Result<Json<Value>, ApiError> {
    ensure_repo(&state, &repo)?;
    if !state.commerce().enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    let products = state.commerce().list_products(&repo);
    let products: Vec<Value> = products
        .iter()
        .map(|product| product_view(&state, product))
        .collect();
    Ok(Json(json!({ "repo": repo, "products": products })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetProductBody {
    price_cents: u64,
}

/// `PUT /api/v1/repos/{repo}/store/products/{name}` — mark a package as paid
/// (or update its price) and rebuild the public indexes.
pub async fn set_product(
    State(state): State<AppState>,
    Path((repo, name)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    ensure_repo(&state, &repo)?;
    let parsed: SetProductBody = parse_json(&body)?;
    let product: Product = state
        .commerce()
        .set_product(&repo, &name, parsed.price_cents)
        .map_err(commerce_error)?;
    let indexes = sync_paid_names(&state, &repo).await?;
    Ok(Json(
        json!({ "product": product_view(&state, &product), "indexes": indexes }),
    ))
}

/// `DELETE /api/v1/repos/{repo}/store/products/{name}`
pub async fn delete_product(
    State(state): State<AppState>,
    Path((repo, name)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    ensure_repo(&state, &repo)?;
    let removed = state
        .commerce()
        .remove_product(&repo, &name)
        .map_err(commerce_error)?;
    if !removed {
        return Err(ApiError::not_found());
    }
    let indexes = sync_paid_names(&state, &repo).await?;
    Ok(Json(json!({ "deleted": true, "indexes": indexes })))
}

/// `GET /api/v1/repos/{repo}/store/orders`
pub async fn list_orders_admin(
    State(state): State<AppState>,
    Path(repo): Path<String>,
) -> Result<Json<Value>, ApiError> {
    ensure_repo(&state, &repo)?;
    if !state.commerce().enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    let orders = state.commerce().all_orders(Some(&repo));
    Ok(Json(json!({ "repo": repo, "orders": orders })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushBody {
    #[serde(default)]
    topic: Option<String>,
    title: String,
    body: String,
    #[serde(default)]
    data: Option<Value>,
}

/// `POST /api/v1/repos/{repo}/push/notifications`
pub async fn admin_send_push(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    ensure_repo(&state, &repo)?;
    let parsed: PushBody = parse_json(&body)?;
    let message = state
        .commerce()
        .send_push(
            &repo,
            parsed.topic,
            &parsed.title,
            &parsed.body,
            parsed.data,
        )
        .map_err(commerce_error)?;
    state.push_notify().notify_waiters();
    Ok((StatusCode::CREATED, Json(json!({ "message": message }))).into_response())
}

// ---------------------------------------------------------------------------
// Public store endpoints (/store/v1)
// ---------------------------------------------------------------------------

/// `GET /store/v1/meta`
pub async fn store_meta(State(state): State<AppState>) -> Json<Value> {
    let commerce = state.commerce();
    if !commerce.enabled() {
        return Json(json!({ "enabled": false }));
    }
    Json(json!({
        "enabled": true,
        "currency": commerce.currency(),
        "receipt_public_key": commerce.verifying_key_base64(),
        "simulated_payments": commerce.allow_simulated_payments(),
        "webhook_configured": commerce.webhook_configured(),
        "payment_provider": commerce.payment_provider(),
        "checkout_configured": commerce.checkout_configured(),
        "device_binding_required": commerce.require_device_for_download(),
        "max_devices_per_account": commerce.max_devices_per_account(),
    }))
}

/// `GET /store/v1/repos/{repo}/products` — public paid catalog for one repo.
pub async fn public_products(
    State(state): State<AppState>,
    Path(repo): Path<String>,
) -> Result<Json<Value>, ApiError> {
    ensure_repo(&state, &repo)?;
    if !state.commerce().enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    let products: Vec<Value> = state
        .commerce()
        .list_products(&repo)
        .iter()
        .map(|product| product_view(&state, product))
        .collect();
    Ok(Json(json!({ "repo": repo, "products": products })))
}

/// `GET /store/v1/products` — public paid catalog across every configured
/// repository. Each product carries its `repo` plus latest package metadata.
pub async fn all_public_products(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let commerce = state.commerce();
    if !commerce.enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    let mut products = Vec::new();
    for runtime in state.store().repos() {
        let repo = &runtime.config().name;
        for product in commerce.list_products(repo) {
            products.push(product_view(&state, &product));
        }
    }
    Ok(Json(json!({ "products": products })))
}

/// `POST /store/v1/accounts` — create an anonymous account. The token is
/// returned exactly once and only its SHA-256 digest is stored.
pub async fn create_account(State(state): State<AppState>) -> Result<Response, ApiError> {
    let credentials = state.commerce().create_account().map_err(commerce_error)?;
    Ok((StatusCode::CREATED, Json(credentials)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverAccountBody {
    recovery_key: String,
}

/// `POST /store/v1/accounts/recover` — rotate an account's bearer token using
/// its single-use recovery key. Returns a new token and a new recovery key.
pub async fn recover_account(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let parsed: RecoverAccountBody = parse_json(&body)?;
    let credentials = state
        .commerce()
        .recover_account(&parsed.recovery_key)
        .map_err(commerce_error)?;
    Ok(Json(
        serde_json::to_value(credentials).unwrap_or_else(|_| json!({})),
    ))
}

// ---------------------------------------------------------------------------
// Account-bound devices (download authorization)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindDeviceBody {
    id: String,
    #[serde(default)]
    name: Option<String>,
}

/// `POST /store/v1/me/devices` — bind (or re-bind) this device to the account.
/// Returns a device token shown once; paid downloads require it in
/// `X-Sydia-Device-Token` when device binding is enabled.
pub async fn bind_account_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let parsed: BindDeviceBody = parse_json(&body)?;
    let credentials = state
        .commerce()
        .register_account_device(&account_id, &parsed.id, parsed.name)
        .map_err(commerce_error)?;
    Ok((StatusCode::CREATED, Json(credentials)).into_response())
}

/// `GET /store/v1/me/devices`
pub async fn list_account_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let devices = state.commerce().account_devices(&account_id);
    Ok(Json(json!({
        "account_id": account_id,
        "max_devices": state.commerce().max_devices_per_account(),
        "devices": devices,
    })))
}

/// `DELETE /store/v1/me/devices/{device_id}`
pub async fn remove_account_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let removed = state
        .commerce()
        .remove_account_device(&account_id, &device_id)
        .map_err(commerce_error)?;
    if !removed {
        return Err(ApiError::not_found());
    }
    Ok(Json(json!({ "deleted": true })))
}

/// `GET /store/v1/me/entitlements`
pub async fn my_entitlements(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let entitlements = state.commerce().entitlements(&account_id);
    Ok(Json(json!({
        "account_id": account_id,
        "entitlements": entitlements,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOrderBody {
    repo: String,
    product: String,
}

/// `POST /store/v1/orders`
pub async fn create_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let parsed: CreateOrderBody = parse_json(&body)?;
    let commerce = state.commerce();
    let order = commerce
        .create_order(&account_id, &parsed.repo, &parsed.product)
        .map_err(commerce_error)?;
    if let Some(settings) = commerce.stripe_settings() {
        let title = product_title(&state, &order.repo, &order.product);
        let request = CheckoutRequest {
            order_id: &order.id,
            account_id: &order.account_id,
            repo: &order.repo,
            product: &order.product,
            product_title: &title,
            amount_cents: order.amount_cents,
            currency: &order.currency,
        };
        match create_checkout_session(settings, &request).await {
            Ok(session) => {
                let order = commerce
                    .set_order_checkout(&order.id, "stripe", &session.id, &session.url)
                    .map_err(commerce_error)?;
                return Ok((StatusCode::CREATED, Json(json!({ "order": order }))).into_response());
            }
            Err(detail) => {
                tracing::error!(order = %order.id, error = %detail, "Stripe checkout session creation failed");
                let _ = commerce.discard_pending_order(&order.id);
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "payment_provider_error",
                    "Could not start checkout",
                ));
            }
        }
    }
    Ok((StatusCode::CREATED, Json(json!({ "order": order }))).into_response())
}

/// `GET /store/v1/orders/{id}`
pub async fn get_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    let order = state
        .commerce()
        .order(&account_id, &id)
        .map_err(commerce_error)?;
    Ok(Json(json!({ "order": order })))
}

/// `POST /store/v1/orders/{id}/simulate-pay` — development only; available
/// only when `commerce.allow_simulated_payments = true`.
pub async fn simulate_pay(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    if !state.commerce().allow_simulated_payments() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Simulated payments are disabled",
        ));
    }
    let order = state
        .commerce()
        .order(&account_id, &id)
        .map_err(commerce_error)?;
    let was_paid = order.status == OrderStatus::Paid;
    let (order, entitlement) = state
        .commerce()
        .mark_paid(
            &order.id,
            Some("simulated".to_string()),
            Some(order.amount_cents),
            true,
        )
        .map_err(commerce_error)?;
    if !was_paid {
        emit_paid_events(&state, &order.repo, &order, &entitlement);
    }
    Ok(Json(json!({ "order": order, "entitlement": entitlement })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentWebhookBody {
    order_id: String,
    #[serde(default)]
    provider_txn_id: Option<String>,
    amount_cents: u64,
}

/// `POST /store/v1/webhooks/payments` — HMAC-SHA256 authenticated payment
/// notification from the payment provider adapter.
pub async fn payment_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let commerce = state.commerce();
    if !commerce.enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    if !commerce.webhook_configured() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook_unconfigured",
            "Payment webhook is not configured",
        ));
    }
    let presented = headers
        .get("x-sydia-signature")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or_else(|| {
            headers
                .get("x-sydia-signature")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .trim()
        });
    if !commerce.verify_webhook_signature(&body, presented) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "Invalid webhook signature",
        ));
    }
    let parsed: PaymentWebhookBody = parse_json(&body)?;
    let was_paid = commerce
        .order_by_id(&parsed.order_id)
        .is_some_and(|order| order.status == OrderStatus::Paid);
    let (order, entitlement) = commerce
        .mark_paid(
            &parsed.order_id,
            parsed.provider_txn_id,
            Some(parsed.amount_cents),
            false,
        )
        .map_err(commerce_error)?;
    if !was_paid {
        emit_paid_events(&state, &order.repo, &order, &entitlement);
    }
    Ok(Json(json!({ "order": order, "entitlement": entitlement })))
}

/// `POST /store/v1/webhooks/stripe` — Stripe webhook endpoint used when
/// `commerce.payment_provider = "stripe"`. Verifies `Stripe-Signature`
/// (HMAC-SHA256 over `"{t}.{raw_body}"`, 300 s tolerance) and completes the
/// order on `checkout.session.completed` / `async_payment_succeeded` when
/// `payment_status == "paid"`.
pub async fn stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let commerce = state.commerce();
    if !commerce.enabled() {
        return Err(commerce_error(CommerceError::Disabled));
    }
    let Some(settings) = commerce.stripe_settings() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "stripe_unconfigured",
            "Stripe payments are not configured",
        ));
    };
    let signature = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let now = chrono::Utc::now().timestamp();
    if !verify_webhook_signature(
        &settings.webhook_secret,
        signature,
        &body,
        now,
        WEBHOOK_TOLERANCE_SECONDS,
    ) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "Invalid webhook signature",
        ));
    }
    let event = parse_event(&body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Malformed Stripe event",
        )
    })?;
    let StripeEvent::CheckoutPaid {
        order_id,
        provider_txn_id,
        amount_cents,
        currency,
    } = event
    else {
        return Ok(Json(json!({ "received": true, "ignored": true })));
    };
    let Some(order) = commerce.order_by_id(&order_id) else {
        tracing::warn!(order = %order_id, "Stripe webhook references an unknown order");
        return Ok(Json(json!({
            "received": true,
            "ignored": true,
            "reason": "unknown_order",
        })));
    };
    if order.currency != currency {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "currency_mismatch",
            "Payment currency does not match the order",
        ));
    }
    let was_paid = order.status == OrderStatus::Paid;
    let (order, entitlement) = commerce
        .mark_paid(&order_id, Some(provider_txn_id), Some(amount_cents), false)
        .map_err(commerce_error)?;
    if !was_paid {
        emit_paid_events(&state, &order.repo, &order, &entitlement);
    }
    Ok(Json(json!({ "order": order, "entitlement": entitlement })))
}

/// `GET /store/v1/download/{repo}/{name}/{version}/{architecture}` — licensed
/// download of a paid `.deb`. Requires an account token with a matching
/// entitlement.
pub async fn download_paid(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((repo, name, version, architecture)): Path<(String, String, String, String)>,
) -> Result<Response, ApiError> {
    let account_id = authenticate_account(&state, &headers)?;
    if !crate::deb::is_valid_package_name(&name)
        || !crate::version::is_valid_version(&version)
        || !crate::config::is_valid_ident(&architecture)
    {
        return Err(ApiError::not_found());
    }
    let commerce = state.commerce();
    if commerce.product(&repo, &name).is_none() {
        return Err(ApiError::not_found());
    }
    if !commerce.has_entitlement(&account_id, &repo, &name) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "entitlement_required",
            "Purchase required to download this package",
        ));
    }
    let device_token = headers
        .get("x-sydia-device-token")
        .and_then(|value| value.to_str().ok());
    commerce
        .authorize_download_device(&account_id, device_token)
        .map_err(commerce_error)?;
    let runtime = state.store().repo(&repo).ok_or_else(ApiError::not_found)?;
    let meta = runtime
        .list_packages()
        .into_iter()
        .find(|m| m.name == name && m.version == version && m.architecture == architecture)
        .ok_or_else(ApiError::package_not_found)?;
    let root = runtime.root().to_path_buf();
    let candidate = root.join(&meta.filename);
    let canonical = tokio::fs::canonicalize(&candidate)
        .await
        .map_err(|_| ApiError::package_not_found())?;
    if canonical == root || !canonical.starts_with(&root) {
        return Err(ApiError::package_not_found());
    }
    let metadata = tokio::fs::metadata(&canonical)
        .await
        .map_err(|_| ApiError::package_not_found())?;
    if !metadata.is_file() {
        return Err(ApiError::package_not_found());
    }
    let file = tokio::fs::File::open(&canonical)
        .await
        .map_err(|_| ApiError::package_not_found())?;
    let filename = meta.filename.rsplit('/').next().unwrap_or("package.deb");
    let disposition = format!("attachment; filename=\"{filename}\"");
    let mut response = Response::new(Body::from_stream(ReaderStream::new(file)));
    *response.status_mut() = StatusCode::OK;
    let out = response.headers_mut();
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static(DEB_TYPE));
    out.insert(header::CONTENT_LENGTH, HeaderValue::from(metadata.len()));
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        out.insert(header::CONTENT_DISPOSITION, value);
    }
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

// ---------------------------------------------------------------------------
// Push service endpoints (/store/v1/push/...)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RegisterDeviceBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    topics: Vec<String>,
}

/// `POST /store/v1/push/devices` — register a device and its topic
/// subscriptions. Returns `device_id` and `push_token` (shown once).
pub async fn push_register(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let parsed: RegisterDeviceBody = if body.is_empty() {
        RegisterDeviceBody::default()
    } else {
        parse_json(&body)?
    };
    let credentials = state
        .commerce()
        .register_device(parsed.name, parsed.topics)
        .map_err(commerce_error)?;
    Ok((StatusCode::CREATED, Json(credentials)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopicsBody {
    topics: Vec<String>,
}

/// `PUT /store/v1/push/devices/topics`
pub async fn push_set_topics(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let device_id = authenticate_device(&state, &headers)?;
    let parsed: TopicsBody = parse_json(&body)?;
    let topics = state
        .commerce()
        .set_device_topics(&device_id, parsed.topics)
        .map_err(commerce_error)?;
    Ok(Json(json!({ "device_id": device_id, "topics": topics })))
}

/// `DELETE /store/v1/push/devices`
pub async fn push_unregister(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let device_id = authenticate_device(&state, &headers)?;
    state
        .commerce()
        .remove_device(&device_id)
        .map_err(commerce_error)?;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize, Default)]
pub struct PollQuery {
    after: Option<u64>,
    wait: Option<u64>,
}

/// `GET /store/v1/push/messages?after=<seq>&wait=<seconds>` — receive queued
/// notifications for this device. `wait` (max 20 s) long-polls until a message
/// arrives or the timeout elapses. Clients track the highest `seq` they saw and
/// pass it as `after` on the next poll.
pub async fn push_poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PollQuery>,
) -> Result<Json<Value>, ApiError> {
    let device_id = authenticate_device(&state, &headers)?;
    let after = query.after.unwrap_or(0);
    let wait_secs = query.wait.unwrap_or(0).min(20);
    let commerce = state.commerce();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
    loop {
        let messages = commerce
            .messages_for(&device_id, after)
            .map_err(commerce_error)?;
        if !messages.is_empty() || wait_secs == 0 {
            return Ok(Json(json!({ "messages": messages })));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Json(json!({ "messages": messages })));
        }
        let notified = state.push_notify().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check after registering interest so a message queued in between
        // cannot be missed.
        let messages = commerce
            .messages_for(&device_id, after)
            .map_err(commerce_error)?;
        if !messages.is_empty() {
            return Ok(Json(json!({ "messages": messages })));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(remaining) => {}
        }
    }
}

/// `POST /store/v1/plugins/{name}/push` — external backend / plugin push API.
/// Authenticated with the plugin's `push_token`; the topic must be allowed by
/// the plugin's configured `topics` list.
pub async fn plugin_push(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let token = bearer_token(&headers).unwrap_or("");
    let Some(grant) = state.plugins().authorize_push(&name, token) else {
        return Err(ApiError::unauthorized());
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PluginPushBody {
        topic: String,
        title: String,
        body: String,
        #[serde(default)]
        data: Option<Value>,
    }
    let parsed: PluginPushBody = parse_json(&body)?;
    if !crate::config::is_valid_topic(&parsed.topic)
        || !crate::commerce::plugin_topic_allowed(&grant.topics, &parsed.topic)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "topic_not_allowed",
            "Plugin is not allowed to push to this topic",
        ));
    }
    let message = state
        .commerce()
        .send_push(
            &grant.repo,
            Some(parsed.topic),
            &parsed.title,
            &parsed.body,
            parsed.data,
        )
        .map_err(commerce_error)?;
    state.push_notify().notify_waiters();
    tracing::info!(plugin = %grant.plugin, repo = %grant.repo, seq = message.seq, "plugin push queued");
    Ok((StatusCode::CREATED, Json(json!({ "message": message }))).into_response())
}
