//! Router construction and cross-cutting middleware (authentication, security
//! headers, request logging, JSON 404/405 fallbacks).

use crate::api;
use crate::apt;
use crate::error::ApiError;
use crate::security::{sanitize_for_log, SECURITY_HEADERS};
use crate::state::AppState;
use crate::store_api;
use crate::website;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderName};
use axum::http::HeaderValue;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::time::Instant;

/// Build the complete application router.
///
/// Public routes: `GET /` (repository website for web clients when enabled,
/// JSON index otherwise), `GET /assets/website.css`, `GET /healthz`,
/// `GET|HEAD /{repo}/{*path}`. Management routes: everything under `/api/v1`,
/// each wrapped by the bearer token middleware. Unknown paths yield JSON 404;
/// wrong methods yield JSON 405; every response receives the static security
/// headers.
pub fn build_router(state: AppState) -> Router {
    let api_router = Router::new()
        .route("/repos", get(api::list_repos))
        .route("/repos/{repo}", get(api::get_repo))
        .route(
            "/repos/{repo}/packages",
            get(api::list_packages).put(api::upload_package),
        )
        .route(
            "/repos/{repo}/packages/{name}/{version}/{architecture}",
            get(api::get_package).delete(api::delete_package),
        )
        .route("/repos/{repo}/rebuild", post(api::rebuild_repo))
        // Commerce (paid packages) administration.
        .route(
            "/repos/{repo}/store/products",
            get(store_api::list_products_admin),
        )
        .route(
            "/repos/{repo}/store/products/{name}",
            put(store_api::set_product).delete(store_api::delete_product),
        )
        .route(
            "/repos/{repo}/store/orders",
            get(store_api::list_orders_admin),
        )
        // Push notifications to devices subscribed to the repo.
        .route(
            "/repos/{repo}/push/notifications",
            post(store_api::admin_send_push),
        )
        // `route_layer` only wraps matched routes, so unknown /api/v1 paths
        // still answer with a JSON 404 instead of a 401.
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .fallback(apt::api_not_found)
        .method_not_allowed_fallback(apt::method_not_allowed);

    // Public store & push API. Account/device endpoints authenticate with
    // their own bearer tokens inside the handlers; everything else is open.
    let store_router = Router::new()
        .route("/meta", get(store_api::store_meta))
        .route("/products", get(store_api::all_public_products))
        .route("/repos/{repo}/products", get(store_api::public_products))
        .route("/accounts", post(store_api::create_account))
        .route("/accounts/recover", post(store_api::recover_account))
        .route("/me/entitlements", get(store_api::my_entitlements))
        .route(
            "/me/devices",
            get(store_api::list_account_devices).post(store_api::bind_account_device),
        )
        .route(
            "/me/devices/{device_id}",
            delete(store_api::remove_account_device),
        )
        .route("/orders", post(store_api::create_order))
        .route("/orders/{id}", get(store_api::get_order))
        .route("/orders/{id}/simulate-pay", post(store_api::simulate_pay))
        .route("/webhooks/payments", post(store_api::payment_webhook))
        .route("/webhooks/stripe", post(store_api::stripe_webhook))
        .route(
            "/download/{repo}/{name}/{version}/{architecture}",
            get(store_api::download_paid),
        )
        .route(
            "/push/devices",
            post(store_api::push_register).delete(store_api::push_unregister),
        )
        .route("/push/devices/topics", put(store_api::push_set_topics))
        .route("/push/messages", get(store_api::push_poll))
        .route("/plugins/{name}/push", post(store_api::plugin_push))
        .fallback(apt::api_not_found)
        .method_not_allowed_fallback(apt::method_not_allowed);

    Router::new()
        .route("/", get(website::root))
        .route("/assets/website.css", get(website::stylesheet))
        .route("/packages/{name}", get(website::package_page))
        .route("/healthz", get(apt::healthz))
        // Root-level APT paths for the repository configured as `root_repo`
        // (404 unless it is set): e.g. https://repo.example/ with no /repo/.
        .route("/dists/{*path}", get(apt::serve_root_dists))
        .route("/pool/{*path}", get(apt::serve_root_pool))
        .route("/sydia-archive-keyring.gpg", get(apt::serve_root_keyring))
        .route("/{repo}/{*path}", get(apt::serve_apt))
        .nest("/api/v1", api_router)
        .nest("/store/v1", store_router)
        .fallback(apt::root_not_found)
        .method_not_allowed_fallback(apt::method_not_allowed)
        .layer(middleware::from_fn(log_requests))
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}

/// Extract a bearer token from an `Authorization` header value. The scheme is
/// matched case-insensitively; the token must be non-empty and whitespace-free.
pub(crate) fn parse_bearer_token(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if token.is_empty() || token.contains([' ', '\t']) {
        return None;
    }
    Some(token)
}

/// Bearer-token authentication for the management API. Verification uses a
/// SHA-256 digest and a constant-time comparison, so it works for tokens of
/// any length and leaks neither content nor length through timing.
async fn require_auth(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
        .map(|token| state.verify_token(token))
        .unwrap_or(false);
    if !authorized {
        return ApiError::unauthorized().into_response();
    }
    next.run(request).await
}

/// Attach static security headers to every response (including errors).
async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        // The website HTML sets its own, equally strict CSP (it needs the
        // local stylesheet); every other response gets the default policy.
        if *name == "content-security-policy"
            && headers.contains_key(header::CONTENT_SECURITY_POLICY)
        {
            continue;
        }
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    // API responses default to `no-store`; APT file responses opt into
    // `no-cache` inside the handler and are left untouched here.
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Request log: method, sanitized path (never the query string or headers),
/// status and duration. Bodies are never logged.
async fn log_requests(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = sanitize_for_log(request.uri().path(), 512);
    let start = Instant::now();
    let response = next.run(request).await;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        elapsed_ms,
        "request"
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_parsing() {
        assert_eq!(parse_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("BEARER abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("Bearer  abc"), None);
        assert_eq!(parse_bearer_token("Bearer "), None);
        assert_eq!(parse_bearer_token("Bearer"), None);
        assert_eq!(parse_bearer_token("Basic abc123"), None);
        assert_eq!(parse_bearer_token("Bearer abc def"), None);
        assert_eq!(parse_bearer_token("Token abc"), None);
        assert_eq!(parse_bearer_token(""), None);
    }
}
