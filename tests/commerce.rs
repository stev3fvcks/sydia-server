//! End-to-end tests for paid packages, anti-theft delivery, signed receipts,
//! the in-house push service and plugin webhooks / plugin push API.

mod common;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use sydia_server::commerce::{hmac_sha256, Commerce};
use sydia_server::config::{CommerceConfig, PluginConfig, WebsiteConfig};
use tokio::sync::Mutex;

const WEBHOOK_SECRET: &str = "webhook-secret-0123456789abcdef-0123456789";
const PLUGIN_SECRET: &str = "plugin-secret-0123456789";
const PLUGIN_PUSH_TOKEN: &str = "plugin-push-token-0123456789abcdef";

fn enabled_commerce(simulated: bool) -> CommerceConfig {
    CommerceConfig {
        enabled: true,
        currency: "USD".into(),
        payment_webhook_secret: Some(WEBHOOK_SECRET.into()),
        payment_webhook_secret_file: None,
        allow_simulated_payments: simulated,
    }
}

fn website() -> WebsiteConfig {
    WebsiteConfig {
        enabled: true,
        title: "Sydia Repository".into(),
        description: Some("Official Sydia repository".into()),
        base_url: Some("https://repo.example.test".into()),
    }
}

async fn get(app: &Router, uri: &str) -> Res {
    send_read(app, req("GET", uri).body(Body::empty()).unwrap()).await
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Res {
    let mut builder = req(method, uri).header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(value) => builder.body(Body::from(value.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    send_read(app, request).await
}

async fn create_account(app: &Router) -> (String, String) {
    let res = send_json(app, "POST", "/store/v1/accounts", None, None).await;
    assert_eq!(res.status, 201, "{}", res.text());
    let body = res.json();
    (
        body["account_id"].as_str().unwrap().to_string(),
        body["account_token"].as_str().unwrap().to_string(),
    )
}

async fn publish(app: &Router, deb: &[u8]) {
    let res = send_read(app, upload_request("/api/v1/repos/main/packages", deb)).await;
    assert_eq!(res.status, 201, "{}", res.text());
}

#[tokio::test]
async fn commerce_is_off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(dir.path());

    let meta = send_json(&app, "GET", "/store/v1/meta", None, None).await;
    assert_eq!(meta.status, 200);
    assert_eq!(meta.json()["enabled"], false);

    for (method, uri, token, body) in [
        ("POST", "/store/v1/accounts", None, None),
        ("GET", "/store/v1/repos/main/products", None, None),
        ("GET", "/store/v1/me/entitlements", Some(TEST_TOKEN), None),
        ("POST", "/store/v1/push/devices", None, Some(json!({}))),
        ("GET", "/store/v1/push/messages", None, None),
    ] {
        let res = send_json(&app, method, uri, token, body).await;
        assert_eq!(res.status, 404, "{method} {uri}");
        assert_eq!(res.content_type(), "application/json");
        assert_eq!(res.error_code(), "commerce_disabled", "{method} {uri}");
        assert_hardened(&res);
    }
    // Admin pricing is unavailable while commerce is disabled.
    let res = send_json(
        &app,
        "PUT",
        "/api/v1/repos/main/store/products/demo",
        Some(TEST_TOKEN),
        Some(json!({"price_cents": 100})),
    )
    .await;
    assert_eq!(res.status, 404);
    assert_eq!(res.error_code(), "commerce_disabled");

    // Unknown /store/v1 routes and wrong methods stay JSON.
    let unknown = send_json(&app, "GET", "/store/v1/nope", None, None).await;
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.error_code(), "not_found");
}

#[tokio::test]
async fn paid_package_flow_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.commerce = enabled_commerce(true);
    cfg.website = website();
    cfg.root_repo = Some("main".into());
    let app = test_app_with(cfg, TEST_TOKEN);

    let paid_deb = make_deb("paidapp", "1.0.0", "iphoneos-arm64");
    let free_deb = make_deb("freepkg", "1.0.0", "iphoneos-arm64");
    publish(&app, &paid_deb).await;
    publish(&app, &free_deb).await;

    // 1. Price paidapp through the admin API.
    let res = send_json(
        &app,
        "PUT",
        "/api/v1/repos/main/store/products/paidapp",
        Some(TEST_TOKEN),
        Some(json!({"price_cents": 299})),
    )
    .await;
    assert_eq!(res.status, 200, "{}", res.text());
    let product = &res.json()["product"];
    assert_eq!(product["name"], "paidapp");
    assert_eq!(product["price_cents"], 299);
    assert_eq!(product["currency"], "USD");

    // Admin price validation.
    for (body, expected) in [
        (json!({"price_cents": 0}), 400),
        (json!({"price_cents": 999_999_999u64}), 400),
        (json!({"price_cents": 1, "currency": "EUR"}), 400),
        (json!({"price_cents": "free"}), 400),
    ] {
        let res = send_json(
            &app,
            "PUT",
            "/api/v1/repos/main/store/products/paidapp",
            Some(TEST_TOKEN),
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, expected, "body={body}");
    }
    let missing_pkg = send_json(
        &app,
        "PUT",
        "/api/v1/repos/main/store/products/Not_A_Package",
        Some(TEST_TOKEN),
        Some(json!({"price_cents": 100})),
    )
    .await;
    assert_eq!(missing_pkg.status, 400);

    // 2. Anti-theft: paid package disappears from public indexes and pool.
    let packages = get(&app, "/dists/stable/main/binary-iphoneos-arm64/Packages").await;
    assert_eq!(packages.status, 200);
    let text = packages.text();
    assert!(text.contains("Package: freepkg"));
    assert!(!text.contains("paidapp"));
    let named_packages = get(
        &app,
        "/main/dists/stable/main/binary-iphoneos-arm64/Packages",
    )
    .await;
    assert_eq!(packages.body, named_packages.body);
    for path in [
        "/pool/main/p/paidapp/paidapp_1.0.0_iphoneos-arm64.deb",
        "/main/pool/main/p/paidapp/paidapp_1.0.0_iphoneos-arm64.deb",
    ] {
        let res = get(&app, path).await;
        assert_eq!(res.status, 404, "{path} must not be public");
        assert_eq!(res.content_type(), "application/json");
        assert_hardened(&res);
    }
    let free = get(
        &app,
        "/pool/main/f/freepkg/freepkg_1.0.0_iphoneos-arm64.deb",
    )
    .await;
    assert_eq!(free.status, 200);
    assert_eq!(free.body, free_deb);

    // Website shows the price and hides install/download for the paid package.
    let home = send_read(
        &app,
        req("GET", "/")
            .header("accept", "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(home.status, 200);
    let html = home.text();
    assert!(html.contains("$2.99"), "price shown on home card");
    assert!(html.contains(r#"href="sydia://queue?install=freepkg""#));
    assert!(!html.contains("sydia://queue?install=paidapp"));
    assert!(!html.contains("paidapp_1.0.0_iphoneos-arm64.deb"));
    let paid_page = send_read(
        &app,
        req("GET", "/packages/paidapp")
            .header("accept", "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(paid_page.status, 200);
    let phtml = paid_page.text();
    assert!(phtml.contains("$2.99"));
    assert!(phtml.contains("Paid package"));
    assert!(!phtml.contains("Download .deb"));
    assert!(!phtml.contains("paidapp_1.0.0_iphoneos-arm64.deb"));
    assert!(!phtml.contains("<dt>File</dt>"));
    // The free package keeps its actions.
    let free_page = send_read(
        &app,
        req("GET", "/packages/freepkg")
            .header("accept", "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(free_page.text().contains("Download .deb"));

    // Public catalog.
    let catalog = send_json(&app, "GET", "/store/v1/repos/main/products", None, None).await;
    assert_eq!(catalog.status, 200);
    assert_eq!(catalog.json()["products"][0]["name"], "paidapp");
    assert_eq!(catalog.json()["products"][0]["price_cents"], 299);

    // 3. Accounts.
    let (account_id, account_token) = create_account(&app).await;
    assert!(account_id.starts_with("acc_"));
    assert_eq!(account_token.len(), 64);
    let (other_id, other_token) = create_account(&app).await;
    assert_ne!(account_id, other_id);

    // Auth failures on account endpoints.
    let unauth = send_json(&app, "GET", "/store/v1/me/entitlements", None, None).await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.error_code(), "unauthorized");
    let bad_token = send_json(
        &app,
        "GET",
        "/store/v1/me/entitlements",
        Some("not-a-real-token"),
        None,
    )
    .await;
    assert_eq!(bad_token.status, 401);

    let entitlements = send_json(
        &app,
        "GET",
        "/store/v1/me/entitlements",
        Some(&account_token),
        None,
    )
    .await;
    assert_eq!(entitlements.status, 200);
    assert_eq!(entitlements.json()["account_id"], account_id.as_str());
    assert_eq!(
        entitlements.json()["entitlements"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 4. Order.
    let no_auth_order = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        None,
        Some(json!({"repo": "main", "product": "paidapp"})),
    )
    .await;
    assert_eq!(no_auth_order.status, 401);
    let order_res = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        Some(&account_token),
        Some(json!({"repo": "main", "product": "paidapp"})),
    )
    .await;
    assert_eq!(order_res.status, 201, "{}", order_res.text());
    let order = order_res.json()["order"].clone();
    let order_id = order["id"].as_str().unwrap().to_string();
    assert_eq!(order["status"], "pending");
    assert_eq!(order["amount_cents"], 299);
    assert_eq!(order["currency"], "USD");
    let unknown_product = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        Some(&account_token),
        Some(json!({"repo": "main", "product": "freepkg"})),
    )
    .await;
    assert_eq!(unknown_product.status, 404);

    let fetched = send_json(
        &app,
        "GET",
        &format!("/store/v1/orders/{order_id}"),
        Some(&account_token),
        None,
    )
    .await;
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.json()["order"]["id"], order_id.as_str());
    // Another account cannot read the order.
    let foreign = send_json(
        &app,
        "GET",
        &format!("/store/v1/orders/{order_id}"),
        Some(&other_token),
        None,
    )
    .await;
    assert_eq!(foreign.status, 404);

    // 5. Licensed download is gated.
    let download_uri = "/store/v1/download/main/paidapp/1.0.0/iphoneos-arm64";
    let no_token = get(&app, download_uri).await;
    assert_eq!(no_token.status, 401);
    let not_owned = send_read(
        &app,
        req("GET", download_uri)
            .header("authorization", format!("Bearer {account_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(not_owned.status, 403);
    assert_eq!(not_owned.error_code(), "entitlement_required");
    assert_hardened(&not_owned);
    // Free packages are not served by the store endpoint.
    let free_download = send_read(
        &app,
        req(
            "GET",
            "/store/v1/download/main/freepkg/1.0.0/iphoneos-arm64",
        )
        .header("authorization", format!("Bearer {account_token}"))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(free_download.status, 404);

    // 6. Payment webhook: signature + exact amount + idempotency.
    let webhook_body = json!({
        "order_id": order_id,
        "provider_txn_id": "txn_test_1",
        "amount_cents": 299,
    })
    .to_string();
    let sign = |body: &str| hex::encode(hmac_sha256(WEBHOOK_SECRET.as_bytes(), body.as_bytes()));
    let send_webhook = |signature: Option<String>, body: String| {
        let app = app.clone();
        async move {
            let mut builder = req("POST", "/store/v1/webhooks/payments")
                .header("content-type", "application/json");
            if let Some(signature) = signature {
                builder = builder.header("x-sydia-signature", signature);
            }
            send_read(&app, builder.body(Body::from(body)).unwrap()).await
        }
    };
    // Missing / wrong signature.
    assert_eq!(send_webhook(None, webhook_body.clone()).await.status, 401);
    assert_eq!(
        send_webhook(Some("sha256=deadbeef".into()), webhook_body.clone())
            .await
            .status,
        401
    );
    // Wrong amount is rejected even with a valid signature.
    let wrong_amount = json!({
        "order_id": order_id,
        "provider_txn_id": "txn_underpay",
        "amount_cents": 100,
    })
    .to_string();
    let underpay = send_webhook(Some(sign(&wrong_amount)), wrong_amount).await;
    assert_eq!(underpay.status, 422);
    assert_eq!(underpay.error_code(), "amount_mismatch");
    // Correct payment.
    let paid = send_webhook(
        Some(format!("sha256={}", sign(&webhook_body))),
        webhook_body.clone(),
    )
    .await;
    assert_eq!(paid.status, 200, "{}", paid.text());
    let body = paid.json();
    assert_eq!(body["order"]["status"], "paid");
    assert_eq!(body["order"]["provider_txn_id"], "txn_test_1");
    assert_eq!(body["entitlement"]["product"], "paidapp");
    let receipt = body["entitlement"]["receipt"].clone();

    // Receipt verifies offline with the published Ed25519 key.
    let meta = send_json(&app, "GET", "/store/v1/meta", None, None)
        .await
        .json();
    assert_eq!(meta["enabled"], true);
    assert_eq!(meta["currency"], "USD");
    assert_eq!(meta["webhook_configured"], true);
    let public_key = meta["receipt_public_key"].as_str().unwrap().to_string();
    let parsed: sydia_server::commerce::Receipt = serde_json::from_value(receipt.clone()).unwrap();
    assert!(Commerce::verify_receipt(&parsed, &public_key));
    let mut tampered = parsed.clone();
    tampered.payload.product = "freepkg".into();
    assert!(!Commerce::verify_receipt(&tampered, &public_key));
    let mut bad_sig = parsed.clone();
    bad_sig.signature = "AAAA".into();
    assert!(!Commerce::verify_receipt(&bad_sig, &public_key));

    // Replaying the webhook is idempotent.
    let replay = send_webhook(
        Some(format!("sha256={}", sign(&webhook_body))),
        webhook_body.clone(),
    )
    .await;
    assert_eq!(replay.status, 200);
    assert_eq!(replay.json()["order"]["status"], "paid");

    // 7. Entitlement + licensed download.
    let entitlements = send_json(
        &app,
        "GET",
        "/store/v1/me/entitlements",
        Some(&account_token),
        None,
    )
    .await;
    let list = entitlements.json()["entitlements"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        list.len(),
        1,
        "idempotent payment must not duplicate entitlements"
    );
    assert_eq!(list[0]["product"], "paidapp");
    assert_eq!(list[0]["receipt"]["payload"]["order_id"], order_id.as_str());

    let download = send_read(
        &app,
        req("GET", download_uri)
            .header("authorization", format!("Bearer {account_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(download.status, 200);
    assert_eq!(
        download.content_type(),
        "application/vnd.debian.binary-package"
    );
    assert_eq!(download.body, paid_deb);
    assert_eq!(download.headers.get("cache-control").unwrap(), "no-store");
    assert!(download
        .headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("paidapp_1.0.0_iphoneos-arm64.deb"));

    // Other account / other header-less attempts stay blocked.
    let other_download = send_read(
        &app,
        req("GET", download_uri)
            .header("authorization", format!("Bearer {other_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(other_download.status, 403);
    assert_eq!(other_download.error_code(), "entitlement_required");

    // Already-owned prevents a second order.
    let dup_order = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        Some(&account_token),
        Some(json!({"repo": "main", "product": "paidapp"})),
    )
    .await;
    assert_eq!(dup_order.status, 409);
    assert_eq!(dup_order.error_code(), "already_owned");

    // Admin order listing shows the paid order.
    let admin_orders = send_json(
        &app,
        "GET",
        "/api/v1/repos/main/store/orders",
        Some(TEST_TOKEN),
        None,
    )
    .await;
    assert_eq!(admin_orders.status, 200);
    assert_eq!(admin_orders.json()["orders"][0]["id"], order_id.as_str());
    assert_eq!(admin_orders.json()["orders"][0]["status"], "paid");

    // 8. Removing the price returns the package to the public repo.
    let unpriced = send_json(
        &app,
        "DELETE",
        "/api/v1/repos/main/store/products/paidapp",
        Some(TEST_TOKEN),
        None,
    )
    .await;
    assert_eq!(unpriced.status, 200);
    let packages = get(&app, "/dists/stable/main/binary-iphoneos-arm64/Packages").await;
    assert!(packages.text().contains("Package: paidapp"));
    let public_download = get(
        &app,
        "/pool/main/p/paidapp/paidapp_1.0.0_iphoneos-arm64.deb",
    )
    .await;
    assert_eq!(public_download.status, 200);
    let store_download = send_read(
        &app,
        req("GET", download_uri)
            .header("authorization", format!("Bearer {account_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        store_download.status, 404,
        "unpriced package is no longer a product"
    );
    let delete_missing = send_json(
        &app,
        "DELETE",
        "/api/v1/repos/main/store/products/paidapp",
        Some(TEST_TOKEN),
        None,
    )
    .await;
    assert_eq!(delete_missing.status, 404);
}

#[tokio::test]
async fn simulated_payments_require_explicit_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    // Real webhook mode: simulated payments stay disabled.
    cfg.commerce = enabled_commerce(false);
    let app = test_app_with(cfg, TEST_TOKEN);
    publish(&app, &make_deb("paidapp", "1.0.0", "iphoneos-arm64")).await;
    let res = send_json(
        &app,
        "PUT",
        "/api/v1/repos/main/store/products/paidapp",
        Some(TEST_TOKEN),
        Some(json!({"price_cents": 199})),
    )
    .await;
    assert_eq!(res.status, 200);
    let (_, token) = create_account(&app).await;
    let order = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        Some(&token),
        Some(json!({"repo": "main", "product": "paidapp"})),
    )
    .await
    .json()["order"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let simulated = send_json(
        &app,
        "POST",
        &format!("/store/v1/orders/{order}/simulate-pay"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(simulated.status, 403);
    assert_eq!(simulated.error_code(), "forbidden");
    assert_eq!(
        simulated.json()["error"]["message"],
        "Simulated payments are disabled"
    );

    // A correctly signed provider webhook completes the order instead.
    let body =
        json!({"order_id": order, "provider_txn_id": "txn_x", "amount_cents": 199}).to_string();
    let signature = hex::encode(hmac_sha256(WEBHOOK_SECRET.as_bytes(), body.as_bytes()));
    let paid = send_read(
        &app,
        req("POST", "/store/v1/webhooks/payments")
            .header("content-type", "application/json")
            .header("x-sydia-signature", signature)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(paid.status, 200);
    assert_eq!(paid.json()["order"]["status"], "paid");
    assert_eq!(paid.json()["order"]["simulated"], false);
}

#[derive(Clone, Default)]
struct Captured {
    requests: Arc<Mutex<Vec<(HeaderMap, String)>>>,
}

async fn capture_webhook(
    State(state): State<Captured>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    state
        .requests
        .lock()
        .await
        .push((headers, String::from_utf8_lossy(&body).to_string()));
    StatusCode::OK
}

async fn spawn_capture() -> (String, Captured) {
    let captured = Captured::default();
    let router = Router::new()
        .route("/hook", post(capture_webhook))
        .with_state(captured.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}/hook"), captured)
}

#[tokio::test]
async fn push_service_and_plugins_end_to_end() {
    let (hook_url, captured) = spawn_capture().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path(), 16 * 1024 * 1024);
    cfg.commerce = enabled_commerce(true);
    cfg.plugins = vec![PluginConfig {
        name: "backend".into(),
        repo: "main".into(),
        url: Some(hook_url),
        secret: Some(PLUGIN_SECRET.into()),
        events: vec!["order.paid".into(), "entitlement.granted".into()],
        push_token: Some(PLUGIN_PUSH_TOKEN.into()),
        topics: vec!["dev.sydia.welcome".into(), "dev.sydia.alerts.*".into()],
    }];
    let app = test_app_with(cfg, TEST_TOKEN);

    // --- Push: register devices ------------------------------------------------
    let reg_a = send_json(
        &app,
        "POST",
        "/store/v1/push/devices",
        None,
        Some(json!({"name": "iPhone", "topics": ["dev.sydia.welcome"]})),
    )
    .await;
    assert_eq!(reg_a.status, 201, "{}", reg_a.text());
    let token_a = reg_a.json()["push_token"].as_str().unwrap().to_string();
    assert_eq!(token_a.len(), 64);
    assert_eq!(reg_a.json()["topics"][0], "dev.sydia.welcome");
    let reg_b = send_json(
        &app,
        "POST",
        "/store/v1/push/devices",
        None,
        Some(json!({"name": "iPad", "topics": ["*"]})),
    )
    .await;
    let token_b = reg_b.json()["push_token"].as_str().unwrap().to_string();
    let reg_c = send_json(&app, "POST", "/store/v1/push/devices", None, None).await;
    assert_eq!(reg_c.status, 201);
    let token_c = reg_c.json()["push_token"].as_str().unwrap().to_string();

    // Invalid registrations.
    let bad_topic = send_json(
        &app,
        "POST",
        "/store/v1/push/devices",
        None,
        Some(json!({"topics": ["bad topic!"]})),
    )
    .await;
    assert_eq!(bad_topic.status, 400);
    let bad_wildcard = send_json(
        &app,
        "POST",
        "/store/v1/push/devices",
        None,
        Some(json!({"topics": ["dev.*"]})),
    )
    .await;
    assert_eq!(bad_wildcard.status, 400);

    // Update A's topics with its device token.
    let update = send_json(
        &app,
        "PUT",
        "/store/v1/push/devices/topics",
        Some(&token_a),
        Some(json!({"topics": ["dev.sydia.welcome", "dev.sydia.extra"]})),
    )
    .await;
    assert_eq!(update.status, 200);
    assert_eq!(update.json()["topics"].as_array().unwrap().len(), 2);
    let bad_update = send_json(
        &app,
        "PUT",
        "/store/v1/push/devices/topics",
        Some("wrong-token"),
        Some(json!({"topics": []})),
    )
    .await;
    assert_eq!(bad_update.status, 401);

    let poll = |token: String, after: u64, wait: u64| {
        let app = app.clone();
        async move {
            send_read(
                &app,
                req(
                    "GET",
                    &format!("/store/v1/push/messages?after={after}&wait={wait}"),
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
        }
    };

    // Unauthenticated poll.
    let unauth_poll = get(&app, "/store/v1/push/messages").await;
    assert_eq!(unauth_poll.status, 401);
    assert_hardened(&unauth_poll);

    // No messages yet.
    assert_eq!(
        poll(token_a.clone(), 0, 0).await.json()["messages"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Broadcast notification (no topic).
    let sent = send_json(
        &app,
        "POST",
        "/api/v1/repos/main/push/notifications",
        Some(TEST_TOKEN),
        Some(json!({"title": "Hello", "body": "From the Sydia team"})),
    )
    .await;
    assert_eq!(sent.status, 201, "{}", sent.text());
    assert_eq!(sent.json()["message"]["seq"], 1);
    assert_eq!(sent.json()["message"]["topic"], Value::Null);
    for token in [&token_a, &token_b, &token_c] {
        let msgs = poll(token.clone(), 0, 0).await.json()["messages"].clone();
        assert_eq!(msgs.as_array().unwrap().len(), 1);
        assert_eq!(msgs[0]["seq"], 1);
        assert_eq!(msgs[0]["title"], "Hello");
    }

    // Targeted notification to dev.sydia.welcome.
    let targeted = send_json(
        &app,
        "POST",
        "/api/v1/repos/main/push/notifications",
        Some(TEST_TOKEN),
        Some(json!({
            "topic": "dev.sydia.welcome",
            "title": "Welcome 1.0.1",
            "body": "A new version is available",
            "data": {"version": "1.0.1"}
        })),
    )
    .await;
    assert_eq!(targeted.status, 201);
    assert_eq!(targeted.json()["message"]["seq"], 2);
    let a_msgs = poll(token_a.clone(), 1, 0).await.json()["messages"].clone();
    assert_eq!(a_msgs.as_array().unwrap().len(), 1);
    assert_eq!(a_msgs[0]["seq"], 2);
    assert_eq!(a_msgs[0]["data"]["version"], "1.0.1");
    // Wildcard device receives it, unsubscribed device does not.
    assert_eq!(
        poll(token_b.clone(), 1, 0).await.json()["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        poll(token_c.clone(), 1, 0).await.json()["messages"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // Cursor: polling after=2 returns nothing.
    assert_eq!(
        poll(token_a.clone(), 2, 0).await.json()["messages"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Admin push validation.
    for body in [
        json!({"title": "", "body": "x"}),
        json!({"title": "x", "body": "x".repeat(1001)}),
        json!({"title": "x", "body": "y", "data": [1, 2, 3]}),
        json!({"title": "x", "body": "y", "extra": true}),
    ] {
        let res = send_json(
            &app,
            "POST",
            "/api/v1/repos/main/push/notifications",
            Some(TEST_TOKEN),
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, 400, "body={body}");
    }
    // Push endpoints require the admin token.
    let push_unauth = send_json(
        &app,
        "POST",
        "/api/v1/repos/main/push/notifications",
        None,
        Some(json!({"title": "x", "body": "y"})),
    )
    .await;
    assert_eq!(push_unauth.status, 401);

    // --- Plugin push API ---------------------------------------------------------
    let plugin_push = |name: &str, token: &str, body: Value| {
        let app = app.clone();
        let name = name.to_string();
        let token = token.to_string();
        async move {
            let mut builder = req("POST", &format!("/store/v1/plugins/{name}/push"))
                .header("content-type", "application/json");
            if !token.is_empty() {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            send_read(&app, builder.body(Body::from(body.to_string())).unwrap()).await
        }
    };
    let plugin_body = json!({
        "topic": "dev.sydia.welcome",
        "title": "Plugin update",
        "body": "Sent by the package backend"
    });
    assert_eq!(
        plugin_push("backend", "", plugin_body.clone()).await.status,
        401
    );
    assert_eq!(
        plugin_push("backend", "wrong-token", plugin_body.clone())
            .await
            .status,
        401
    );
    assert_eq!(
        plugin_push("unknown", PLUGIN_PUSH_TOKEN, plugin_body.clone())
            .await
            .status,
        401
    );
    let disallowed = plugin_push(
        "backend",
        PLUGIN_PUSH_TOKEN,
        json!({"topic": "dev.sydia.other", "title": "x", "body": "y"}),
    )
    .await;
    assert_eq!(disallowed.status, 403);
    assert_eq!(disallowed.error_code(), "topic_not_allowed");
    // "*" is not in the plugin's allow-list either.
    let star = plugin_push(
        "backend",
        PLUGIN_PUSH_TOKEN,
        json!({"topic": "*", "title": "x", "body": "y"}),
    )
    .await;
    assert_eq!(star.status, 403);
    let plugin_ok = plugin_push("backend", PLUGIN_PUSH_TOKEN, plugin_body).await;
    assert_eq!(plugin_ok.status, 201, "{}", plugin_ok.text());
    assert_eq!(plugin_ok.json()["message"]["seq"], 3);
    let a_msgs = poll(token_a.clone(), 2, 0).await.json()["messages"].clone();
    assert_eq!(a_msgs.as_array().unwrap().len(), 1);
    assert_eq!(a_msgs[0]["seq"], 3);
    assert_eq!(a_msgs[0]["title"], "Plugin update");
    assert_eq!(
        poll(token_c.clone(), 2, 0).await.json()["messages"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Prefix wildcard topic allowed by "dev.sydia.alerts.*".
    let prefix_ok = plugin_push(
        "backend",
        PLUGIN_PUSH_TOKEN,
        json!({"topic": "dev.sydia.alerts.critical", "title": "Alert", "body": "x"}),
    )
    .await;
    assert_eq!(prefix_ok.status, 201);

    // --- Long polling ------------------------------------------------------------
    let waiting = {
        let app = app.clone();
        let token = token_b.clone();
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let res = send_read(
                &app,
                req("GET", "/store/v1/push/messages?after=4&wait=5")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            (res, started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    let broadcast = send_json(
        &app,
        "POST",
        "/api/v1/repos/main/push/notifications",
        Some(TEST_TOKEN),
        Some(json!({"title": "Wake up", "body": "long poll"})),
    )
    .await;
    assert_eq!(broadcast.status, 201);
    assert_eq!(broadcast.json()["message"]["seq"], 5);
    let (woken, elapsed) = waiting.await.unwrap();
    assert_eq!(woken.status, 200);
    let msgs = woken.json()["messages"].clone();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    assert_eq!(msgs[0]["seq"], 5);
    assert!(
        elapsed < Duration::from_secs(4),
        "long poll woke promptly: {elapsed:?}"
    );

    // --- Plugin webhooks on commerce events ---------------------------------------
    let deb = make_deb("paidapp", "1.0.0", "iphoneos-arm64");
    publish(&app, &deb).await;
    let priced = send_json(
        &app,
        "PUT",
        "/api/v1/repos/main/store/products/paidapp",
        Some(TEST_TOKEN),
        Some(json!({"price_cents": 499})),
    )
    .await;
    assert_eq!(priced.status, 200);
    let (_, account_token) = create_account(&app).await;
    let order_id = send_json(
        &app,
        "POST",
        "/store/v1/orders",
        Some(&account_token),
        Some(json!({"repo": "main", "product": "paidapp"})),
    )
    .await
    .json()["order"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let paid = send_json(
        &app,
        "POST",
        &format!("/store/v1/orders/{order_id}/simulate-pay"),
        Some(&account_token),
        None,
    )
    .await;
    assert_eq!(paid.status, 200, "{}", paid.text());
    assert_eq!(paid.json()["order"]["simulated"], true);

    // Wait for the two webhook deliveries (order.paid + entitlement.granted).
    let mut received = Vec::new();
    for _ in 0..60 {
        let captured_now = captured.requests.lock().await.clone();
        if captured_now.len() >= 2 {
            received = captured_now;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        received.len(),
        2,
        "expected order.paid and entitlement.granted webhooks"
    );
    let mut events = Vec::new();
    for (headers, body) in &received {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let event = header("x-sydia-event");
        assert_eq!(header("x-sydia-plugin"), "backend");
        let expected_sig = format!(
            "sha256={}",
            hex::encode(hmac_sha256(PLUGIN_SECRET.as_bytes(), body.as_bytes()))
        );
        assert_eq!(header("x-sydia-signature"), expected_sig, "event {event}");
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["event"], event.as_str());
        assert_eq!(json["repo"], "main");
        match event.as_str() {
            "order.paid" => {
                assert_eq!(json["order"]["id"], order_id.as_str());
                assert_eq!(json["order"]["amount_cents"], 499);
            }
            "entitlement.granted" => {
                assert_eq!(json["entitlement"]["product"], "paidapp");
                assert_eq!(json["entitlement"]["order_id"], order_id.as_str());
                assert!(json["entitlement"]["receipt"]["signature"].is_string());
            }
            other => panic!("unexpected event {other}"),
        }
        events.push(event);
    }
    events.sort();
    assert_eq!(events, vec!["entitlement.granted", "order.paid"]);

    // --- Device unregister --------------------------------------------------------
    let deleted = send_read(
        &app,
        req("DELETE", "/store/v1/push/devices")
            .header("authorization", format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(deleted.status, 200);
    assert_eq!(poll(token_a.clone(), 0, 0).await.status, 401);
    assert_eq!(poll(token_a, 0, 0).await.status, 401);
}

#[test]
fn config_validates_commerce_and_plugins() {
    use sydia_server::config::Config;
    let base = r#"
data_dir = "/tmp/sydia-commerce-config"
[[repos]]
name = "main"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64"]
"#;
    // Disabled by default, no secret needed.
    let cfg = Config::from_toml_str(base).unwrap();
    assert!(!cfg.commerce.enabled);
    assert_eq!(cfg.commerce.currency, "USD");
    assert!(cfg.plugins.is_empty());

    // Enabling requires a webhook secret unless simulated payments are allowed.
    let bad = format!("{base}\n[commerce]\nenabled = true\n");
    assert!(Config::from_toml_str(&bad).is_err());
    let simulated = format!(
        "{base}\n[commerce]\nenabled = true\nallow_simulated_payments = true\ncurrency = \"EUR\"\n"
    );
    let cfg = Config::from_toml_str(&simulated).unwrap();
    assert!(cfg.commerce.enabled);
    assert_eq!(cfg.commerce.currency, "EUR");
    // Short secrets and bad currencies are rejected.
    assert!(Config::from_toml_str(&format!(
        "{base}\n[commerce]\nenabled = true\npayment_webhook_secret = \"short\"\n"
    ))
    .is_err());
    assert!(Config::from_toml_str(&format!(
        "{base}\n[commerce]\nenabled = true\nallow_simulated_payments = true\ncurrency = \"usd\"\n"
    ))
    .is_err());
    let good = format!(
        "{base}\n[commerce]\nenabled = true\npayment_webhook_secret = \"{}\"\n",
        "s".repeat(40)
    );
    let cfg = Config::from_toml_str(&good).unwrap();
    assert!(cfg.commerce.enabled);

    // Plugins.
    let plugin_ok = format!(
        "{good}\n[[plugins]]\nname = \"backend\"\nrepo = \"main\"\nurl = \"https://backend.example/hook\"\nsecret = \"{}\"\npush_token = \"{}\"\ntopics = [\"dev.sydia.welcome\", \"alerts.*\"]\n",
        "p".repeat(20),
        "t".repeat(32)
    );
    let cfg = Config::from_toml_str(&plugin_ok).unwrap();
    assert_eq!(cfg.plugins.len(), 1);
    assert_eq!(
        cfg.plugins[0].events,
        vec!["order.paid", "entitlement.granted"]
    );

    for bad in [
        // unknown repo
        "name = \"backend\"\nrepo = \"nope\"\nurl = \"https://b.example/h\"\nsecret = \"pppppppppppppppp\"",
        // http on non-loopback
        "name = \"backend\"\nrepo = \"main\"\nurl = \"http://b.example/h\"\nsecret = \"pppppppppppppppp\"",
        // missing secret with url
        "name = \"backend\"\nrepo = \"main\"\nurl = \"https://b.example/h\"",
        // unknown event
        "name = \"backend\"\nrepo = \"main\"\nurl = \"https://b.example/h\"\nsecret = \"pppppppppppppppp\"\nevents = [\"order.refunded\"]",
        // push token without topics
        "name = \"backend\"\nrepo = \"main\"\npush_token = \"tttttttttttttttttttttttttttttttt\"",
        // bad topic
        "name = \"backend\"\nrepo = \"main\"\npush_token = \"tttttttttttttttttttttttttttttttt\"\ntopics = [\"bad topic\"]",
        // invalid plugin name
        "name = \"Bad Name\"\nrepo = \"main\"",
    ] {
        let toml = format!("{good}\n[[plugins]]\n{bad}\n");
        assert!(Config::from_toml_str(&toml).is_err(), "expected rejection:\n{bad}");
    }
    // Loopback http with url + secret + inbound push is accepted.
    let local = format!(
        "{good}\n[[plugins]]\nname = \"local\"\nrepo = \"main\"\nurl = \"http://127.0.0.1:9001/hook\"\nsecret = \"{}\"\npush_token = \"{}\"\ntopics = [\"dev.sydia.welcome\"]\n",
        "p".repeat(20),
        "t".repeat(32)
    );
    assert!(Config::from_toml_str(&local).is_ok());
}
