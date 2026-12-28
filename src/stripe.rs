//! Stripe Checkout adapter and Stripe webhook signature verification.
//!
//! When `commerce.payment_provider = "stripe"` the server creates a Checkout
//! Session for every order (`POST /store/v1/orders` returns `checkout_url`) and
//! completes orders from `POST /store/v1/webhooks/stripe` after verifying the
//! `Stripe-Signature` header (HMAC-SHA256 over `"{timestamp}.{raw_body}"`,
//! timestamp tolerance 300 seconds by default).
//!
//! The adapter only needs an HTTPS JSON API; `stripe_api_base` exists so tests
//! can point at a local mock Stripe server.

use crate::commerce::hmac_sha256;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde_json::{json, Value};
use std::time::Duration;
use subtle::ConstantTimeEq;

pub const STRIPE_API_BASE: &str = "https://api.stripe.com";
pub const WEBHOOK_TOLERANCE_SECONDS: i64 = 300;

#[derive(Debug, Clone)]
pub struct StripeSettings {
    pub secret_key: String,
    pub webhook_secret: String,
    pub success_url: String,
    pub cancel_url: String,
    pub api_base: String,
}

pub struct CheckoutRequest<'a> {
    pub order_id: &'a str,
    pub account_id: &'a str,
    pub repo: &'a str,
    pub product: &'a str,
    pub product_title: &'a str,
    pub amount_cents: u64,
    pub currency: &'a str,
}

pub struct CheckoutSession {
    pub id: String,
    pub url: String,
}

/// Replace the `{order_id}` placeholder in a configured redirect URL.
pub fn expand_redirect_url(template: &str, order_id: &str) -> String {
    template.replace("{order_id}", order_id)
}

/// Create a Stripe Checkout Session for a pending order.
///
/// The order id is used both as `client_reference_id`/metadata and as the
/// `Idempotency-Key`, so a retried request can never create two sessions for
/// the same order.
pub async fn create_checkout_session(
    settings: &StripeSettings,
    request: &CheckoutRequest<'_>,
) -> Result<CheckoutSession, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "could not initialize HTTP client".to_string())?;

    let title: String = request.product_title.chars().take(250).collect();
    let currency = request.currency.to_ascii_lowercase();
    let success_url = expand_redirect_url(&settings.success_url, request.order_id);
    let cancel_url = expand_redirect_url(&settings.cancel_url, request.order_id);
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("mode", "payment")
        .append_pair("client_reference_id", request.order_id)
        .append_pair("success_url", &success_url)
        .append_pair("cancel_url", &cancel_url)
        .append_pair("line_items[0][quantity]", "1")
        .append_pair("line_items[0][price_data][currency]", &currency)
        .append_pair(
            "line_items[0][price_data][unit_amount]",
            &request.amount_cents.to_string(),
        )
        .append_pair("line_items[0][price_data][product_data][name]", &title)
        .append_pair("metadata[order_id]", request.order_id)
        .append_pair("metadata[account_id]", request.account_id)
        .append_pair("metadata[repo]", request.repo)
        .append_pair("metadata[product]", request.product)
        .append_pair("payment_intent_data[metadata][order_id]", request.order_id)
        .finish();

    let mut headers = HeaderMap::new();
    let auth = HeaderValue::from_str(&format!("Bearer {}", settings.secret_key))
        .map_err(|_| "invalid Stripe secret key".to_string())?;
    headers.insert(AUTHORIZATION, auth);
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static(concat!("sydia-server/", env!("CARGO_PKG_VERSION"))),
    );
    let idempotency = HeaderValue::from_str(request.order_id)
        .map_err(|_| "invalid order id for idempotency key".to_string())?;
    headers.insert("idempotency-key", idempotency);

    let url = format!("{}/v1/checkout/sessions", settings.api_base);
    let response = client
        .post(&url)
        .headers(headers)
        .body(form)
        .send()
        .await
        .map_err(|_| "Stripe API request failed".to_string())?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(|message| message.chars().take(200).collect::<String>())
            })
            .unwrap_or_default();
        return Err(format!(
            "Stripe API returned HTTP {}: {}",
            status.as_u16(),
            detail
        ));
    }
    let body: Value =
        serde_json::from_str(&text).map_err(|_| "invalid Stripe API response".to_string())?;
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| id.starts_with("cs_") && id.len() <= 255)
        .ok_or_else(|| "Stripe API response has no session id".to_string())?
        .to_string();
    let checkout_url = body
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| url.starts_with("https://") && url.len() <= 2048)
        .ok_or_else(|| "Stripe API response has no checkout URL".to_string())?
        .to_string();
    Ok(CheckoutSession {
        id,
        url: checkout_url,
    })
}

/// Verify a `Stripe-Signature` header.
///
/// Format: `t=<unix timestamp>,v1=<hex HMAC-SHA256>[,v1=…]` where the signed
/// payload is `"{t}.{raw_body}"` with the webhook signing secret. Multiple
/// `v1` signatures are supported (Stripe sends several during secret
/// rotation). A zero `tolerance_seconds` disables the timestamp check.
pub fn verify_webhook_signature(
    secret: &str,
    header: &str,
    body: &[u8],
    now_unix: i64,
    tolerance_seconds: i64,
) -> bool {
    if secret.is_empty() || header.is_empty() {
        return false;
    }
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<&str> = Vec::new();
    for part in header.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key.trim() {
            "t" => timestamp = value.trim().parse::<i64>().ok(),
            "v1" => signatures.push(value.trim()),
            _ => {}
        }
    }
    let Some(timestamp) = timestamp else {
        return false;
    };
    if tolerance_seconds > 0 {
        let age = now_unix.saturating_sub(timestamp).abs();
        if age > tolerance_seconds {
            return false;
        }
    }
    if signatures.is_empty() {
        return false;
    }
    let mut signed = Vec::with_capacity(24 + body.len());
    signed.extend_from_slice(timestamp.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    let expected = hex::encode(hmac_sha256(secret.as_bytes(), &signed));
    signatures.iter().any(|signature| {
        let candidate = signature.to_ascii_lowercase();
        candidate.len() == expected.len()
            && bool::from(candidate.as_bytes().ct_eq(expected.as_bytes()))
    })
}

/// Build a `Stripe-Signature` header value (used by tests and local adapters).
pub fn sign_webhook(secret: &str, body: &[u8], timestamp: i64) -> String {
    let mut signed = Vec::with_capacity(24 + body.len());
    signed.extend_from_slice(timestamp.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(hmac_sha256(secret.as_bytes(), &signed))
    )
}

/// Summary of a verified Stripe webhook event relevant to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StripeEvent {
    /// A completed Checkout Session that should mark an order paid.
    CheckoutPaid {
        order_id: String,
        provider_txn_id: String,
        amount_cents: u64,
        currency: String,
    },
    /// A recognised but non-fulfilling event (ignored with 200).
    Ignored,
}

/// Parse a Stripe event payload. Returns `Err` for malformed fulfilling events
/// (missing order reference, non-paid session, bad amount/currency shape).
pub fn parse_event(body: &[u8]) -> Result<StripeEvent, String> {
    let event: Value =
        serde_json::from_slice(body).map_err(|_| "malformed Stripe event".to_string())?;
    let event_type = event.get("type").and_then(Value::as_str).unwrap_or("");
    let object = event
        .pointer("/data/object")
        .and_then(Value::as_object)
        .ok_or_else(|| "Stripe event has no data.object".to_string())?;
    let fulfilling = matches!(
        event_type,
        "checkout.session.completed" | "checkout.session.async_payment_succeeded"
    );
    if !fulfilling {
        return Ok(StripeEvent::Ignored);
    }
    // Card payments are paid immediately; delayed methods only fulfil once
    // payment_status is "paid".
    let payment_status = object
        .get("payment_status")
        .and_then(Value::as_str)
        .unwrap_or("");
    if payment_status != "paid" {
        return Ok(StripeEvent::Ignored);
    }
    let order_id = object
        .get("client_reference_id")
        .and_then(Value::as_str)
        .or_else(|| {
            object
                .get("metadata")
                .and_then(|metadata| metadata.get("order_id"))
                .and_then(Value::as_str)
        })
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .ok_or_else(|| "Stripe event has no order reference".to_string())?
        .to_string();
    let amount_cents = object
        .get("amount_total")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Stripe event has no amount_total".to_string())?;
    let currency = object
        .get("currency")
        .and_then(Value::as_str)
        .filter(|c| c.len() == 3)
        .ok_or_else(|| "Stripe event has no currency".to_string())?
        .to_ascii_uppercase();
    let provider_txn_id = object
        .get("payment_intent")
        .and_then(Value::as_str)
        .or_else(|| {
            object
                .get("payment_intent")
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
        })
        .or_else(|| object.get("id").and_then(Value::as_str))
        .filter(|id| !id.is_empty() && id.len() <= 200)
        .map(str::to_string);
    let provider_txn_id = match provider_txn_id {
        Some(id) => id,
        None => return Err("Stripe event has no transaction id".to_string()),
    };
    Ok(StripeEvent::CheckoutPaid {
        order_id,
        provider_txn_id,
        amount_cents,
        currency,
    })
}

/// A tiny JSON view of a Stripe event used by tests / diagnostics.
pub fn event_summary(event: &StripeEvent) -> Value {
    match event {
        StripeEvent::CheckoutPaid {
            order_id,
            provider_txn_id,
            amount_cents,
            currency,
        } => json!({
            "type": "checkout_paid",
            "order_id": order_id,
            "provider_txn_id": provider_txn_id,
            "amount_cents": amount_cents,
            "currency": currency,
        }),
        StripeEvent::Ignored => json!({ "type": "ignored" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_test_0123456789abcdef";

    #[test]
    fn webhook_signature_round_trip() {
        let body = br#"{"id":"evt_1","type":"checkout.session.completed"}"#;
        let now = 1_700_000_000;
        let header = sign_webhook(SECRET, body, now);
        assert!(verify_webhook_signature(SECRET, &header, body, now, 300));
        assert!(verify_webhook_signature(
            SECRET,
            &header,
            body,
            now + 299,
            300
        ));
        // Stale timestamp.
        assert!(!verify_webhook_signature(
            SECRET,
            &header,
            body,
            now + 301,
            300
        ));
        // Wrong body / secret.
        assert!(!verify_webhook_signature(SECRET, &header, b"{}", now, 300));
        assert!(!verify_webhook_signature(
            "whsec_other",
            &header,
            body,
            now,
            300
        ));
        // Multiple v1 signatures (secret rotation).
        let rotated = format!(
            "t={now},v1=deadbeef,v1={}",
            sign_webhook(SECRET, body, now).split("v1=").nth(1).unwrap()
        );
        assert!(verify_webhook_signature(SECRET, &rotated, body, now, 300));
        // Malformed headers.
        for bad in ["", "v1=abc", "t=abc,v1=abc", "t=123", "garbage"] {
            assert!(!verify_webhook_signature(SECRET, bad, body, now, 300));
        }
    }

    #[test]
    fn parses_fulfilling_and_ignored_events() {
        let paid = json!({
            "id": "evt_1",
            "type": "checkout.session.completed",
            "data": { "object": {
                "id": "cs_test_1",
                "payment_status": "paid",
                "amount_total": 299,
                "currency": "usd",
                "client_reference_id": "ord_123",
                "payment_intent": "pi_123"
            }}
        });
        assert_eq!(
            parse_event(paid.to_string().as_bytes()).unwrap(),
            StripeEvent::CheckoutPaid {
                order_id: "ord_123".into(),
                provider_txn_id: "pi_123".into(),
                amount_cents: 299,
                currency: "USD".into(),
            }
        );
        // Unpaid async session is ignored, not fulfilled.
        let unpaid = json!({
            "type": "checkout.session.completed",
            "data": { "object": { "payment_status": "unpaid", "amount_total": 299, "currency": "usd", "client_reference_id": "ord_123" } }
        });
        assert_eq!(
            parse_event(unpaid.to_string().as_bytes()).unwrap(),
            StripeEvent::Ignored
        );
        // Unrelated event types are ignored.
        let other = json!({"type": "customer.created", "data": {"object": {"id": "cus_1"}}});
        assert_eq!(
            parse_event(other.to_string().as_bytes()).unwrap(),
            StripeEvent::Ignored
        );
        // Expired / missing fields.
        assert!(parse_event(b"not json").is_err());
        let missing = json!({"type": "checkout.session.completed", "data": {"object": {"payment_status": "paid"}}});
        assert!(parse_event(missing.to_string().as_bytes()).is_err());
        // Metadata fallback when client_reference_id is absent.
        let metadata = json!({
            "type": "checkout.session.async_payment_succeeded",
            "data": { "object": {
                "id": "cs_2", "payment_status": "paid", "amount_total": 500, "currency": "eur",
                "metadata": {"order_id": "ord_meta"}, "payment_intent": {"id": "pi_obj"}
            }}
        });
        assert_eq!(
            parse_event(metadata.to_string().as_bytes()).unwrap(),
            StripeEvent::CheckoutPaid {
                order_id: "ord_meta".into(),
                provider_txn_id: "pi_obj".into(),
                amount_cents: 500,
                currency: "EUR".into(),
            }
        );
    }

    #[test]
    fn expands_redirect_placeholders() {
        assert_eq!(
            expand_redirect_url("https://sydia.dev/account?order={order_id}", "ord_1"),
            "https://sydia.dev/account?order=ord_1"
        );
        assert_eq!(
            expand_redirect_url("https://sydia.dev/store", "ord_1"),
            "https://sydia.dev/store"
        );
    }
}
