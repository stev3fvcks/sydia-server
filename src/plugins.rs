//! Outbound plugin webhooks and inbound plugin push authorization.
//!
//! A plugin is configured with `[[plugins]]` in `sydia-server.toml`. When an
//! event fires (`order.paid`, `entitlement.granted`) the server POSTs a JSON
//! body to the plugin's `url` with:
//!
//! * `X-Sydia-Event: <event>`
//! * `X-Sydia-Plugin: <name>`
//! * `X-Sydia-Signature: sha256=<hex(HMAC-SHA256(secret, raw_body))>`
//!
//! Redirects are not followed and delivery is attempted up to three times with
//! a short backoff. Failures are logged and never fail the commerce request.
//!
//! A plugin that also configures `push_token` (and allowed `topics`) can send
//! push notifications through `POST /store/v1/plugins/{name}/push` using the
//! plugin's own bearer token instead of the admin token.

use crate::commerce::hmac_sha256;
use crate::config::PluginConfig;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
struct RuntimePlugin {
    name: String,
    repo: String,
    url: Option<String>,
    secret: Option<String>,
    events: Vec<String>,
    push_token: Option<String>,
    topics: Vec<String>,
}

/// Result of authenticating an inbound plugin push request.
#[derive(Debug, Clone)]
pub struct PluginPushGrant {
    pub plugin: String,
    pub repo: String,
    pub topics: Vec<String>,
}

#[derive(Clone)]
pub struct PluginDispatcher {
    plugins: Arc<Vec<RuntimePlugin>>,
    client: reqwest::Client,
}

const DELIVERY_ATTEMPTS: u32 = 3;

impl PluginDispatcher {
    pub fn new(configs: &[PluginConfig]) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            // Never follow redirects: a webhook target may only receive the
            // events the operator configured it for.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let plugins = configs
            .iter()
            .map(|p| RuntimePlugin {
                name: p.name.clone(),
                repo: p.repo.clone(),
                url: p.url.clone(),
                secret: p.secret.clone(),
                events: p.events.clone(),
                push_token: p.push_token.clone(),
                topics: p.topics.clone(),
            })
            .collect();
        PluginDispatcher {
            plugins: Arc::new(plugins),
            client,
        }
    }

    pub fn count(&self) -> usize {
        self.plugins.len()
    }

    /// Queue an event for every plugin of `repo` subscribed to it. Delivery
    /// happens asynchronously; this function never blocks or fails.
    pub fn emit(&self, event: &'static str, repo: &str, mut payload: Value) {
        let matching: Vec<RuntimePlugin> = self
            .plugins
            .iter()
            .filter(|p| p.url.is_some() && p.repo == repo && p.events.iter().any(|e| e == event))
            .cloned()
            .collect();
        if matching.is_empty() {
            return;
        }
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("event".to_string(), json!(event));
            obj.insert("repo".to_string(), json!(repo));
            obj.insert(
                "delivered_at".to_string(),
                json!(chrono::Utc::now().to_rfc3339()),
            );
        }
        let body = payload.to_string();
        for plugin in matching {
            let client = self.client.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let delivered = deliver(&client, &plugin, event, &body).await;
                if !delivered {
                    tracing::warn!(
                        plugin = %plugin.name,
                        event,
                        "plugin webhook delivery failed after retries"
                    );
                }
            });
        }
    }

    /// Authenticate an inbound plugin push request (constant-time token check)
    /// and return the plugin's repository and allowed topics.
    pub fn authorize_push(&self, name: &str, token: &str) -> Option<PluginPushGrant> {
        let plugin = self.plugins.iter().find(|p| p.name == name)?;
        let expected = plugin.push_token.as_deref()?;
        if token.is_empty()
            || token.len() != expected.len()
            || !bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
        {
            return None;
        }
        Some(PluginPushGrant {
            plugin: plugin.name.clone(),
            repo: plugin.repo.clone(),
            topics: plugin.topics.clone(),
        })
    }
}

fn sign(secret: &str, body: &str) -> String {
    format!(
        "sha256={}",
        hex::encode(hmac_sha256(secret.as_bytes(), body.as_bytes()))
    )
}

async fn deliver(
    client: &reqwest::Client,
    plugin: &RuntimePlugin,
    event: &str,
    body: &str,
) -> bool {
    let (Some(url), Some(secret)) = (plugin.url.as_deref(), plugin.secret.as_deref()) else {
        return false;
    };
    let signature = sign(secret, body);
    for attempt in 0..DELIVERY_ATTEMPTS {
        let result = client
            .post(url)
            .header("Content-Type", "application/json")
            .header(
                "User-Agent",
                concat!("sydia-server/", env!("CARGO_PKG_VERSION")),
            )
            .header("X-Sydia-Event", event)
            .header("X-Sydia-Plugin", plugin.name.as_str())
            .header("X-Sydia-Signature", signature.as_str())
            .body(body.to_string())
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => {
                tracing::info!(
                    plugin = %plugin.name,
                    event,
                    status = response.status().as_u16(),
                    "plugin webhook delivered"
                );
                return true;
            }
            Ok(response) => {
                tracing::warn!(
                    plugin = %plugin.name,
                    event,
                    status = response.status().as_u16(),
                    attempt = attempt + 1,
                    "plugin webhook returned a non-success status"
                );
            }
            Err(error) => {
                tracing::warn!(
                    plugin = %plugin.name,
                    event,
                    attempt = attempt + 1,
                    error = %error,
                    "plugin webhook request failed"
                );
            }
        }
        if attempt + 1 < DELIVERY_ATTEMPTS {
            let delay = if attempt == 0 { 300 } else { 1500 };
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PluginConfig;

    fn plugin() -> PluginConfig {
        PluginConfig {
            name: "my-backend".into(),
            repo: "main".into(),
            url: None,
            secret: None,
            events: vec!["order.paid".into()],
            push_token: Some("plugin-token-0123456789abcdef".into()),
            topics: vec!["dev.sydia.welcome".into(), "alerts.*".into()],
        }
    }

    #[test]
    fn signature_is_hmac_sha256_hex() {
        let sig = sign("secret", "{\"a\":1}");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert_ne!(sig, sign("secret", "{\"a\":2}"));
        assert_ne!(sig, sign("other", "{\"a\":1}"));
    }

    #[test]
    fn inbound_push_requires_matching_token_and_plugin() {
        let dispatcher = PluginDispatcher::new(&[plugin()]);
        let ok = dispatcher
            .authorize_push("my-backend", "plugin-token-0123456789abcdef")
            .expect("valid token");
        assert_eq!(ok.repo, "main");
        assert_eq!(ok.topics, vec!["dev.sydia.welcome", "alerts.*"]);
        assert!(dispatcher.authorize_push("my-backend", "wrong").is_none());
        assert!(dispatcher
            .authorize_push("other", "plugin-token-0123456789abcdef")
            .is_none());
        assert!(dispatcher.authorize_push("my-backend", "").is_none());
    }

    #[test]
    fn topic_allow_list_respects_prefix_wildcards() {
        use crate::commerce::plugin_topic_allowed;
        let allowed = vec!["dev.sydia.welcome".to_string(), "alerts.*".to_string()];
        assert!(plugin_topic_allowed(&allowed, "dev.sydia.welcome"));
        assert!(!plugin_topic_allowed(&allowed, "dev.sydia.other"));
        assert!(plugin_topic_allowed(&allowed, "alerts"));
        assert!(plugin_topic_allowed(&allowed, "alerts.critical"));
        assert!(!plugin_topic_allowed(&allowed, "alertsx"));
        assert!(plugin_topic_allowed(&["*".to_string()], "anything"));
    }
}
