//! Shared application state: validated config, on-disk store and the admin
//! token digest (never the plaintext token).

use crate::commerce::Commerce;
use crate::config::{Config, ConfigError};
use crate::plugins::PluginDispatcher;
use crate::store::{Store, StoreError};
use crate::token::{validate_token, TokenDigest, TokenError};
use std::sync::Arc;
use tokio::sync::Notify;

/// Failure to construct [`AppState`].
#[derive(Debug)]
pub enum StateError {
    Config(ConfigError),
    Token(TokenError),
    Store(StoreError),
    Commerce(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::Config(e) => write!(f, "invalid configuration: {e}"),
            StateError::Token(e) => write!(f, "invalid admin token: {e}"),
            StateError::Store(e) => write!(f, "{e}"),
            StateError::Commerce(e) => write!(f, "commerce: {e}"),
        }
    }
}

impl std::error::Error for StateError {}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    config: Config,
    store: Arc<Store>,
    token: TokenDigest,
    commerce: Arc<Commerce>,
    plugins: Arc<PluginDispatcher>,
    push_notify: Arc<Notify>,
}

impl AppState {
    /// Validate the configuration and admin token, create the on-disk layout
    /// and return shared state. The plaintext `token` is hashed immediately
    /// and not retained.
    pub fn new(config: Config, token: &str) -> Result<Self, StateError> {
        validate_token(token).map_err(StateError::Token)?;
        config.validate().map_err(StateError::Config)?;
        let store = Store::open(&config).map_err(StateError::Store)?;
        let commerce = Commerce::open(&config.data_dir, &config.commerce)
            .map_err(|e| StateError::Commerce(e.to_string()))?;
        let plugins = PluginDispatcher::new(&config.plugins);
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                store,
                token: TokenDigest::new(token),
                commerce: Arc::new(commerce),
                plugins: Arc::new(plugins),
                push_notify: Arc::new(Notify::new()),
            }),
        })
    }

    pub fn commerce(&self) -> &Arc<Commerce> {
        &self.inner.commerce
    }

    pub fn plugins(&self) -> &Arc<PluginDispatcher> {
        &self.inner.plugins
    }

    /// Wakes long-polling push clients when a notification is queued.
    pub fn push_notify(&self) -> &Arc<Notify> {
        &self.inner.push_notify
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.inner.store
    }

    /// Constant-time verification of a presented bearer token.
    pub fn verify_token(&self, presented: &str) -> bool {
        self.inner.token.verify(presented)
    }
}
