//! OS-agnostic secret storage abstraction (environment or system keyring).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("system keyring unavailable: {0}")]
    Unavailable(String),

    #[error("keyring operation failed: {0}")]
    Backend(String),
}

/// Cross-platform interface for storing and retrieving API keys without saving them in `config.toml`.
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, account: &str) -> Result<Option<String>, SecretError>;
    fn set_secret(&self, account: &str, value: &str) -> Result<(), SecretError>;
    fn delete_secret(&self, account: &str) -> Result<(), SecretError>;
}

/// Fallback store when no OS keyring is attached (always returns `None`).
#[derive(Debug, Default, Clone)]
pub struct NoopSecretStore;

impl SecretStore for NoopSecretStore {
    fn get_secret(&self, _account: &str) -> Result<Option<String>, SecretError> {
        Ok(None)
    }

    fn set_secret(&self, _account: &str, _value: &str) -> Result<(), SecretError> {
        Err(SecretError::Unavailable(
            "no system keyring configured".to_string(),
        ))
    }

    fn delete_secret(&self, _account: &str) -> Result<(), SecretError> {
        Ok(())
    }
}

/// Thread-safe in-memory secret store for tests.
#[derive(Debug, Default, Clone)]
pub struct InMemorySecretStore {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(&self, account: &str) -> Result<Option<String>, SecretError> {
        Ok(self
            .inner
            .lock()
            .expect("InMemorySecretStore poisoned")
            .get(account)
            .cloned())
    }

    fn set_secret(&self, account: &str, value: &str) -> Result<(), SecretError> {
        self.inner
            .lock()
            .expect("InMemorySecretStore poisoned")
            .insert(account.to_string(), value.to_string());
        Ok(())
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecretError> {
        self.inner
            .lock()
            .expect("InMemorySecretStore poisoned")
            .remove(account);
        Ok(())
    }
}
