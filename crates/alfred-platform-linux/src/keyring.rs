//! Linux Secret Service (`org.freedesktop.secrets`) keyring integration via `keyring`.

use alfred_platform::secrets::{SecretError, SecretStore};
use keyring::Entry;

const KEYRING_SERVICE: &str = "alfred";

/// Stores and retrieves Alfred LLM API keys in the user's desktop keyring
/// (GNOME Keyring / KWallet / KeePassXC via Freedesktop Secret Service).
#[derive(Debug, Default, Clone)]
pub struct LinuxKeyring;

impl LinuxKeyring {
    pub fn new() -> Self {
        Self
    }

    fn entry(account: &str) -> Result<Entry, SecretError> {
        Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| SecretError::Backend(format!("keyring init failed: {e}")))
    }
}

impl SecretStore for LinuxKeyring {
    fn get_secret(&self, account: &str) -> Result<Option<String>, SecretError> {
        let entry = Self::entry(account)?;
        match entry.get_password() {
            Ok(secret) => {
                let trimmed = secret.trim().to_string();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed))
                }
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(keyring::Error::NoStorageAccess(e)) => Err(SecretError::Unavailable(e.to_string())),
            Err(e) => Err(SecretError::Backend(e.to_string())),
        }
    }

    fn set_secret(&self, account: &str, value: &str) -> Result<(), SecretError> {
        let entry = Self::entry(account)?;
        entry.set_password(value.trim()).map_err(|e| match e {
            keyring::Error::NoStorageAccess(inner) => SecretError::Unavailable(inner.to_string()),
            other => SecretError::Backend(other.to_string()),
        })
    }

    fn delete_secret(&self, account: &str) -> Result<(), SecretError> {
        let entry = Self::entry(account)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(keyring::Error::NoStorageAccess(inner)) => {
                Err(SecretError::Unavailable(inner.to_string()))
            }
            Err(e) => Err(SecretError::Backend(e.to_string())),
        }
    }
}
