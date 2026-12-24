//! Remote phone microphone gateway, TLS setup, pairing, and WebSocket protocol (v0.3).

pub mod pairing;
pub mod server;
pub mod tls;

use alfred_policy::ClientOrigin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

/// Maximum phone audio recording duration in seconds (per spec section 11).
pub const MAX_RECORDING_SECS: u64 = 60;

/// Maximum 16 kHz s16le mono PCM buffer bytes for 60 seconds (~1.92 MB).
pub const MAX_AUDIO_BYTES: usize = 16_000 * 2 * (MAX_RECORDING_SECS as usize);

/// Maximum WebSocket frame size (256 KB).
pub const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;

/// Validity window for pairing one-time codes (2 minutes).
pub const PAIRING_CODE_TTL_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
}

fn default_port() -> u16 {
    8765
}

fn default_bind_addr() -> String {
    "0.0.0.0".to_string()
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_port(),
            bind_addr: default_bind_addr(),
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

/// Messages sent from the phone browser client to the PC gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PhoneToPcMessage {
    Auth {
        token: String,
    },
    AudioStart {
        sample_rate: u32,
    },
    AudioEnd,
    Text {
        content: String,
    },
    Cancel,
    Confirm {
        confirmation_id: String,
        approved: bool,
    },
}

/// Messages sent from the PC gateway to the phone browser client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PcToPhoneMessage {
    Transcript {
        text: String,
        final_segment: bool,
    },
    ReplyDelta {
        delta: String,
    },
    ConfirmRequest {
        confirmation_id: String,
        tool: String,
        preview: String,
        expires_in_secs: u64,
    },
    Status {
        message: String,
    },
    Error {
        message: String,
    },
}

/// Bridge implemented by `alfredd` to connect authenticated phone requests to the agent loop.
#[async_trait::async_trait]
pub trait RemoteBridge: Send + Sync {
    async fn transcribe_16khz(&self, samples: &[f32]) -> Result<String, String>;
    async fn run_prompt(
        &self,
        session_id: String,
        prompt: String,
        origin: ClientOrigin,
        tx: mpsc::UnboundedSender<PcToPhoneMessage>,
    );
    async fn cancel(&self, session_id: &str);
    async fn confirm(
        &self,
        confirmation_id: &str,
        approved: bool,
        origin: ClientOrigin,
    ) -> Result<(), String>;
}

/// Hashes a device bearer token with SHA-256 for storage in SQLite (`devices.token_hash`).
pub fn hash_device_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}
