//! Local voice pipeline for Alfred: `cpal` 16 kHz capture, `whisper-rs` STT,
//! sentence-streaming Piper TTS, and v0.4 wake-word interface.

pub mod capture;
pub mod stt;
pub mod tts;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Sample rate required by Whisper local STT (16 kHz mono PCM).
pub const STT_SAMPLE_RATE_HZ: u32 = 16_000;

/// Maximum capture length per push-to-talk or phone audio clip (seconds).
pub const MAX_RECORDING_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeWordConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub model_path: Option<String>,
    #[serde(default = "default_wake_threshold")]
    pub threshold: f32,
}

fn default_wake_threshold() -> f32 {
    0.5
}

impl Default for WakeWordConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            model_path: None,
            threshold: default_wake_threshold(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_stt_model")]
    pub stt_model: String,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default)]
    pub stt_model_path: Option<String>,
    #[serde(default)]
    pub tts_model_path: Option<String>,
    #[serde(default)]
    pub debug_keep_audio: bool,
    #[serde(default)]
    pub wake_word: WakeWordConfig,
}

fn default_stt_model() -> String {
    "base".to_string()
}

fn default_language() -> String {
    "auto".to_string()
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stt_model: default_stt_model(),
            language: default_language(),
            stt_model_path: None,
            tts_model_path: None,
            debug_keep_audio: false,
            wake_word: WakeWordConfig::default(),
        }
    }
}

impl VoiceConfig {
    pub fn resolve_stt_model_path(&self) -> PathBuf {
        if let Some(ref custom) = self.stt_model_path {
            return expand_home(custom);
        }
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("alfred")
            .join("models")
            .join(format!("ggml-{}.bin", self.stt_model))
    }

    pub fn resolve_tts_model_path(&self) -> PathBuf {
        if let Some(ref custom) = self.tts_model_path {
            return expand_home(custom);
        }
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("alfred")
            .join("models")
            .join("en_US-lessac-medium.onnx")
    }
}

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

#[derive(Debug, Error)]
pub enum VoiceError {
    #[error("voice pipeline is unavailable: {0}")]
    Unavailable(String),

    #[error("audio capture/playback error: {0}")]
    Audio(String),

    #[error("speech-to-text error: {0}")]
    Stt(String),

    #[error("text-to-speech error: {0}")]
    Tts(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[async_trait::async_trait]
pub trait SpeechToText: Send + Sync {
    async fn transcribe(&self, pcm_mono_16khz: &[f32]) -> Result<String, VoiceError>;
}

#[async_trait::async_trait]
pub trait TextToSpeech: Send + Sync {
    async fn speak_sentence(&self, text: &str) -> Result<(), VoiceError>;
    async fn interrupt(&self) -> Result<(), VoiceError>;
}

/// Optional wake-word interface ("Hey Alfred", v0.4; off by default).
pub trait WakeWordDetector: Send + Sync {
    fn feed_16khz_frame(&mut self, samples: &[f32]) -> Result<bool, VoiceError>;
}
