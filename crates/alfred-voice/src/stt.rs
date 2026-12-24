//! Local speech-to-text powered by `whisper-rs` (`whisper.cpp`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters};

use crate::{SpeechToText, VoiceConfig, VoiceError};

pub struct WhisperStt {
    model_path: PathBuf,
    language: String,
    ctx: Mutex<Option<Arc<WhisperContext>>>,
}

impl WhisperStt {
    pub fn from_config(config: &VoiceConfig) -> Self {
        Self {
            model_path: config.resolve_stt_model_path(),
            language: config.language.clone(),
            ctx: Mutex::new(None),
        }
    }

    pub fn model_path(&self) -> &PathBuf {
        &self.model_path
    }

    pub fn is_model_ready(&self) -> bool {
        self.model_path.is_file()
    }

    fn get_or_load(&self) -> Result<Arc<WhisperContext>, VoiceError> {
        let mut guard = self.ctx.lock().expect("WhisperStt mutex poisoned");
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }
        if !self.model_path.is_file() {
            return Err(VoiceError::Unavailable(format!(
                "Whisper GGML model not found at {}. Download a GGML model (e.g. ggml-base.bin) to that path.",
                self.model_path.display()
            )));
        }
        let path_str = self
            .model_path
            .to_str()
            .ok_or_else(|| VoiceError::Stt("Whisper model path is not valid UTF-8".to_string()))?;
        let ctx = WhisperContext::new_with_params(path_str, WhisperContextParameters::default())
            .map_err(|e| VoiceError::Stt(format!("failed to load Whisper model: {e}")))?;
        let arc = Arc::new(ctx);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }
}

#[async_trait::async_trait]
impl SpeechToText for WhisperStt {
    async fn transcribe(&self, pcm_mono_16khz: &[f32]) -> Result<String, VoiceError> {
        if pcm_mono_16khz.is_empty() {
            return Ok(String::new());
        }
        let ctx = self.get_or_load()?;
        let samples = pcm_mono_16khz.to_vec();
        let lang = self.language.clone();

        tokio::task::spawn_blocking(move || {
            let mut state = ctx
                .create_state()
                .map_err(|e| VoiceError::Stt(format!("failed to create Whisper state: {e}")))?;
            let mut params = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
            params.set_print_special(false);
            params.set_print_progress(false);
            params.set_print_realtime(false);
            params.set_print_timestamps(false);
            if !lang.eq_ignore_ascii_case("auto") && !lang.trim().is_empty() {
                params.set_language(Some(lang.trim()));
            } else {
                params.set_language(None);
            }

            state
                .full(params, &samples)
                .map_err(|e| VoiceError::Stt(format!("Whisper inference failed: {e}")))?;

            let mut out = String::new();
            for segment in state.as_iter() {
                if let Ok(text) = segment.to_str() {
                    out.push_str(text);
                }
            }
            Ok(out.trim().to_string())
        })
        .await
        .map_err(|e| VoiceError::Stt(format!("Whisper worker task panicked: {e}")))?
    }
}
