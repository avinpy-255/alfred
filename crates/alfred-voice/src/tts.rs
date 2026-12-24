//! Sentence-by-sentence text-to-speech via external `piper` subprocess.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use crate::{TextToSpeech, VoiceConfig, VoiceError};

/// Buffers streaming reply deltas and emits complete sentences cleanly as text arrives.
#[derive(Debug, Default)]
pub struct SentenceChunker {
    buf: String,
}

impl SentenceChunker {
    pub fn push_delta(&mut self, delta: &str) -> Vec<String> {
        self.buf.push_str(delta);
        let mut ready = Vec::new();
        while let Some(split_idx) = find_sentence_boundary(&self.buf) {
            let chunk = self.buf[..split_idx].trim().to_string();
            self.buf.drain(..split_idx);
            if !chunk.is_empty() {
                ready.push(chunk);
            }
        }
        ready
    }

    pub fn flush(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.buf);
        let trimmed = rest.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }
}

fn find_sentence_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for (idx, ch) in s.char_indices() {
        if ch == '\n' {
            return Some(idx + ch.len_utf8());
        }
        if matches!(ch, '.' | '!' | '?') {
            let after = idx + ch.len_utf8();
            if bytes.get(after).is_some_and(|b| b.is_ascii_whitespace()) {
                return Some(after + 1);
            }
        }
    }
    None
}

pub fn find_piper_binary() -> Option<PathBuf> {
    for name in ["piper", "piper-tts"] {
        if let Some(p) = find_on_path(name) {
            return Some(p);
        }
    }
    None
}

fn find_audio_player() -> Option<(&'static str, Vec<&'static str>)> {
    if find_on_path("pw-play").is_some() {
        return Some((
            "pw-play",
            vec![
                "--raw",
                "--rate",
                "22050",
                "--channels",
                "1",
                "--format",
                "s16",
                "-",
            ],
        ));
    }
    if find_on_path("aplay").is_some() {
        return Some((
            "aplay",
            vec!["-q", "-r", "22050", "-f", "S16_LE", "-c", "1", "-"],
        ));
    }
    None
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Runs Piper TTS as an external process (never bundled inside Alfred's binary).
pub struct PiperTts {
    model_path: PathBuf,
    active_children: Arc<Mutex<Vec<tokio::process::Child>>>,
}

impl PiperTts {
    pub fn from_config(config: &VoiceConfig) -> Self {
        Self {
            model_path: config.resolve_tts_model_path(),
            active_children: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn is_ready(&self) -> bool {
        find_piper_binary().is_some() && find_audio_player().is_some() && self.model_path.is_file()
    }

    pub fn model_path(&self) -> &Path {
        &self.model_path
    }
}

#[async_trait::async_trait]
impl TextToSpeech for PiperTts {
    async fn speak_sentence(&self, text: &str) -> Result<(), VoiceError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let Some(piper_bin) = find_piper_binary() else {
            return Err(VoiceError::Unavailable(
                "`piper` executable not found on PATH".to_string(),
            ));
        };
        let Some((player_bin, player_args)) = find_audio_player() else {
            return Err(VoiceError::Unavailable(
                "neither `pw-play` nor `aplay` found on PATH for TTS playback".to_string(),
            ));
        };
        if !self.model_path.is_file() {
            return Err(VoiceError::Unavailable(format!(
                "Piper ONNX voice model not found at {}",
                self.model_path.display()
            )));
        }

        let mut piper = tokio::process::Command::new(piper_bin)
            .arg("--model")
            .arg(&self.model_path)
            .arg("--output-raw")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;

        if let Some(mut stdin) = piper.stdin.take() {
            stdin.write_all(trimmed.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            drop(stdin);
        }

        let piper_stdout = piper
            .stdout
            .take()
            .ok_or_else(|| VoiceError::Tts("failed to capture piper stdout".to_string()))?;
        let std_stdout: std::process::Stdio = piper_stdout
            .try_into()
            .map_err(|e| VoiceError::Tts(format!("stdio conversion failed: {e}")))?;

        let player = tokio::process::Command::new(player_bin)
            .args(&player_args)
            .stdin(std_stdout)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;

        {
            let mut guard = self.active_children.lock().await;
            guard.push(piper);
            guard.push(player);
        }

        // Wait on both active processes unless interrupted
        loop {
            let mut guard = self.active_children.lock().await;
            if guard.is_empty() {
                break;
            }
            let mut child = guard.remove(0);
            drop(guard);
            let _ = child.wait().await;
        }

        Ok(())
    }

    async fn interrupt(&self) -> Result<(), VoiceError> {
        let mut guard = self.active_children.lock().await;
        for mut child in guard.drain(..) {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_chunker_splits_streaming_deltas() {
        let mut c = SentenceChunker::default();
        assert!(c.push_delta("Hello wor").is_empty());
        let s1 = c.push_delta("ld. How are you? ");
        assert_eq!(s1, vec!["Hello world.", "How are you?"]);
        assert_eq!(c.flush().as_deref(), None);

        assert!(c.push_delta("Last sentence").is_empty());
        assert_eq!(c.flush().as_deref(), Some("Last sentence"));
    }
}
