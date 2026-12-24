//! `cpal` audio input capture and 16 kHz mono resampling.

use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, Stream, StreamConfig};

use crate::{MAX_RECORDING_SECS, STT_SAMPLE_RATE_HZ, VoiceError};

/// Downmixes multi-channel audio and resamples to 16 kHz mono f32 PCM.
pub fn resample_to_16khz_mono(samples: &[f32], src_rate: u32, channels: u16) -> Vec<f32> {
    if samples.is_empty() || src_rate == 0 || channels == 0 {
        return Vec::new();
    }
    let ch = usize::from(channels);
    let mono: Vec<f32> = if ch == 1 {
        samples.to_vec()
    } else {
        samples
            .chunks_exact(ch)
            .map(|frame| frame.iter().sum::<f32>() / (ch as f32))
            .collect()
    };

    if src_rate == STT_SAMPLE_RATE_HZ {
        return mono;
    }

    let ratio = f64::from(src_rate) / f64::from(STT_SAMPLE_RATE_HZ);
    let out_len = ((mono.len() as f64) / ratio).floor() as usize;
    let mut out = Vec::with_capacity(out_len);

    for i in 0..out_len {
        let pos = (i as f64) * ratio;
        let idx = pos.floor() as usize;
        let frac = (pos - (idx as f64)) as f32;
        let s0 = mono[idx];
        let s1 = mono.get(idx + 1).copied().unwrap_or(s0);
        out.push(s0 + (s1 - s0) * frac);
    }
    out
}

/// Decodes signed 16-bit little-endian PCM bytes into normalized `[-1.0, 1.0]` f32 samples.
pub fn pcm_s16le_bytes_to_f32(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| f32::from(i16::from_le_bytes(*b)) / 32768.0)
        .collect()
}

pub fn default_input_available() -> bool {
    cpal::default_host().default_input_device().is_some()
}

struct ActiveCapture {
    _stream: Stream,
    samples: Arc<Mutex<Vec<f32>>>,
    sample_rate: u32,
    channels: u16,
}

// `cpal::Stream` is not Send on all platforms; keep capture inside a dedicated OS thread or guard safely.
// On Linux ALSA/Pulse/PipeWire, `Stream` is managed cleanly on a dedicated recorder thread.
pub struct PushToTalkRecorder {
    cmd_tx: std::sync::mpsc::Sender<RecorderCmd>,
}

enum RecorderCmd {
    Start(std::sync::mpsc::Sender<Result<(), VoiceError>>),
    Stop(std::sync::mpsc::Sender<Result<Vec<f32>, VoiceError>>),
    Cancel,
}

impl Default for PushToTalkRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl PushToTalkRecorder {
    pub fn new() -> Self {
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<RecorderCmd>();
        std::thread::Builder::new()
            .name("alfred-audio-capture".to_string())
            .spawn(move || recorder_thread_loop(cmd_rx))
            .expect("failed to spawn audio capture thread");
        Self { cmd_tx }
    }

    pub fn start(&self) -> Result<(), VoiceError> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.cmd_tx
            .send(RecorderCmd::Start(tx))
            .map_err(|_| VoiceError::Audio("audio capture thread exited".to_string()))?;
        rx.recv()
            .map_err(|_| VoiceError::Audio("audio capture start dropped".to_string()))?
    }

    pub fn stop(&self) -> Result<Vec<f32>, VoiceError> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.cmd_tx
            .send(RecorderCmd::Stop(tx))
            .map_err(|_| VoiceError::Audio("audio capture thread exited".to_string()))?;
        rx.recv()
            .map_err(|_| VoiceError::Audio("audio capture stop dropped".to_string()))?
    }

    pub fn cancel(&self) {
        let _ = self.cmd_tx.send(RecorderCmd::Cancel);
    }
}

fn recorder_thread_loop(rx: std::sync::mpsc::Receiver<RecorderCmd>) {
    let mut active: Option<ActiveCapture> = None;

    while let Ok(cmd) = rx.recv() {
        match cmd {
            RecorderCmd::Start(reply) => {
                // Drop any prior recording cleanly
                active = None;
                let res = begin_cpal_capture().map(|cap| {
                    active = Some(cap);
                });
                let _ = reply.send(res);
            }
            RecorderCmd::Stop(reply) => {
                let res = if let Some(cap) = active.take() {
                    drop(cap._stream);
                    let mut guard = cap.samples.lock().expect("capture buffer poisoned");
                    let raw = std::mem::take(&mut *guard);
                    Ok(resample_to_16khz_mono(&raw, cap.sample_rate, cap.channels))
                } else {
                    Err(VoiceError::Audio(
                        "no active recording in progress".to_string(),
                    ))
                };
                let _ = reply.send(res);
            }
            RecorderCmd::Cancel => {
                if let Some(cap) = active.take() {
                    drop(cap._stream);
                    if let Ok(mut g) = cap.samples.lock() {
                        g.fill(0.0);
                        g.clear();
                    }
                }
            }
        }
    }
}

fn begin_cpal_capture() -> Result<ActiveCapture, VoiceError> {
    let host = cpal::default_host();
    let device = host.default_input_device().ok_or_else(|| {
        VoiceError::Unavailable("no default microphone input device found".to_string())
    })?;

    let supported = device
        .default_input_config()
        .map_err(|e| VoiceError::Audio(format!("failed to query default input config: {e}")))?;

    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let sample_rate = config.sample_rate;
    let channels = config.channels;
    let max_samples = (sample_rate as usize) * (channels as usize) * (MAX_RECORDING_SECS as usize);
    let buffer = Arc::new(Mutex::new(Vec::<f32>::with_capacity(
        (sample_rate as usize) * (channels as usize) * 4,
    )));
    let buf_clone = Arc::clone(&buffer);

    let err_fn = |err| tracing::warn!(error = %err, "cpal input stream error");

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            config,
            move |data: &[f32], _| {
                if let Ok(mut g) = buf_clone.lock()
                    && g.len() < max_samples
                {
                    let take = (max_samples - g.len()).min(data.len());
                    g.extend_from_slice(&data[..take]);
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream(
            config,
            move |data: &[i16], _| {
                if let Ok(mut g) = buf_clone.lock()
                    && g.len() < max_samples
                {
                    let take = (max_samples - g.len()).min(data.len());
                    g.extend(data[..take].iter().map(|&s| f32::from(s) / 32768.0));
                }
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            config,
            move |data: &[u16], _| {
                if let Ok(mut g) = buf_clone.lock()
                    && g.len() < max_samples
                {
                    let take = (max_samples - g.len()).min(data.len());
                    g.extend(
                        data[..take]
                            .iter()
                            .map(|&s| (f32::from(s) - 32768.0) / 32768.0),
                    );
                }
            },
            err_fn,
            None,
        ),
        other => {
            return Err(VoiceError::Audio(format!(
                "unsupported microphone sample format: {other:?}"
            )));
        }
    }
    .map_err(|e| VoiceError::Audio(format!("failed to build cpal input stream: {e}")))?;

    stream
        .play()
        .map_err(|e| VoiceError::Audio(format!("failed to start audio capture stream: {e}")))?;

    Ok(ActiveCapture {
        _stream: stream,
        samples: buffer,
        sample_rate,
        channels,
    })
}

/// Optional debug WAV writer (only called when `voice.debug_keep_audio = true`).
pub fn write_debug_wav(dir: &Path, samples_16khz: &[f32]) -> Result<(), VoiceError> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "alfred-debug-{}.wav",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let mut bytes = Vec::with_capacity(44 + samples_16khz.len() * 2);
    let data_bytes = (samples_16khz.len() * 2) as u32;
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    bytes.extend_from_slice(b"WAVEfmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes()); // PCM
    bytes.extend_from_slice(&1u16.to_le_bytes()); // mono
    bytes.extend_from_slice(&STT_SAMPLE_RATE_HZ.to_le_bytes());
    bytes.extend_from_slice(&(STT_SAMPLE_RATE_HZ * 2).to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples_16khz {
        let clamped = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
        bytes.extend_from_slice(&clamped.to_le_bytes());
    }
    std::fs::write(&path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downmixes_stereo_48khz_to_16khz_mono() {
        // 48000 Hz stereo for 0.1 s = 4800 frames = 9600 samples -> 1600 mono samples
        let mut stereo = Vec::with_capacity(9600);
        for _ in 0..4800 {
            stereo.push(0.5);
            stereo.push(-0.1);
        }
        let mono16 = resample_to_16khz_mono(&stereo, 48_000, 2);
        assert_eq!(mono16.len(), 1600);
        assert!((mono16[0] - 0.2).abs() < 1e-4);
    }

    #[test]
    fn decodes_s16le_bytes() {
        let bytes = [0x00, 0x40, 0x00, 0xC0]; // +16384, -16384
        let f = pcm_s16le_bytes_to_f32(&bytes);
        assert!((f[0] - 0.5).abs() < 1e-4);
        assert!((f[1] + 0.5).abs() < 1e-4);
    }
}
