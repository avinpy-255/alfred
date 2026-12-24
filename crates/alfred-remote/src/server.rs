//! Axum HTTPS + WebSocket phone microphone server with Origin check, rate limiting, and size caps.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use alfred_policy::{AuditStore, ClientOrigin};
use alfred_voice::capture::pcm_s16le_bytes_to_f32;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use axum::{Router, serve};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc};

use crate::pairing::PairingManager;
use crate::{
    MAX_AUDIO_BYTES, MAX_WS_MESSAGE_BYTES, PcToPhoneMessage, PhoneToPcMessage, RemoteBridge,
    RemoteConfig, hash_device_token,
};

const PHONE_HTML: &str = include_str!("../assets/phone.html");

#[derive(Clone)]
pub struct GatewayState {
    pub config: RemoteConfig,
    pub store: AuditStore,
    pub pairing: Arc<Mutex<PairingManager>>,
    pub bridge: Arc<dyn RemoteBridge>,
}

pub fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/pair", post(handle_pair))
        .route("/ws", get(handle_ws_upgrade))
        .with_state(state)
}

pub async fn run_tls_gateway(
    state: GatewayState,
    tls_config: axum_server::tls_rustls::RustlsConfig,
) -> Result<(), String> {
    let bind_ip: std::net::IpAddr = state
        .config
        .bind_addr
        .parse()
        .map_err(|e| format!("invalid remote.bind_addr: {e}"))?;
    let addr = SocketAddr::new(bind_ip, state.config.port);
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();

    tracing::info!(%addr, "Starting HTTPS phone microphone gateway");
    axum_server::bind_rustls(addr, tls_config)
        .serve(app)
        .await
        .map_err(|e| format!("phone gateway exited with error: {e}"))
}

/// Plain HTTP server helper (for local/loopback integration testing without certs).
pub async fn serve_plain_listener(
    listener: tokio::net::TcpListener,
    state: GatewayState,
) -> Result<(), std::io::Error> {
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    serve(listener, app).await
}

async fn serve_index() -> Html<&'static str> {
    Html(PHONE_HTML)
}

#[derive(Debug, Deserialize)]
struct PairRequest {
    code: String,
    device_name: String,
}

#[derive(Debug, Serialize)]
struct PairResponse {
    device_id: String,
    token: String,
}

async fn handle_pair(
    State(state): State<GatewayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<PairRequest>,
) -> impl IntoResponse {
    let redeemed = {
        let mut mgr = state.pairing.lock().await;
        if !mgr.check_rate_limit(peer.ip()) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error": "rate limit exceeded; retry shortly"})),
            )
                .into_response();
        }
        mgr.redeem_code(&req.code, &req.device_name)
    };

    let Some((_approval_id, device_id, token, rx)) = redeemed else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid or expired pairing code"})),
        )
            .into_response();
    };

    // Wait up to 90s for user on PC to accept the pending pairing request.
    match tokio::time::timeout(Duration::from_secs(90), rx).await {
        Ok(Ok(true)) => (StatusCode::OK, Json(PairResponse { device_id, token })).into_response(),
        _ => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "device pairing rejected or timed out on PC"})),
        )
            .into_response(),
    }
}

/// Validates that the WebSocket `Origin` header matches the `Host` header.
pub fn is_valid_ws_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true; // Non-browser native clients without Origin
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let origin_host_port = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or("");
    origin_host_port.eq_ignore_ascii_case(host)
}

async fn handle_ws_upgrade(
    State(state): State<GatewayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_valid_ws_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Origin header mismatch").into_response();
    }

    {
        let mut mgr = state.pairing.lock().await;
        if !mgr.check_rate_limit(peer.ip()) {
            return (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded").into_response();
        }
    }

    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_ws_session(socket, state))
        .into_response()
}

async fn handle_ws_session(socket: WebSocket, state: GatewayState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<PcToPhoneMessage>();

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&msg)
                && ws_tx.send(Message::Text(text.into())).await.is_err()
            {
                break;
            }
        }
    });

    let mut authenticated_session_id: Option<String> = None;
    let mut recording = false;
    let mut audio_buf: Vec<u8> = Vec::new();

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Binary(bytes) => {
                if authenticated_session_id.is_none() || !recording {
                    continue;
                }
                if audio_buf.len() + bytes.len() > MAX_AUDIO_BYTES {
                    recording = false;
                    audio_buf.clear();
                    let _ = out_tx.send(PcToPhoneMessage::Error {
                        message: "Recording exceeded 60s limit".to_string(),
                    });
                    continue;
                }
                audio_buf.extend_from_slice(&bytes);
            }
            Message::Text(text) => {
                let Ok(msg) = serde_json::from_str::<PhoneToPcMessage>(&text) else {
                    let _ = out_tx.send(PcToPhoneMessage::Error {
                        message: "Invalid protocol message".to_string(),
                    });
                    continue;
                };

                match msg {
                    PhoneToPcMessage::Auth { token } => {
                        let hash = hash_device_token(&token);
                        match state.store.verify_device_token(&hash) {
                            Ok(Some(dev)) => {
                                let sid = format!("phone-{}", dev.id);
                                authenticated_session_id = Some(sid);
                                let _ = out_tx.send(PcToPhoneMessage::Status {
                                    message: format!("Connected as {}", dev.name),
                                });
                            }
                            _ => {
                                let _ = out_tx.send(PcToPhoneMessage::Error {
                                    message: "Unauthorized device token".to_string(),
                                });
                                break;
                            }
                        }
                    }
                    _ if authenticated_session_id.is_none() => {
                        let _ = out_tx.send(PcToPhoneMessage::Error {
                            message: "Authenticate first".to_string(),
                        });
                        break;
                    }
                    PhoneToPcMessage::AudioStart { .. } => {
                        audio_buf.clear();
                        recording = true;
                        let _ = out_tx.send(PcToPhoneMessage::Status {
                            message: "Listening...".to_string(),
                        });
                    }
                    PhoneToPcMessage::AudioEnd => {
                        recording = false;
                        let raw_pcm = std::mem::take(&mut audio_buf);
                        let samples = pcm_s16le_bytes_to_f32(&raw_pcm);
                        let bridge = Arc::clone(&state.bridge);
                        let sid = authenticated_session_id.clone().unwrap();
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            match bridge.transcribe_16khz(&samples).await {
                                Ok(transcript) if !transcript.trim().is_empty() => {
                                    let _ = tx.send(PcToPhoneMessage::Transcript {
                                        text: transcript.clone(),
                                        final_segment: true,
                                    });
                                    bridge
                                        .run_prompt(sid, transcript, ClientOrigin::Phone, tx)
                                        .await;
                                }
                                Ok(_) => {
                                    let _ = tx.send(PcToPhoneMessage::Status {
                                        message: "No speech detected".to_string(),
                                    });
                                }
                                Err(e) => {
                                    let _ = tx.send(PcToPhoneMessage::Error { message: e });
                                }
                            }
                        });
                    }
                    PhoneToPcMessage::Text { content } => {
                        let sid = authenticated_session_id.clone().unwrap();
                        let bridge = Arc::clone(&state.bridge);
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            bridge
                                .run_prompt(sid, content, ClientOrigin::Phone, tx)
                                .await;
                        });
                    }
                    PhoneToPcMessage::Cancel => {
                        let sid = authenticated_session_id.clone().unwrap();
                        state.bridge.cancel(&sid).await;
                    }
                    PhoneToPcMessage::Confirm {
                        confirmation_id,
                        approved,
                    } => {
                        if let Err(e) = state
                            .bridge
                            .confirm(&confirmation_id, approved, ClientOrigin::Phone)
                            .await
                        {
                            let _ = out_tx.send(PcToPhoneMessage::Error { message: e });
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_same_origin_and_blocks_cross_site_ws() {
        let mut ok = HeaderMap::new();
        ok.insert(header::HOST, "192.168.1.5:8765".parse().unwrap());
        ok.insert(header::ORIGIN, "https://192.168.1.5:8765".parse().unwrap());
        assert!(is_valid_ws_origin(&ok));

        let mut evil = HeaderMap::new();
        evil.insert(header::HOST, "192.168.1.5:8765".parse().unwrap());
        evil.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!is_valid_ws_origin(&evil));
    }
}
