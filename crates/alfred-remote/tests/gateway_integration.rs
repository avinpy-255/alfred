//! Integration tests for the remote phone gateway: pairing, rate-limiting, token revocation,
//! Origin checks, and WebSocket text/confirm protocol.

use std::sync::Arc;

use alfred_policy::{AuditStore, ClientOrigin};
use alfred_remote::pairing::PairingManager;
use alfred_remote::server::{GatewayState, serve_plain_listener};
use alfred_remote::{PcToPhoneMessage, RemoteBridge, RemoteConfig};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};

struct DummyBridge;

#[async_trait::async_trait]
impl RemoteBridge for DummyBridge {
    async fn transcribe_16khz(&self, _samples: &[f32]) -> Result<String, String> {
        Ok("hello from phone".to_string())
    }

    async fn run_prompt(
        &self,
        _session_id: String,
        prompt: String,
        _origin: ClientOrigin,
        tx: mpsc::UnboundedSender<PcToPhoneMessage>,
    ) {
        let _ = tx.send(PcToPhoneMessage::ReplyDelta {
            delta: format!("echo:{prompt}"),
        });
    }

    async fn cancel(&self, _session_id: &str) {}

    async fn confirm(
        &self,
        _confirmation_id: &str,
        _approved: bool,
        _origin: ClientOrigin,
    ) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn pairing_approval_persists_device_and_revocation_invalidates_token() {
    let store = AuditStore::open_in_memory().unwrap();
    let pairing = Arc::new(Mutex::new(PairingManager::new()));

    let (code, _) = {
        let mut mgr = pairing.lock().await;
        mgr.create_pair_code()
    };

    let state = GatewayState {
        config: RemoteConfig::default(),
        store: store.clone(),
        pairing: Arc::clone(&pairing),
        bridge: Arc::new(DummyBridge),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_plain_listener(listener, state).await;
    });

    // Spawn PC-side approval task that accepts the pending device once phone posts /api/pair
    let pairing_pc = Arc::clone(&pairing);
    let store_pc = store.clone();
    tokio::spawn(async move {
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let mut mgr = pairing_pc.lock().await;
            let pending = mgr.list_pending_approvals();
            if let Some(first) = pending.first()
                && let Some((dev_id, dev_name, token_hash)) =
                    mgr.resolve_pending_approval(&first.approval_id, true)
            {
                store_pc
                    .register_device(&dev_id, &dev_name, &token_hash, false)
                    .unwrap();
                break;
            }
        }
    });

    // Phone requests pairing over HTTP
    let body = serde_json::json!({"code": code, "device_name": "Pixel 9"}).to_string();
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "POST /api/pair HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();

    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected resp: {resp}"
    );
    let json_part = resp.split("\r\n\r\n").nth(1).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(json_part).unwrap();
    let dev_id = parsed["device_id"].as_str().unwrap();
    let token = parsed["token"].as_str().unwrap();

    // Token validates via SHA-256 hash
    let hash = alfred_remote::hash_device_token(token);
    let verified = store.verify_device_token(&hash).unwrap();
    assert!(verified.is_some());

    // Revoking immediately rejects the token
    assert!(store.revoke_device(dev_id).unwrap());
    assert!(store.verify_device_token(&hash).unwrap().is_none());
}
