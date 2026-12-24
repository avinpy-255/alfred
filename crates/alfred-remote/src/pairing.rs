//! Pairing code generation, QR rendering, pending PC approvals, and rate limiting.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use qrcode::QrCode;
use qrcode::render::unicode;
use rand::RngExt;
use tokio::sync::oneshot;

use crate::{PAIRING_CODE_TTL_SECS, hash_device_token};

const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_ATTEMPTS_PER_WINDOW: usize = 10;

#[derive(Debug)]
struct ActivePairCode {
    expires_at: Instant,
}

#[derive(Debug)]
pub struct PendingApproval {
    pub approval_id: String,
    pub device_id: String,
    pub device_name: String,
    pub token_hash: String,
    pub created_at: Instant,
    pub reply_tx: oneshot::Sender<bool>,
}

#[derive(Debug)]
pub struct PendingApprovalSummary {
    pub approval_id: String,
    pub device_id: String,
    pub device_name: String,
}

pub struct PairingManager {
    codes: HashMap<String, ActivePairCode>,
    pending_approvals: HashMap<String, PendingApproval>,
    attempts: HashMap<IpAddr, VecDeque<Instant>>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingManager {
    pub fn new() -> Self {
        Self {
            codes: HashMap::new(),
            pending_approvals: HashMap::new(),
            attempts: HashMap::new(),
        }
    }

    /// Checks and records an auth/pairing rate-limit slot for `ip`.
    pub fn check_rate_limit(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let queue = self.attempts.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            queue.pop_front();
        }
        if queue.len() >= MAX_ATTEMPTS_PER_WINDOW {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// Creates a new 2-minute one-time pairing code.
    pub fn create_pair_code(&mut self) -> (String, u64) {
        self.prune_expired();
        let mut raw = [0u8; 4];
        rand::rng().fill(&mut raw);
        let code_num = u32::from_be_bytes(raw) % 1_000_000;
        let code = format!("{code_num:06}");
        self.codes.insert(
            code.clone(),
            ActivePairCode {
                expires_at: Instant::now() + Duration::from_secs(PAIRING_CODE_TTL_SECS),
            },
        );
        (code, PAIRING_CODE_TTL_SECS)
    }

    /// Consumes a pairing code and registers a pending approval awaiting PC acceptance.
    pub fn redeem_code(
        &mut self,
        code: &str,
        device_name: &str,
    ) -> Option<(String, String, String, oneshot::Receiver<bool>)> {
        self.prune_expired();
        let entry = self.codes.remove(code.trim())?;
        if Instant::now() > entry.expires_at {
            return None;
        }

        let mut id_bytes = [0u8; 8];
        let mut tok_bytes = [0u8; 32];
        rand::rng().fill(&mut id_bytes);
        rand::rng().fill(&mut tok_bytes);
        let device_id = format!("dev_{}", hex::encode(id_bytes));
        let token = hex::encode(tok_bytes);
        let token_hash = hash_device_token(&token);
        let approval_id = hex::encode(id_bytes);

        let (tx, rx) = oneshot::channel();
        self.pending_approvals.insert(
            approval_id.clone(),
            PendingApproval {
                approval_id: approval_id.clone(),
                device_id: device_id.clone(),
                device_name: device_name.trim().to_string(),
                token_hash: token_hash.clone(),
                created_at: Instant::now(),
                reply_tx: tx,
            },
        );

        Some((approval_id, device_id, token, rx))
    }

    pub fn list_pending_approvals(&mut self) -> Vec<PendingApprovalSummary> {
        self.prune_expired();
        self.pending_approvals
            .values()
            .map(|p| PendingApprovalSummary {
                approval_id: p.approval_id.clone(),
                device_id: p.device_id.clone(),
                device_name: p.device_name.clone(),
            })
            .collect()
    }

    /// Resolves a pending PC-side device approval, returning `(device_id, device_name, token_hash)` if accepted.
    pub fn resolve_pending_approval(
        &mut self,
        approval_id: &str,
        accepted: bool,
    ) -> Option<(String, String, String)> {
        let pending = self.pending_approvals.remove(approval_id)?;
        let out = if accepted {
            Some((pending.device_id, pending.device_name, pending.token_hash))
        } else {
            None
        };
        let _ = pending.reply_tx.send(accepted);
        out
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        self.codes.retain(|_, v| now <= v.expires_at);
        self.pending_approvals
            .retain(|_, v| now.duration_since(v.created_at) <= Duration::from_secs(120));
    }
}

/// Renders a Unicode terminal QR code for a pairing URL.
pub fn render_terminal_qr(url: &str) -> Result<String, String> {
    let code = QrCode::new(url.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build())
}

/// Discovers a likely non-loopback local IPv4 address for LAN phone pairing.
pub fn discover_local_ip() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        return addr.ip().to_string();
    }
    "127.0.0.1".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_is_single_use_and_rate_limited() {
        let mut mgr = PairingManager::new();
        let (code, _) = mgr.create_pair_code();

        let (approval_id, _dev_id, _token, mut rx) = mgr.redeem_code(&code, "Pixel").unwrap();
        // Second redemption of same OTP fails
        assert!(mgr.redeem_code(&code, "Pixel").is_none());

        let (dev_id, name, _hash) = mgr.resolve_pending_approval(&approval_id, true).unwrap();
        assert!(!dev_id.is_empty());
        assert_eq!(name, "Pixel");
        assert!(rx.try_recv().unwrap());

        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        for _ in 0..10 {
            assert!(mgr.check_rate_limit(ip));
        }
        assert!(!mgr.check_rate_limit(ip));
    }

    #[test]
    fn generates_qr_text() {
        let qr = render_terminal_qr("https://192.168.1.10:8765/?pair=123456").unwrap();
        assert!(qr.lines().count() > 5);
    }
}
