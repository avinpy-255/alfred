//! Self-signed local TLS certificate management (with optional custom `mkcert`/Tailscale cert paths).

use std::path::{Path, PathBuf};

use axum_server::tls_rustls::RustlsConfig;
use rcgen::generate_simple_self_signed;

use crate::RemoteConfig;

pub async fn load_or_create_tls_config(config: &RemoteConfig) -> Result<RustlsConfig, String> {
    if let (Some(cert), Some(key)) = (&config.tls_cert_path, &config.tls_key_path) {
        return RustlsConfig::from_pem_file(expand_home(cert), expand_home(key))
            .await
            .map_err(|e| format!("failed to load configured TLS cert/key: {e}"));
    }

    let tls_dir = dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("alfred")
        .join("tls");
    std::fs::create_dir_all(&tls_dir)
        .map_err(|e| format!("failed to create TLS directory: {e}"))?;
    set_unix_mode(&tls_dir, 0o700);

    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");

    if !cert_path.is_file() || !key_path.is_file() {
        let mut sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        let local_ip = crate::pairing::discover_local_ip();
        if !sans.contains(&local_ip) {
            sans.push(local_ip);
        }
        let cert = generate_simple_self_signed(sans)
            .map_err(|e| format!("failed to generate local TLS certificate: {e}"))?;
        std::fs::write(&cert_path, cert.cert.pem())
            .map_err(|e| format!("failed to write cert.pem: {e}"))?;
        std::fs::write(&key_path, cert.signing_key.serialize_pem())
            .map_err(|e| format!("failed to write key.pem: {e}"))?;
        set_unix_mode(&cert_path, 0o600);
        set_unix_mode(&key_path, 0o600);
    }

    RustlsConfig::from_pem_file(cert_path, key_path)
        .await
        .map_err(|e| format!("failed to load self-signed TLS config: {e}"))
}

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn set_unix_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}
