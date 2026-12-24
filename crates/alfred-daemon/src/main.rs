//! `alfredd` background service daemon for Alfred.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alfred_core::agent::{AgentRunner, AgentSession, ConfirmationReply, random_id};
use alfred_core::brand;
use alfred_core::config::AlfredConfig;
use alfred_core::ipc::{DaemonStatus, DoctorCheckReport, IpcEvent, IpcRequest, PendingPairSummary};
use alfred_llm::LlmClient;
use alfred_platform::Desktop;
#[cfg(not(target_os = "linux"))]
use alfred_platform::secrets::NoopSecretStore;
use alfred_platform::secrets::SecretStore;
use alfred_policy::store::verify_db_permissions;
use alfred_policy::{ApprovalMethod, AuditStore, ClientOrigin, PolicyEngine};
use alfred_remote::pairing::{PairingManager, discover_local_ip, render_terminal_qr};
use alfred_remote::server::{GatewayState, run_tls_gateway};
use alfred_remote::tls::load_or_create_tls_config;
use alfred_remote::{PcToPhoneMessage, RemoteBridge};
use alfred_tools::ToolRegistry;
use alfred_voice::capture::{PushToTalkRecorder, default_input_available, write_debug_wav};
use alfred_voice::stt::WhisperStt;
use alfred_voice::tts::{PiperTts, SentenceChunker};
use alfred_voice::{SpeechToText, TextToSpeech};
use anyhow::{Context, bail};
use clap::Parser;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(
    name = "alfredd",
    version,
    about = "Alfred background daemon (agent loop, policy engine, audit store, voice, remote gateway)"
)]
struct Args {
    /// Custom Unix socket path (defaults to $XDG_RUNTIME_DIR/alfred.sock).
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Suppress startup banner output.
    #[arg(long)]
    quiet: bool,
}

#[derive(Clone)]
struct DaemonState {
    runner: Arc<RwLock<Arc<AgentRunner>>>,
    store: AuditStore,
    secrets: Arc<dyn SecretStore>,
    sessions: Arc<Mutex<HashMap<String, Arc<Mutex<AgentSession>>>>>,
    config_path: Option<PathBuf>,
    config_exists: bool,
    recorder: Arc<PushToTalkRecorder>,
    stt: Arc<WhisperStt>,
    tts: Arc<PiperTts>,
    pairing: Arc<Mutex<PairingManager>>,
}

struct DaemonRemoteBridge {
    runner: Arc<RwLock<Arc<AgentRunner>>>,
    sessions: Arc<Mutex<HashMap<String, Arc<Mutex<AgentSession>>>>>,
    stt: Arc<WhisperStt>,
}

#[async_trait::async_trait]
impl RemoteBridge for DaemonRemoteBridge {
    async fn transcribe_16khz(&self, samples: &[f32]) -> Result<String, String> {
        self.stt
            .transcribe(samples)
            .await
            .map_err(|e| e.to_string())
    }

    async fn run_prompt(
        &self,
        session_id: String,
        prompt: String,
        origin: ClientOrigin,
        tx: mpsc::UnboundedSender<PcToPhoneMessage>,
    ) {
        let session_arc = {
            let mut map = self.sessions.lock().await;
            Arc::clone(
                map.entry(session_id.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(AgentSession::new(session_id.clone())))),
            )
        };
        let (ipc_tx, mut ipc_rx) = mpsc::unbounded_channel();
        let phone_tx = tx.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(ev) = ipc_rx.recv().await {
                match ev {
                    IpcEvent::ReplyDelta { delta, .. } => {
                        let _ = phone_tx.send(PcToPhoneMessage::ReplyDelta { delta });
                    }
                    IpcEvent::ConfirmRequest {
                        confirmation_id,
                        tool_name,
                        preview,
                        expires_in_secs,
                        ..
                    } => {
                        let _ = phone_tx.send(PcToPhoneMessage::ConfirmRequest {
                            confirmation_id,
                            tool: tool_name,
                            preview,
                            expires_in_secs,
                        });
                    }
                    IpcEvent::Cancelled { reason, .. } => {
                        let _ = phone_tx.send(PcToPhoneMessage::Status { message: reason });
                    }
                    IpcEvent::Error { message } => {
                        let _ = phone_tx.send(PcToPhoneMessage::Error { message });
                    }
                    IpcEvent::Done { .. } => {
                        let _ = phone_tx.send(PcToPhoneMessage::Status {
                            message: "Ready".to_string(),
                        });
                    }
                    _ => {}
                }
            }
        });

        let runner = Arc::clone(&*self.runner.read().await);
        let mut session = session_arc.lock().await;
        let _ = runner
            .run_turn(
                &mut session,
                &prompt,
                origin,
                ipc_tx,
                CancellationToken::new(),
            )
            .await;
        let _ = forwarder.await;
    }

    async fn cancel(&self, session_id: &str) {
        let runner = Arc::clone(&*self.runner.read().await);
        runner.handle().cancel_session(Some(session_id));
    }

    async fn confirm(
        &self,
        confirmation_id: &str,
        approved: bool,
        origin: ClientOrigin,
    ) -> Result<(), String> {
        let runner = Arc::clone(&*self.runner.read().await);
        runner
            .handle()
            .submit_confirmation(
                confirmation_id,
                ConfirmationReply {
                    approved,
                    method: ApprovalMethod::KeyPressOrTap,
                    origin,
                },
            )
            .map_err(|e| e.to_string())
    }
}

fn ensure_not_root() -> anyhow::Result<()> {
    #[cfg(unix)]
    if nix::unistd::geteuid().is_root() {
        bail!(
            "Alfred refuses to start as root (ALFRED_SPEC.md section 8). Run `alfredd` as your normal desktop user."
        );
    }
    Ok(())
}

fn build_desktop(allow_ydotool: bool) -> Arc<dyn Desktop> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(
            alfred_platform_linux::HyprlandDesktop::from_env().with_ydotool_opt_in(allow_ydotool),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let _ = allow_ydotool;
        Arc::new(alfred_platform_windows::WindowsDesktop)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = allow_ydotool;
        Arc::new(alfred_platform::fake::FakeDesktop::new())
    }
}

fn build_secret_store() -> Arc<dyn SecretStore> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(alfred_platform_linux::keyring::LinuxKeyring::new())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(NoopSecretStore)
    }
}

fn build_runner_from_config(
    config: &AlfredConfig,
    store: AuditStore,
    secrets: Arc<dyn SecretStore>,
) -> anyhow::Result<Arc<AgentRunner>> {
    let desktop = build_desktop(config.policy.allow_ydotool);
    let llm = LlmClient::new(config.to_llm_config_with(secrets.as_ref()))
        .context("initializing LLM client")?;
    let registry = Arc::new(ToolRegistry::with_all_tools());
    let policy = Arc::new(PolicyEngine::from_config(&config.policy));

    Ok(Arc::new(AgentRunner::with_secret_store(
        config.clone(),
        llm,
        desktop,
        registry,
        policy,
        store,
        secrets,
    )))
}

fn find_bwrap_available() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|d| d.join("bwrap").is_file())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ensure_not_root()?;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = Args::parse();

    let (config, config_path) = AlfredConfig::load_default().context("loading configuration")?;
    let config_exists = config_path.as_ref().is_some_and(|p| p.exists());

    let db_path = AuditStore::default_db_path()
        .context("cannot determine XDG data directory for Alfred SQLite database")?;
    let store = AuditStore::open(&db_path).context("opening SQLite audit database")?;
    let pruned = store.prune_older_than(config.policy.retention_days)?;
    if pruned > 0 {
        tracing::info!(pruned, "Pruned expired audit tool call records");
    }

    let secrets = build_secret_store();
    let initial_runner = build_runner_from_config(&config, store.clone(), Arc::clone(&secrets))?;
    let caps = initial_runner.desktop().capabilities();
    let runner = Arc::new(RwLock::new(initial_runner));

    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let recorder = Arc::new(PushToTalkRecorder::new());
    let stt = Arc::new(WhisperStt::from_config(&config.voice));
    let tts = Arc::new(PiperTts::from_config(&config.voice));
    let pairing = Arc::new(Mutex::new(PairingManager::new()));

    if config.remote.enabled {
        let tls = load_or_create_tls_config(&config.remote)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        let bridge = Arc::new(DaemonRemoteBridge {
            runner: Arc::clone(&runner),
            sessions: Arc::clone(&sessions),
            stt: Arc::clone(&stt),
        });
        let gw_state = GatewayState {
            config: config.remote.clone(),
            store: store.clone(),
            pairing: Arc::clone(&pairing),
            bridge,
        };
        tokio::spawn(async move {
            if let Err(e) = run_tls_gateway(gw_state, tls).await {
                tracing::error!(error = %e, "Remote phone gateway failed");
            }
        });
    }

    let socket_path = args
        .socket
        .unwrap_or_else(AlfredConfig::default_socket_path);

    if !args.quiet {
        let header = brand::render_identity_block(
            brand::colors_enabled(std::io::stdout().is_terminal()),
            "daemon",
            Some((
                &config.llm.model,
                &config.llm.base_url,
                config.is_remote_llm(),
            )),
            Some(&caps.desktop_name),
        );
        println!("{header}");
    }

    run_server(
        DaemonState {
            runner,
            store,
            secrets,
            sessions,
            config_path,
            config_exists,
            recorder,
            stt,
            tts,
            pairing,
        },
        &socket_path,
    )
    .await
}

#[cfg(unix)]
async fn run_server(state: DaemonState, socket_path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if socket_path.exists() {
        if tokio::net::UnixStream::connect(socket_path).await.is_ok() {
            bail!(
                "another alfredd daemon is already listening at {}",
                socket_path.display()
            );
        }
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding daemon socket {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;

    tracing::info!(socket = %socket_path.display(), "alfredd listening");

    let shutdown = CancellationToken::new();
    let shutdown_sig = shutdown.clone();
    tokio::spawn(async move {
        let _ = wait_for_shutdown_signal().await;
        shutdown_sig.cancel();
    });

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Shutting down alfredd gracefully");
                let r = Arc::clone(&*state.runner.read().await);
                r.handle().cancel_session(None);
                state.recorder.cancel();
                let _ = state.tts.interrupt().await;
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, st).await {
                                tracing::debug!(error = %e, "client connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "socket accept failed");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

#[cfg(not(unix))]
async fn run_server(_state: DaemonState, _socket_path: &Path) -> anyhow::Result<()> {
    bail!("alfredd IPC server currently targets Unix sockets (named pipes scheduled for v0.5)");
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(unix)]
async fn handle_client(
    stream: tokio::net::UnixStream,
    mut state: DaemonState,
) -> anyhow::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<IpcEvent>();

    let writer_task = tokio::spawn(async move {
        while let Some(ev) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&ev) else {
                continue;
            };
            line.push('\n');
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(read_half).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: IpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let _ = out_tx.send(IpcEvent::Error {
                    message: format!("invalid IPC request JSON: {e}"),
                });
                continue;
            }
        };

        match req {
            IpcRequest::Ping => {
                let _ = out_tx.send(IpcEvent::Pong {
                    version: brand::VERSION.to_string(),
                    pid: std::process::id(),
                });
            }
            IpcRequest::NewSession => {
                let id = random_id();
                let _ = state.store.create_session(&id, None);
                let mut map = state.sessions.lock().await;
                map.insert(
                    id.clone(),
                    Arc::new(Mutex::new(AgentSession::new(id.clone()))),
                );
                let _ = out_tx.send(IpcEvent::SessionCreated { session_id: id });
            }
            IpcRequest::Ask {
                session_id,
                prompt,
                origin,
            } => {
                let sid = session_id.unwrap_or_else(random_id);
                let session_arc =
                    {
                        let mut map = state.sessions.lock().await;
                        Arc::clone(map.entry(sid.clone()).or_insert_with(|| {
                            Arc::new(Mutex::new(AgentSession::new(sid.clone())))
                        }))
                    };
                let runner = Arc::clone(&*state.runner.read().await);
                let tx = out_tx.clone();
                let cancel = CancellationToken::new();

                tokio::spawn(async move {
                    let mut session = session_arc.lock().await;
                    let _ = runner
                        .run_turn(&mut session, &prompt, origin, tx, cancel)
                        .await;
                });
            }
            IpcRequest::Confirm {
                confirmation_id,
                approved,
                method,
                origin,
            } => {
                let runner = Arc::clone(&*state.runner.read().await);
                if let Err(e) = runner.handle().submit_confirmation(
                    &confirmation_id,
                    ConfirmationReply {
                        approved,
                        method,
                        origin,
                    },
                ) {
                    let _ = out_tx.send(IpcEvent::Error {
                        message: format!("confirmation failed: {e}"),
                    });
                }
            }
            IpcRequest::Stop { session_id } => {
                state.recorder.cancel();
                let _ = state.tts.interrupt().await;
                let runner = Arc::clone(&*state.runner.read().await);
                let count = runner.handle().cancel_session(session_id.as_deref());
                let _ = out_tx.send(IpcEvent::Cancelled {
                    session_id: session_id.unwrap_or_else(|| "*".to_string()),
                    reason: format!("Stopped {count} active task(s)"),
                });
            }
            IpcRequest::ListenStart => {
                let _ = state.tts.interrupt().await;
                match state.recorder.start() {
                    Ok(()) => {
                        let _ = out_tx.send(IpcEvent::ListenStarted);
                    }
                    Err(e) => {
                        let _ = out_tx.send(IpcEvent::Error {
                            message: format!("listen start failed: {e}"),
                        });
                    }
                }
            }
            IpcRequest::ListenStop { session_id } => {
                let st = state.clone();
                let tx = out_tx.clone();
                tokio::spawn(async move {
                    handle_listen_stop(st, session_id, tx).await;
                });
            }
            IpcRequest::CreatePairCode => {
                let runner = Arc::clone(&*state.runner.read().await);
                let mut mgr = state.pairing.lock().await;
                let (code, expires_in_secs) = mgr.create_pair_code();
                let ip = discover_local_ip();
                let port = runner.config().remote.port;
                let url = format!("https://{ip}:{port}/?pair={code}");
                let qr_terminal = render_terminal_qr(&url).unwrap_or_default();
                let _ = out_tx.send(IpcEvent::PairCodeCreated {
                    code,
                    url,
                    qr_terminal,
                    expires_in_secs,
                });
            }
            IpcRequest::ListPendingPairApprovals => {
                let mut mgr = state.pairing.lock().await;
                let approvals = mgr
                    .list_pending_approvals()
                    .into_iter()
                    .map(|p| PendingPairSummary {
                        approval_id: p.approval_id,
                        device_id: p.device_id,
                        device_name: p.device_name,
                    })
                    .collect();
                let _ = out_tx.send(IpcEvent::PendingPairApprovals { approvals });
            }
            IpcRequest::ApprovePair {
                approval_id,
                accepted,
            } => {
                let runner = Arc::clone(&*state.runner.read().await);
                let resolved = {
                    let mut mgr = state.pairing.lock().await;
                    mgr.resolve_pending_approval(&approval_id, accepted)
                };
                match resolved {
                    Some((dev_id, dev_name, token_hash)) => {
                        if let Err(e) = state.store.register_device(
                            &dev_id,
                            &dev_name,
                            &token_hash,
                            runner.config().policy.allow_phone_dangerous_approval,
                        ) {
                            let _ = out_tx.send(IpcEvent::Error {
                                message: format!("failed to persist paired device: {e}"),
                            });
                        } else {
                            let _ = out_tx.send(IpcEvent::PairApproved {
                                device_id: dev_id,
                                device_name: dev_name,
                                accepted: true,
                            });
                        }
                    }
                    None => {
                        let _ = out_tx.send(IpcEvent::PairApproved {
                            device_id: String::new(),
                            device_name: String::new(),
                            accepted: false,
                        });
                    }
                }
            }
            IpcRequest::ReloadConfig => match AlfredConfig::load_default() {
                Ok((new_cfg, new_path)) => {
                    match build_runner_from_config(
                        &new_cfg,
                        state.store.clone(),
                        Arc::clone(&state.secrets),
                    ) {
                        Ok(new_runner) => {
                            let (_, key_src) = new_cfg.resolve_api_key_with(state.secrets.as_ref());
                            *state.runner.write().await = new_runner;
                            state.config_exists = new_path.as_ref().is_some_and(|p| p.exists());
                            state.config_path = new_path;
                            tracing::info!(
                                model = %new_cfg.llm.model,
                                base_url = %new_cfg.llm.base_url,
                                "Reloaded Alfred configuration"
                            );
                            let _ = out_tx.send(IpcEvent::ConfigReloaded {
                                model: new_cfg.llm.model,
                                base_url: new_cfg.llm.base_url,
                                api_key_source: key_src.to_string(),
                            });
                        }
                        Err(e) => {
                            let _ = out_tx.send(IpcEvent::Error {
                                message: format!("failed to rebuild agent runner: {e}"),
                            });
                        }
                    }
                }
                Err(e) => {
                    let _ = out_tx.send(IpcEvent::Error {
                        message: format!("failed to reload config: {e}"),
                    });
                }
            },
            IpcRequest::Status => {
                let runner = Arc::clone(&*state.runner.read().await);
                let cfg = runner.config();
                let active_sessions = state.sessions.lock().await.len();
                let status = DaemonStatus {
                    version: brand::VERSION.to_string(),
                    pid: std::process::id(),
                    llm_base_url: cfg.llm.base_url.clone(),
                    llm_model: cfg.llm.model.clone(),
                    is_remote_llm: cfg.is_remote_llm(),
                    desktop: runner.desktop().capabilities(),
                    active_sessions,
                    active_tasks: runner.handle().active_task_count(),
                };
                let _ = out_tx.send(IpcEvent::StatusReport(status));
            }
            IpcRequest::Doctor => {
                let st = state.clone();
                let tx = out_tx.clone();
                tokio::spawn(async move {
                    let runner = Arc::clone(&*st.runner.read().await);
                    let cfg = runner.config();
                    let (key, key_source) = cfg.resolve_api_key_with(st.secrets.as_ref());
                    let llm_diag = runner.llm().probe_capabilities().await;
                    let desktop = runner.desktop().capabilities();
                    let apps_count = runner
                        .desktop()
                        .list_apps()
                        .await
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let db_path = st.store.path().map(Path::to_path_buf);
                    let db_perms_ok = db_path
                        .as_deref()
                        .and_then(|p| verify_db_permissions(p).ok())
                        .unwrap_or(false);
                    let cfg_exists =
                        st.config_path.as_ref().is_some_and(|p| p.exists()) || st.config_exists;

                    let report = DoctorCheckReport {
                        daemon_version: brand::VERSION.to_string(),
                        daemon_pid: std::process::id(),
                        config_path: st.config_path.map(|p| p.display().to_string()),
                        config_exists: cfg_exists,
                        db_path: db_path.map(|p| p.display().to_string()),
                        db_permissions_ok: db_perms_ok,
                        llm_base_url: cfg.llm.base_url.clone(),
                        llm_model: cfg.llm.model.clone(),
                        llm_api_key_present: key.is_some(),
                        llm_api_key_source: key_source.to_string(),
                        llm_diagnostics: llm_diag,
                        desktop,
                        installed_apps_count: apps_count,
                        bwrap_available: find_bwrap_available(),
                        voice_enabled: cfg.voice.enabled,
                        voice_mic_available: default_input_available(),
                        whisper_model_path: st.stt.model_path().display().to_string(),
                        whisper_model_present: st.stt.is_model_ready(),
                        piper_ready: st.tts.is_ready(),
                        remote_enabled: cfg.remote.enabled,
                        remote_port: cfg.remote.port,
                    };
                    let _ = tx.send(IpcEvent::DoctorReport(Box::new(report)));
                });
            }
            IpcRequest::ListLog { limit } => match st_recent_logs(&state, limit) {
                Ok(entries) => {
                    let _ = out_tx.send(IpcEvent::AuditLog { entries });
                }
                Err(e) => {
                    let _ = out_tx.send(IpcEvent::Error {
                        message: format!("failed to read audit log: {e}"),
                    });
                }
            },
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

fn st_recent_logs(
    state: &DaemonState,
    limit: usize,
) -> Result<Vec<alfred_policy::ToolCallRecord>, alfred_policy::PolicyError> {
    state.store.recent_tool_calls(limit.clamp(1, 500))
}

async fn handle_listen_stop(
    state: DaemonState,
    session_id: Option<String>,
    out_tx: mpsc::UnboundedSender<IpcEvent>,
) {
    let runner = Arc::clone(&*state.runner.read().await);
    let mut samples = match state.recorder.stop() {
        Ok(s) => s,
        Err(e) => {
            let _ = out_tx.send(IpcEvent::Error {
                message: format!("listen stop failed: {e}"),
            });
            return;
        }
    };

    if runner.config().voice.debug_keep_audio
        && let Some(data_dir) = state.store.path().and_then(|p| p.parent())
    {
        let _ = write_debug_wav(&data_dir.join("debug-audio"), &samples);
    }

    let transcript_res = state.stt.transcribe(&samples).await;
    samples.fill(0.0);
    drop(samples);

    let transcript = match transcript_res {
        Ok(t) => t,
        Err(e) => {
            let _ = out_tx.send(IpcEvent::Error {
                message: format!("speech transcription failed: {e}"),
            });
            return;
        }
    };

    let sid = session_id.unwrap_or_else(random_id);
    let _ = out_tx.send(IpcEvent::Transcript {
        session_id: sid.clone(),
        text: transcript.clone(),
    });

    if transcript.trim().is_empty() {
        let _ = out_tx.send(IpcEvent::Done {
            session_id: sid,
            final_reply: String::new(),
        });
        return;
    }

    let session_arc = {
        let mut map = state.sessions.lock().await;
        Arc::clone(
            map.entry(sid.clone())
                .or_insert_with(|| Arc::new(Mutex::new(AgentSession::new(sid)))),
        )
    };

    let (turn_tx, mut turn_rx) = mpsc::unbounded_channel();
    let forward_tx = out_tx.clone();
    let tts = Arc::clone(&state.tts);
    let tts_ready = runner.config().voice.enabled && tts.is_ready();
    let desktop = Arc::clone(runner.desktop());

    let tts_forward = tokio::spawn(async move {
        let mut chunker = SentenceChunker::default();
        while let Some(ev) = turn_rx.recv().await {
            match &ev {
                IpcEvent::ReplyDelta { delta, .. } if tts_ready => {
                    for sentence in chunker.push_delta(delta) {
                        let _ = tts.speak_sentence(&sentence).await;
                    }
                }
                IpcEvent::ConfirmRequest { tool_name, .. } => {
                    let _ = desktop
                        .notify(
                            "Alfred needs confirmation",
                            Some(&format!("Approve `{tool_name}` via key press or tap.")),
                        )
                        .await;
                    if tts_ready {
                        let _ = tts.speak_sentence("Confirmation required on screen.").await;
                    }
                }
                IpcEvent::Done { .. } if tts_ready => {
                    if let Some(last) = chunker.flush() {
                        let _ = tts.speak_sentence(&last).await;
                    }
                }
                _ => {}
            }
            let _ = forward_tx.send(ev);
        }
    });

    let mut session = session_arc.lock().await;
    let _ = runner
        .run_turn(
            &mut session,
            &transcript,
            ClientOrigin::LocalCli,
            turn_tx,
            CancellationToken::new(),
        )
        .await;
    let _ = tts_forward.await;
}
