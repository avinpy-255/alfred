//! `alfred` CLI client for Alfred.

mod setup;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use alfred_core::brand;
use alfred_core::config::AlfredConfig;
use alfred_core::ipc::{DaemonStatus, DoctorCheckReport, IpcEvent, IpcRequest};
use alfred_llm::ActiveToolMode;
#[cfg(not(target_os = "linux"))]
use alfred_platform::secrets::NoopSecretStore;
use alfred_platform::secrets::SecretStore;
use alfred_policy::{ApprovalMethod, AuditStore, ClientOrigin, Risk};
use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser, Debug)]
#[command(
    name = "alfred",
    version,
    about = "Alfred — Local-first AI desktop agent (permissions enforced in Rust)",
    before_help = brand::BANNER
)]
struct Cli {
    /// Custom daemon Unix socket path (defaults to $XDG_RUNTIME_DIR/alfred.sock).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Do not auto-start `alfredd` if the daemon socket is not running.
    #[arg(long, global = true)]
    no_autostart: bool,

    /// Suppress the ASCII brand banner (useful when scripting output).
    #[arg(long, short, global = true)]
    quiet: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Guided provider, model, and API key setup (stores keys in system keyring).
    Setup,
    /// Run a single request and exit.
    Ask {
        /// Prompt text to send to Alfred.
        #[arg(required = true, num_args = 1..)]
        prompt: Vec<String>,
    },
    /// Cancel the currently running task and its child processes.
    Stop,
    /// Check LLM, tool calling mode, audio, desktop, and storage health.
    Doctor,
    /// Inspect tool call audit history.
    Log {
        /// Maximum number of recent tool calls to display.
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Configuration helpers.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Push-to-talk voice capture controls (v0.2).
    Listen {
        #[command(subcommand)]
        action: ListenAction,
    },
    /// Pair a phone browser microphone client over HTTPS/QR (v0.3).
    Pair,
    /// Manage paired phone clients.
    Devices {
        #[command(subcommand)]
        action: DeviceAction,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Write a default `~/.config/alfred/config.toml` if one does not exist.
    Init,
    /// Print the active config path and effective non-secret settings.
    Show,
}

#[derive(Subcommand, Debug)]
enum ListenAction {
    Start,
    Stop,
}

#[derive(Subcommand, Debug)]
enum DeviceAction {
    List,
    Revoke { id: String },
}

fn ensure_not_root() -> anyhow::Result<()> {
    #[cfg(unix)]
    if nix::unistd::geteuid().is_root() {
        bail!(
            "Alfred refuses to run as root (ALFRED_SPEC.md section 8). Run `alfred` as your normal desktop user."
        );
    }
    Ok(())
}

fn build_secret_store() -> Box<dyn SecretStore> {
    #[cfg(target_os = "linux")]
    {
        Box::new(alfred_platform_linux::keyring::LinuxKeyring::new())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Box::new(NoopSecretStore)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ensure_not_root()?;

    let cli = Cli::parse();
    let socket_path = cli
        .socket
        .clone()
        .unwrap_or_else(AlfredConfig::default_socket_path);
    let use_color = brand::colors_enabled(std::io::stdout().is_terminal());
    let secrets = build_secret_store();

    match cli.command {
        None => {
            run_interactive(
                &socket_path,
                !cli.no_autostart,
                cli.quiet,
                use_color,
                secrets.as_ref(),
            )
            .await
        }
        Some(Commands::Setup) => {
            setup::run_guided_setup(secrets.as_ref(), use_color, !cli.quiet).await?;
            reload_daemon_if_running(&socket_path).await;
            Ok(())
        }
        Some(Commands::Ask { prompt }) => {
            let text = prompt.join(" ");
            run_ask(&socket_path, !cli.no_autostart, cli.quiet, use_color, &text).await
        }
        Some(Commands::Stop) => run_stop(&socket_path).await,
        Some(Commands::Doctor) => {
            run_doctor(&socket_path, !cli.no_autostart, cli.quiet, use_color).await
        }
        Some(Commands::Log { limit }) => {
            run_log(&socket_path, !cli.no_autostart, cli.quiet, use_color, limit).await
        }
        Some(Commands::Config { action }) => {
            run_config_cmd(action, cli.quiet, use_color, secrets.as_ref())
        }
        Some(Commands::Listen { action }) => {
            run_listen(&socket_path, !cli.no_autostart, action, use_color).await
        }
        Some(Commands::Pair) => {
            run_pair(&socket_path, !cli.no_autostart, cli.quiet, use_color).await
        }
        Some(Commands::Devices { action }) => run_devices_cmd(action),
    }
}

struct IpcClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl IpcClient {
    async fn connect(socket_path: &Path, autostart: bool) -> anyhow::Result<Self> {
        match UnixStream::connect(socket_path).await {
            Ok(stream) => Ok(Self::from_stream(stream)),
            Err(err) if autostart => {
                spawn_daemon(socket_path).with_context(|| {
                    format!(
                        "daemon not listening at {} ({err}); failed to auto-start alfredd",
                        socket_path.display()
                    )
                })?;
                for _ in 0..40 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if let Ok(stream) = UnixStream::connect(socket_path).await {
                        return Ok(Self::from_stream(stream));
                    }
                }
                bail!(
                    "started `alfredd`, but {} did not become ready in time",
                    socket_path.display()
                );
            }
            Err(err) => Err(err).with_context(|| {
                format!(
                    "cannot connect to alfredd at {} (is `alfredd` running?)",
                    socket_path.display()
                )
            }),
        }
    }

    fn from_stream(stream: UnixStream) -> Self {
        let (r, w) = stream.into_split();
        Self {
            reader: BufReader::new(r),
            writer: w,
        }
    }

    async fn send(&mut self, req: &IpcRequest) -> anyhow::Result<()> {
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<Option<IpcEvent>> {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        let ev: IpcEvent = serde_json::from_str(line.trim())
            .with_context(|| format!("invalid event JSON from daemon: {}", line.trim()))?;
        Ok(Some(ev))
    }
}

async fn reload_daemon_if_running(socket_path: &Path) {
    if let Ok(mut client) = IpcClient::connect(socket_path, false).await
        && client.send(&IpcRequest::ReloadConfig).await.is_ok()
        && let Ok(Some(IpcEvent::ConfigReloaded {
            model,
            base_url,
            api_key_source,
        })) = client.recv().await
    {
        println!("Reloaded running daemon: {model} ({base_url}, key={api_key_source})");
    }
}

fn spawn_daemon(socket_path: &Path) -> anyhow::Result<()> {
    let daemon_bin = find_daemon_binary()?;
    let mut cmd = std::process::Command::new(daemon_bin);
    cmd.arg("--quiet")
        .arg("--socket")
        .arg(socket_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()?;
    Ok(())
}

fn find_daemon_binary() -> anyhow::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("alfredd");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("alfredd");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    bail!("could not locate `alfredd` binary next to `alfred` or on PATH");
}

async fn fetch_status(client: &mut IpcClient) -> anyhow::Result<DaemonStatus> {
    client.send(&IpcRequest::Status).await?;
    while let Some(ev) = client.recv().await? {
        match ev {
            IpcEvent::StatusReport(status) => return Ok(status),
            IpcEvent::Error { message } => bail!(message),
            _ => {}
        }
    }
    bail!("daemon closed connection before returning status");
}

async fn run_interactive(
    socket_path: &Path,
    autostart: bool,
    quiet: bool,
    use_color: bool,
    secrets: &dyn SecretStore,
) -> anyhow::Result<()> {
    let mut client = IpcClient::connect(socket_path, autostart).await?;
    let mut status = fetch_status(&mut client).await?;

    if !quiet {
        let header = brand::render_identity_block(
            use_color,
            "interactive chat",
            Some((
                &status.llm_model,
                &status.llm_base_url,
                status.is_remote_llm,
            )),
            Some(&status.desktop.desktop_name),
        );
        println!("{header}");
    }

    if let Ok((cfg, cfg_path)) = AlfredConfig::load_default()
        && cfg.needs_setup(cfg_path.as_deref())
        && std::io::stdin().is_terminal()
    {
        println!("Alfred does not have an LLM provider configured yet.");
        print!("Run guided setup now? [Y/n]: ");
        std::io::stdout().flush()?;
        let mut ans = String::new();
        std::io::stdin().read_line(&mut ans)?;
        let ans = ans.trim().to_ascii_lowercase();
        if ans.is_empty() || ans == "y" || ans == "yes" {
            setup::run_guided_setup(secrets, use_color, false).await?;
            client.send(&IpcRequest::ReloadConfig).await?;
            if let Some(IpcEvent::ConfigReloaded { .. }) = client.recv().await? {
                status = fetch_status(&mut client).await?;
                println!(
                    "Ready! Connected to {} ({}).\n",
                    status.llm_model, status.llm_base_url
                );
            }
        }
    }

    if !quiet {
        println!(
            "Type a request, or `/setup`, `/help`, `/new`, `/status`, `/log`, `/exit`. Ctrl+C cancels an active task.\n"
        );
    }

    client.send(&IpcRequest::NewSession).await?;
    let mut session_id = match client.recv().await? {
        Some(IpcEvent::SessionCreated { session_id }) => session_id,
        Some(IpcEvent::Error { message }) => bail!(message),
        _ => bail!("unexpected handshake response from daemon"),
    };

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();

    loop {
        if use_color {
            print!("\x1b[1;36malfred>\x1b[0m ");
        } else {
            print!("alfred> ");
        }
        std::io::stdout().flush()?;

        let line = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!();
                continue;
            }
            res = stdin_lines.next_line() => res?,
        };

        let Some(raw) = line else {
            println!();
            break;
        };
        let input = raw.trim();
        if input.is_empty() {
            continue;
        }

        match input {
            "/exit" | "/quit" | "exit" | "quit" => break,
            "/setup" => {
                if let Err(e) = setup::run_guided_setup(secrets, use_color, false).await {
                    println!("Setup cancelled: {e}");
                    continue;
                }
                client.send(&IpcRequest::ReloadConfig).await?;
                match client.recv().await? {
                    Some(IpcEvent::ConfigReloaded {
                        model,
                        base_url,
                        api_key_source,
                    }) => {
                        println!("Reloaded daemon: {model} ({base_url}, key={api_key_source})");
                    }
                    Some(IpcEvent::Error { message }) => {
                        eprintln!("Reload error: {message}");
                    }
                    _ => {}
                }
                continue;
            }
            "/help" => {
                println!("Commands:");
                println!("  /setup   Choose LLM provider, model, and save API key to keyring");
                println!("  /new     Start a fresh session (clears conversation & taint state)");
                println!("  /status  Show daemon model and desktop capability status");
                println!("  /log     Show last 15 audit log entries");
                println!("  /exit    Exit interactive chat");
                continue;
            }
            "/new" => {
                client.send(&IpcRequest::NewSession).await?;
                if let Some(IpcEvent::SessionCreated { session_id: new_id }) = client.recv().await?
                {
                    session_id = new_id;
                    println!("Started new session {session_id}");
                }
                continue;
            }
            "/status" => {
                let st = fetch_status(&mut client).await?;
                println!(
                    "Daemon pid={} v{} | Model={} ({}) | Desktop={} | Active tasks={}",
                    st.pid,
                    st.version,
                    st.llm_model,
                    st.llm_base_url,
                    st.desktop.desktop_name,
                    st.active_tasks
                );
                continue;
            }
            "/log" => {
                client.send(&IpcRequest::ListLog { limit: 15 }).await?;
                if let Some(IpcEvent::AuditLog { entries }) = client.recv().await? {
                    print_audit_entries(&entries);
                }
                continue;
            }
            _ => {}
        }

        client
            .send(&IpcRequest::Ask {
                session_id: Some(session_id.clone()),
                prompt: input.to_string(),
                origin: ClientOrigin::LocalCli,
            })
            .await?;
        drive_turn_events(&mut client, Some(session_id.clone()), use_color).await?;
    }

    Ok(())
}

async fn run_ask(
    socket_path: &Path,
    autostart: bool,
    quiet: bool,
    use_color: bool,
    prompt: &str,
) -> anyhow::Result<()> {
    let mut client = IpcClient::connect(socket_path, autostart).await?;
    if !quiet && std::io::stdout().is_terminal() {
        let status = fetch_status(&mut client).await?;
        let header = brand::render_identity_block(
            use_color,
            "ask",
            Some((
                &status.llm_model,
                &status.llm_base_url,
                status.is_remote_llm,
            )),
            Some(&status.desktop.desktop_name),
        );
        println!("{header}");
    }

    client
        .send(&IpcRequest::Ask {
            session_id: None,
            prompt: prompt.to_string(),
            origin: ClientOrigin::LocalCli,
        })
        .await?;
    drive_turn_events(&mut client, None, use_color).await
}

async fn drive_turn_events(
    client: &mut IpcClient,
    session_id: Option<String>,
    use_color: bool,
) -> anyhow::Result<()> {
    let mut printed_any_delta = false;
    let mut active_sid = session_id;

    loop {
        let ev = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                client.send(&IpcRequest::Stop { session_id: active_sid.clone() }).await?;
                if printed_any_delta {
                    println!();
                }
                println!("[Cancelling active task...]");
                continue;
            }
            msg = client.recv() => msg?,
        };

        let Some(ev) = ev else {
            if printed_any_delta {
                println!();
            }
            bail!("daemon closed connection unexpectedly");
        };

        match ev {
            IpcEvent::Transcript {
                session_id: sid,
                text,
            } => {
                active_sid = Some(sid);
                println!("You (voice): {text}");
            }
            IpcEvent::ReplyDelta {
                session_id: sid,
                delta,
            } => {
                active_sid = Some(sid);
                print!("{delta}");
                std::io::stdout().flush()?;
                printed_any_delta = true;
            }
            IpcEvent::ToolActionShown {
                session_id: sid,
                tool_name,
                risk,
                preview,
            } => {
                active_sid = Some(sid);
                if printed_any_delta {
                    println!();
                    printed_any_delta = false;
                }
                if use_color {
                    println!("\x1b[36m[action:{risk}] {tool_name}: {preview}\x1b[0m");
                } else {
                    println!("[action:{risk}] {tool_name}: {preview}");
                }
            }
            IpcEvent::ConfirmRequest {
                session_id: sid,
                confirmation_id,
                tool_name,
                risk,
                preview,
                args,
                tainted_by,
                expires_in_secs,
            } => {
                active_sid = Some(sid);
                if printed_any_delta {
                    println!();
                    printed_any_delta = false;
                }
                let approved = prompt_confirmation(
                    &tool_name,
                    risk,
                    &preview,
                    &args,
                    &tainted_by,
                    expires_in_secs,
                    use_color,
                )
                .await;

                client
                    .send(&IpcRequest::Confirm {
                        confirmation_id,
                        approved,
                        method: ApprovalMethod::KeyPressOrTap,
                        origin: ClientOrigin::LocalCli,
                    })
                    .await?;
            }
            IpcEvent::ToolResult {
                session_id: sid,
                tool_name,
                status,
                truncated,
            } => {
                active_sid = Some(sid);
                if status != "ok" || truncated {
                    let trunc_note = if truncated {
                        " (truncated to 16 KB)"
                    } else {
                        ""
                    };
                    println!("[tool {tool_name}: {status}{trunc_note}]");
                }
            }
            IpcEvent::Done {
                session_id: _,
                final_reply,
            } => {
                if !printed_any_delta && !final_reply.is_empty() {
                    print!("{final_reply}");
                }
                println!();
                break;
            }
            IpcEvent::Cancelled { reason, .. } => {
                if printed_any_delta {
                    println!();
                }
                println!("[cancelled] {reason}");
                break;
            }
            IpcEvent::Error { message } => {
                if printed_any_delta {
                    println!();
                }
                if use_color {
                    eprintln!("\x1b[31mError: {message}\x1b[0m");
                } else {
                    eprintln!("Error: {message}");
                }
                break;
            }
            _ => {}
        }
    }

    Ok(())
}

async fn prompt_confirmation(
    tool_name: &str,
    risk: Risk,
    preview: &str,
    args: &serde_json::Value,
    tainted_by: &[String],
    expires_in_secs: u64,
    use_color: bool,
) -> bool {
    println!();
    if use_color {
        println!(
            "\x1b[1;33m=== CONFIRMATION REQUIRED ({risk} · expires in {expires_in_secs}s) ===\x1b[0m"
        );
    } else {
        println!("=== CONFIRMATION REQUIRED ({risk} · expires in {expires_in_secs}s) ===");
    }
    println!("Tool:    {tool_name}");
    for line in preview.lines() {
        println!("Preview: {line}");
    }
    println!("Args:    {args}");
    if !tainted_by.is_empty() {
        let warn = format!(
            "WARNING: External content was read earlier ({}); fresh approval required!",
            tainted_by.join(", ")
        );
        if use_color {
            println!("\x1b[1;31m{warn}\x1b[0m");
        } else {
            println!("{warn}");
        }
    }

    if !std::io::stdin().is_terminal() {
        println!("No interactive TTY available on stdin — denying automatically.");
        return false;
    }

    print!("Approve this exact action? [y/N]: ");
    let _ = std::io::stdout().flush();

    let res = tokio::time::timeout(
        Duration::from_secs(expires_in_secs),
        tokio::task::spawn_blocking(|| {
            let mut input = String::new();
            std::io::stdin().read_line(&mut input).map(|_| input)
        }),
    )
    .await;

    match res {
        Ok(Ok(Ok(line))) => {
            let ans = line.trim().to_ascii_lowercase();
            matches!(ans.as_str(), "y" | "yes")
        }
        _ => {
            println!("\nNo timely approval received — denied.");
            false
        }
    }
}

async fn run_listen(
    socket_path: &Path,
    autostart: bool,
    action: ListenAction,
    use_color: bool,
) -> anyhow::Result<()> {
    let mut client = IpcClient::connect(socket_path, autostart).await?;
    match action {
        ListenAction::Start => {
            client.send(&IpcRequest::ListenStart).await?;
            match client.recv().await? {
                Some(IpcEvent::ListenStarted) => {
                    println!("Listening (push-to-talk started)...");
                    Ok(())
                }
                Some(IpcEvent::Error { message }) => bail!(message),
                _ => bail!("unexpected response from daemon"),
            }
        }
        ListenAction::Stop => {
            client
                .send(&IpcRequest::ListenStop { session_id: None })
                .await?;
            drive_turn_events(&mut client, None, use_color).await
        }
    }
}

async fn run_pair(
    socket_path: &Path,
    autostart: bool,
    quiet: bool,
    use_color: bool,
) -> anyhow::Result<()> {
    if !quiet && std::io::stdout().is_terminal() {
        println!(
            "{}",
            brand::render_identity_block(use_color, "phone pairing", None, None)
        );
    }

    let mut client = IpcClient::connect(socket_path, autostart).await?;
    let _status = fetch_status(&mut client).await?;

    let (cfg, _) = AlfredConfig::load_default()?;
    if !cfg.remote.enabled {
        println!("NOTE: `remote.enabled` is currently `false` in config.toml.");
        println!(
            "Set `[remote] enabled = true` and restart `alfredd` for phone connections to reach port {}.",
            cfg.remote.port
        );
    }

    client.send(&IpcRequest::CreatePairCode).await?;
    let (url, code, expires) = match client.recv().await? {
        Some(IpcEvent::PairCodeCreated {
            code,
            url,
            qr_terminal,
            expires_in_secs,
        }) => {
            println!("{qr_terminal}");
            (url, code, expires_in_secs)
        }
        Some(IpcEvent::Error { message }) => bail!(message),
        _ => bail!("unexpected pairing response from daemon"),
    };

    println!("URL:  {url}");
    println!("Code: {code} (valid for {expires} seconds)");
    println!("Waiting for phone pairing request (Ctrl+C to cancel)...");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(expires);
    while tokio::time::Instant::now() < deadline {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nPairing cancelled.");
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        client.send(&IpcRequest::ListPendingPairApprovals).await?;
        if let Some(IpcEvent::PendingPairApprovals { approvals }) = client.recv().await? {
            for pending in approvals {
                print!(
                    "Accept new phone device '{}' ({})? [y/N]: ",
                    pending.device_name, pending.device_id
                );
                std::io::stdout().flush()?;
                let accepted = if std::io::stdin().is_terminal() {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                } else {
                    false
                };
                client
                    .send(&IpcRequest::ApprovePair {
                        approval_id: pending.approval_id,
                        accepted,
                    })
                    .await?;
                if let Some(IpcEvent::PairApproved {
                    device_id,
                    device_name,
                    accepted,
                }) = client.recv().await?
                {
                    if accepted {
                        println!("Paired device '{device_name}' ({device_id}).");
                    } else {
                        println!("Pairing rejected.");
                    }
                    return Ok(());
                }
            }
        }
    }

    println!("Pairing window expired.");
    Ok(())
}

async fn run_stop(socket_path: &Path) -> anyhow::Result<()> {
    let mut client = IpcClient::connect(socket_path, false).await?;
    client.send(&IpcRequest::Stop { session_id: None }).await?;
    if let Some(ev) = client.recv().await? {
        match ev {
            IpcEvent::Cancelled { reason, .. } => println!("{reason}"),
            IpcEvent::Error { message } => bail!(message),
            other => println!("{other:?}"),
        }
    }
    Ok(())
}

async fn run_doctor(
    socket_path: &Path,
    autostart: bool,
    quiet: bool,
    use_color: bool,
) -> anyhow::Result<()> {
    if !quiet {
        println!(
            "{}",
            brand::render_identity_block(use_color, "doctor", None, None)
        );
    }

    println!("[ok] Not running as root");
    println!("[ok] Runtime socket target: {}", socket_path.display());

    let mut client = IpcClient::connect(socket_path, autostart).await?;
    client.send(&IpcRequest::Doctor).await?;

    while let Some(ev) = client.recv().await? {
        match ev {
            IpcEvent::DoctorReport(report) => {
                print_doctor_report(&report, use_color);
                return Ok(());
            }
            IpcEvent::Error { message } => bail!(message),
            _ => {}
        }
    }
    bail!("daemon closed connection before completing doctor check");
}

fn print_doctor_report(r: &DoctorCheckReport, use_color: bool) {
    let ok = if use_color {
        "\x1b[32m[ok]\x1b[0m"
    } else {
        "[ok]"
    };
    let warn = if use_color {
        "\x1b[33m[warn]\x1b[0m"
    } else {
        "[warn]"
    };
    let fail = if use_color {
        "\x1b[31m[fail]\x1b[0m"
    } else {
        "[fail]"
    };
    let flag = |b: bool| if b { ok } else { warn };

    println!(
        "{ok} Daemon running: v{} (pid {})",
        r.daemon_version, r.daemon_pid
    );
    match (&r.config_path, r.config_exists) {
        (Some(p), true) => println!("{ok} Config file: {p}"),
        (Some(p), false) => {
            println!("{warn} Config file missing ({p}); run `alfred setup`")
        }
        (None, _) => println!("{warn} Config directory unavailable; using defaults"),
    }
    match (&r.db_path, r.db_permissions_ok) {
        (Some(p), true) => println!("{ok} Audit SQLite DB (0600): {p}"),
        (Some(p), false) => println!("{warn} Audit SQLite DB permissions are not 0600: {p}"),
        (None, _) => println!("{warn} Audit DB path unknown"),
    }

    println!();
    println!("Desktop backend: {}", r.desktop.desktop_name);
    println!(
        "  {} list_windows  {} focus_window  {} open_app ({} entries)  {} set_volume",
        flag(r.desktop.list_windows),
        flag(r.desktop.focus_window),
        flag(r.desktop.launch_app),
        r.installed_apps_count,
        flag(r.desktop.set_volume),
    );
    println!(
        "  {} media_control  {} set_brightness  {} notify  {} system_info  {} screenshot",
        flag(r.desktop.media_control),
        flag(r.desktop.set_brightness),
        flag(r.desktop.notify),
        flag(r.desktop.system_info),
        flag(r.desktop.screenshot),
    );
    println!(
        "  {} type_text  {} press_keys  {} manage_service  {} install_package  {} bwrap sandbox",
        flag(r.desktop.type_text),
        flag(r.desktop.press_keys),
        flag(r.desktop.manage_service),
        flag(r.desktop.install_package),
        flag(r.bwrap_available),
    );

    println!();
    println!("LLM endpoint: {} (model: {})", r.llm_base_url, r.llm_model);
    if r.llm_diagnostics.is_remote {
        println!("{warn} Remote LLM: prompts and tool outputs leave this computer.");
    } else {
        println!("{ok} Local LLM endpoint");
    }
    println!(
        "  {} API key present: {} (source={})",
        flag(r.llm_api_key_present),
        r.llm_api_key_present,
        r.llm_api_key_source
    );
    if r.llm_diagnostics.reachable {
        println!("{ok} LLM reachable");
        println!(
            "  {} Configured model listed in /models: {}",
            flag(r.llm_diagnostics.configured_model_present),
            r.llm_diagnostics.configured_model_present
        );
        let mode_str = match r.llm_diagnostics.recommended_mode {
            ActiveToolMode::Native => "native tool calling",
            ActiveToolMode::JsonFallback => "strict JSON action fallback",
        };
        if r.llm_diagnostics.native_tool_calling || r.llm_diagnostics.json_fallback_ready {
            println!("{ok} Active tool mode: {mode_str}");
        } else {
            println!("{fail} Neither native tool calling nor JSON fallback succeeded");
        }
    } else {
        println!("{fail} LLM endpoint unreachable (run `alfred setup` to configure a provider)");
    }
    for detail in &r.llm_diagnostics.details {
        println!("  - {detail}");
    }

    println!();
    println!(
        "Voice: {} | {} mic input | {} Whisper model ({}) | {} Piper TTS",
        if r.voice_enabled {
            "enabled"
        } else {
            "disabled (default)"
        },
        flag(r.voice_mic_available),
        flag(r.whisper_model_present),
        r.whisper_model_path,
        flag(r.piper_ready),
    );
    println!(
        "Phone gateway: {} (port {})",
        if r.remote_enabled {
            "enabled"
        } else {
            "disabled (default)"
        },
        r.remote_port
    );
}

async fn run_log(
    socket_path: &Path,
    autostart: bool,
    quiet: bool,
    use_color: bool,
    limit: usize,
) -> anyhow::Result<()> {
    if !quiet && std::io::stdout().is_terminal() {
        println!(
            "{}",
            brand::render_identity_block(use_color, "audit log", None, None)
        );
    }

    let entries = if let Ok(mut client) = IpcClient::connect(socket_path, autostart).await {
        client.send(&IpcRequest::ListLog { limit }).await?;
        match client.recv().await? {
            Some(IpcEvent::AuditLog { entries }) => entries,
            Some(IpcEvent::Error { message }) => bail!(message),
            _ => bail!("unexpected response from daemon"),
        }
    } else {
        let db_path = AuditStore::default_db_path()
            .context("cannot determine XDG data directory for audit DB")?;
        if !db_path.exists() {
            println!("No audit database exists yet at {}.", db_path.display());
            return Ok(());
        }
        AuditStore::open(&db_path)?.recent_tool_calls(limit)?
    };

    print_audit_entries(&entries);
    Ok(())
}

fn print_audit_entries(entries: &[alfred_policy::ToolCallRecord]) {
    if entries.is_empty() {
        println!("No tool calls logged yet.");
        return;
    }
    for e in entries {
        println!(
            "{} | {} [{}] | decision={} | status={} | args={}",
            e.created_at, e.tool_name, e.risk, e.decision, e.result_status, e.arguments_json
        );
        if let Some(ref taint) = e.tainted_by {
            println!("  tainted_by: {taint}");
        }
    }
}

fn run_config_cmd(
    action: ConfigAction,
    quiet: bool,
    use_color: bool,
    secrets: &dyn SecretStore,
) -> anyhow::Result<()> {
    if !quiet && std::io::stdout().is_terminal() {
        println!(
            "{}",
            brand::render_identity_block(use_color, "config", None, None)
        );
    }
    match action {
        ConfigAction::Init => {
            let path = AlfredConfig::default_config_path()
                .context("cannot determine XDG config directory")?;
            if AlfredConfig::write_sample_if_missing(&path)? {
                println!(
                    "Created starter config (mode 0600) at {} — run `alfred setup` to configure your LLM.",
                    path.display()
                );
            } else {
                println!("Config already exists at {}", path.display());
            }
            Ok(())
        }
        ConfigAction::Show => {
            let (cfg, path) = AlfredConfig::load_default()?;
            let (key, src) = cfg.resolve_api_key_with(secrets);
            println!(
                "Config path: {}",
                path.map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<unavailable>".to_string())
            );
            println!(
                "Provider:    {}",
                cfg.llm
                    .provider
                    .as_deref()
                    .unwrap_or("<custom/unspecified>")
            );
            println!(
                "LLM:         base_url={}, model={}, key_present={} (source={})",
                cfg.llm.base_url,
                cfg.llm.model,
                key.is_some(),
                src
            );
            println!("Allowed roots: {:?}", cfg.policy.allowed_roots);
            println!("Auto-allow:    {:?}", cfg.policy.auto_allow);
            println!(
                "Sandbox:       bwrap={}, allow_network={}",
                cfg.policy.sandbox_commands, cfg.policy.sandbox_allow_network
            );
            Ok(())
        }
    }
}

fn run_devices_cmd(action: DeviceAction) -> anyhow::Result<()> {
    let db_path =
        AuditStore::default_db_path().context("cannot determine XDG data directory for DB")?;
    if !db_path.exists() {
        println!("No paired devices database exists yet.");
        return Ok(());
    }
    let store = AuditStore::open(&db_path)?;
    match action {
        DeviceAction::List => {
            let devices = store.list_devices()?;
            if devices.is_empty() {
                println!("No paired phone devices.");
            } else {
                for d in devices {
                    println!(
                        "{} | {} | allow_dangerous={} | revoked={:?}",
                        d.id, d.name, d.allow_dangerous, d.revoked_at
                    );
                }
            }
        }
        DeviceAction::Revoke { id } => {
            if store.revoke_device(&id)? {
                println!("Revoked device '{id}'.");
            } else {
                println!("Device '{id}' not found or already revoked.");
            }
        }
    }
    Ok(())
}
