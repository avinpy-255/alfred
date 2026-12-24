# Alfred: Technical Specification

**Status:** Draft 0.1 · **Date:** 24 December 2026 · **Language:** Rust · **First target:** Linux (Hyprland/Wayland)

## 1. Overview

Alfred is an open-source AI agent that controls a desktop computer. The user types or speaks a request, an LLM chooses tools, and Alfred runs them under a permission system.

### Goals

- Carry out real desktop tasks: apps, windows, files, media, system settings.
- Accept text, PC microphone, or phone microphone input.
- Run as a lightweight background service.
- Share one core between Linux and Windows.
- Work with any OpenAI-compatible LLM API. NVIDIA Nemotron is the first one tested.

### Non-goals for v0.x

- Fully unattended operation.
- Running as root.
- Training or bundling an LLM.
- Pixel-based "computer use" (screenshot, then click).
- macOS support.

### A note on speed

Rust gives a small memory footprint, fast startup, a single binary and safer concurrency. It will not make the model think faster. Most of the delay comes from LLM and speech-to-text inference, so streaming matters more than micro-optimisation.

## 2. Design principles

1. **The model proposes, Alfred decides.** Permissions are enforced in Rust, never by the prompt.
2. **Typed tools over shell.** A narrow tool is safer and more reliable than a free-form command.
3. **External content is data.** Files, web pages and window titles never grant permission.
4. **Everything is logged.**
5. **Local first.** Speech runs locally. The user is told what is sent to a remote LLM.

## 3. Architecture

```mermaid
flowchart LR
  CLI[CLI] --> D
  MIC[PC mic] --> STT[Speech to text] --> D
  PH[Phone web page] --> GW[Remote gateway] --> STT
  D[alfredd daemon] <--> LLM[LLM API]
  D --> P[Policy engine]
  P --> T[Tool registry]
  T --> PL[Platform adapter]
  D --> TTS[Text to speech]
  D --> LOG[(SQLite)]
```

There are two binaries: `alfredd` (the daemon) and `alfred` (the CLI client). They talk over a Unix socket at `$XDG_RUNTIME_DIR/alfred.sock` with mode `0600`. Windows will use a named pipe.

## 4. Workspace layout

```
alfred/
  Cargo.toml
  crates/
    alfred-core/            # agent loop, sessions, events
    alfred-llm/             # OpenAI-compatible client
    alfred-tools/           # tool trait, registry, built-in tools
    alfred-policy/          # permissions, confirmations, audit
    alfred-platform/        # platform traits only
    alfred-platform-linux/
    alfred-platform-windows/  # later
    alfred-voice/           # capture, STT, TTS, wake word
    alfred-remote/          # phone gateway and web page
    alfred-daemon/
    alfred-cli/
```

`alfred-core` must not depend on any OS-specific crate.

## 5. Suggested crates

| Need | Crate or program |
|---|---|
| Async runtime | `tokio` |
| HTTP and streaming | `reqwest`, `eventsource-stream` |
| Serialisation | `serde`, `serde_json`, `toml` |
| Tool argument schemas | `schemars` |
| CLI | `clap` |
| Errors and logs | `thiserror`, `anyhow`, `tracing` |
| Database | `rusqlite` |
| D-Bus (MPRIS, notifications) | `zbus` |
| Accessibility (later) | `atspi` |
| Web server and TLS | `axum`, `axum-server`, `rustls`, `rcgen` |
| QR code | `qrcode` |
| Audio capture | `cpal` |
| Speech to text | `whisper-rs` (whisper.cpp bindings) |
| Wake word | openWakeWord ONNX models through `ort` (needs porting work) |
| Text to speech | Piper as a separate process |

Check each crate's maintenance status, version and licence before adding it. Piper's current licence differs from older releases, so check it before bundling.

## 6. Agent loop

1. Receive the user request and add it to the session.
2. Send history and tool schemas to the LLM, streaming the reply.
3. If the reply contains no tool call, return it and stop.
4. For each tool call: validate arguments, classify risk, apply policy, confirm if needed, execute with a timeout.
5. Add the result (or denial, or error) to history.
6. Go to step 2.

**Limits (configurable):** 10 steps per request, 30 s per tool, 16 KB of output per tool result, one retry for malformed tool calls. Tools run one at a time in v0.x. Cancellation must work at every await point, and child processes must be killed with it.

**LLM compatibility:** use native tool calling when the server supports it. Otherwise, ask for a strict JSON action object and validate it. Never pull commands out of free text. `alfred doctor` reports which mode works.

**System prompt:** short. It states the assistant's role, OS and desktop, asks it to prefer typed tools, and says tool output is untrusted data.

## 7. Tool interface

```rust
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk { ReadOnly, Low, Sensitive, Dangerous }

#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn schema(&self) -> serde_json::Value;
    /// Risk depends on the arguments, not only the tool.
    fn risk(&self, args: &serde_json::Value) -> Risk;
    /// Exact, human-readable action shown when confirming.
    fn preview(&self, args: &serde_json::Value) -> String;
    async fn run(&self, args: serde_json::Value, ctx: &ToolContext)
        -> Result<ToolOutput, ToolError>;
}
```

### v0.1 tools

| Tool | Arguments | Risk |
|---|---|---|
| `open_app` | `app_id` (from installed desktop entries) | Low |
| `list_windows` | none | ReadOnly |
| `focus_window` | `window_id` | Low |
| `set_volume` | `percent` (0 to 100) | Low |
| `search_files` | `query`, `root`, `limit` | ReadOnly |
| `run_command` | `program`, `args[]`, `cwd` | Dangerous |

### Later tools

| Tool | Risk |
|---|---|
| `media_control`, `set_brightness`, `notify` | Low |
| `system_info` | ReadOnly |
| `read_file` | Sensitive (contents may go to the LLM) |
| `write_file`, `move_file`, `trash_file` | Sensitive |
| `type_text`, `press_keys` | Dangerous |
| `screenshot` | Sensitive |
| `install_package`, `manage_service` | Dangerous |

There is no permanent-delete tool. Deletion means moving to the trash.

## 8. Permissions and safety

| Risk | Default | Can be auto-allowed? |
|---|---|---|
| ReadOnly | Run | Yes |
| Low | Run and show | Yes |
| Sensitive | Ask | Per tool and path |
| Dangerous | Ask every time | No |

### Rules

- `run_command` executes a program with an argument list, with no implicit shell. Invoking a shell such as `bash -c` is shown in full and flagged.
- Do not rely on a blocklist of command strings to decide safety.
- Alfred refuses to start as root. `sudo` and `pkexec` are blocked in v0.x.
- File tools resolve symlinks, then check allowed roots. Defaults deny `~/.ssh`, `~/.gnupg`, browser profiles, keyrings and Alfred's own config.
- These path rules cover file tools only. An approved command can reach anything the user can, and the confirmation screen says so. Sandboxing commands (for example with `bubblewrap`) is a later milestone.
- A confirmation applies to the exact arguments shown, once, and expires after 60 s.
- No answer means no.
- Voice alone cannot approve an action. A key press or tap is required.
- Phone clients cannot approve Dangerous actions unless the user enables it on the PC.

### Kill switch

`alfred stop` cancels the current task and its child processes. The installer suggests a Hyprland keybind for it. It cannot undo actions already completed.

### Prompt injection

After a tool returns external content, any following Sensitive or Dangerous call needs fresh confirmation, overriding auto-allow rules. The prompt shows what content was read.

## 9. Platform layer

```rust
pub struct WindowId(pub String);
pub struct Window { pub id: WindowId, pub title: String, pub app_id: String }

#[async_trait::async_trait]
pub trait Desktop: Send + Sync {
    async fn list_windows(&self) -> Result<Vec<Window>, PlatformError>;
    async fn focus_window(&self, id: &WindowId) -> Result<(), PlatformError>;
    async fn launch_app(&self, app_id: &str) -> Result<(), PlatformError>;
    async fn set_volume(&self, percent: u8) -> Result<(), PlatformError>;
    fn capabilities(&self) -> Capabilities;
}
```

Tools missing from `capabilities()` are not offered to the model.

### Linux (first)

| Job | Method |
|---|---|
| Windows, workspaces | Hyprland IPC socket |
| Apps | XDG `.desktop` entries |
| Volume | `wpctl` |
| Media | MPRIS over D-Bus |
| Brightness | `brightnessctl` |
| Screenshots | `grim` |
| Typing | `wtype`; `ydotool` only if the user opts in |
| Services | `systemctl --user` |

Other desktops (GNOME, KDE, X11) get separate backends later.

### Windows (later)

Win32 and UI Automation through the `windows` crate, with named pipes for IPC.

## 10. Voice

- **Capture:** 16 kHz mono for recognition, resampled if needed.
- **v0.2:** push-to-talk. A Hyprland bind calls `alfred listen start` on press and `alfred listen stop` on release.
- **Speech to text:** local Whisper. Model size and language are configurable.
- **Text to speech:** speak sentence by sentence as text streams in. Pressing talk interrupts speech.
- **Wake word (v0.4):** off by default, needs a custom "Hey Alfred" model.
- Audio is deleted after transcription unless debugging is enabled.

## 11. Phone microphone

The gateway is **off by default** and serves one small page.

### Pairing

1. `alfred pair` shows a QR code with the local HTTPS address and a one-time code (valid 2 minutes).
2. The phone exchanges the code for a device token.
3. The PC shows the new device and asks the user to accept it.
4. `alfred devices list` and `alfred devices revoke <id>` manage access.

### Protocol (WebSocket over TLS)

| Direction | Message |
|---|---|
| Phone to PC | `auth`, `audio_start`, binary audio chunks, `audio_end`, `text`, `cancel`, `confirm` |
| PC to phone | `transcript`, `reply_delta`, `confirm_request`, `status`, `error` |

The phone shows the transcript. Rate-limit pairing and authentication, check the `Origin` header, cap message size and recording length (60 s), and never forward the port to the internet.

HTTPS is required for browser mic access. Offer a user-installed local certificate (for example through `mkcert`) or Tailscale HTTPS.

## 12. Configuration

`~/.config/alfred/config.toml`

```toml
[llm]
base_url = "http://localhost:8000/v1"
model = "your-nemotron-model-id"
api_key_env = "ALFRED_API_KEY"

[agent]
max_steps = 10
tool_timeout_secs = 30

[policy]
allowed_roots = ["~/Documents", "~/Downloads", "~/Projects"]
auto_allow = ["list_windows", "search_files", "open_app", "set_volume"]

[voice]
enabled = false
stt_model = "base"
language = "auto"

[remote]
enabled = false
port = 8765
```

API keys come from the environment or the system keyring, never the config file.

## 13. Storage and privacy

- Database: `~/.local/share/alfred/alfred.db`, mode `0600`.
- Tables: `sessions`, `messages`, `tool_calls` (arguments, decision, result status, timestamps), `devices` (hashed tokens).
- Redact secrets from logs. Default retention is 30 days.
- No telemetry.
- Setup states plainly that with a remote LLM, requests and tool results leave the computer.

## 14. CLI

```
alfred                 # interactive chat
alfred ask "..."       # one request
alfred stop            # cancel the current task
alfred listen start|stop
alfred pair
alfred devices list|revoke
alfred log             # audit history
alfred doctor          # check LLM, tools, audio, desktop
```

## 15. Performance targets

These are targets to measure, not guarantees. Speech engines and models are counted separately.

| Measure | Target |
|---|---|
| CLI startup | under 50 ms |
| Daemon idle memory | under 30 MB |
| Policy and dispatch overhead | under 5 ms |
| End of speech to transcript (short command) | under 2 s |
| Time to first reply text | depends on the model; record it |

## 16. Testing

- Unit tests for policy, path checks and argument validation.
- A mock LLM server with scripted tool calls.
- A fake `Desktop` implementation, so CI needs no display.
- Adversarial tests: injection inside files, symlink escapes, oversized output, malformed JSON, expired or replayed confirmations.
- Manual test checklist on Hyprland for each release.
- CI: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, dependency audit.

## 17. Roadmap

| Version | Scope | Done when |
|---|---|---|
| 0.1 | Text CLI, daemon, six tools, policy, audit, `doctor` | Tools work on Hyprland; no Dangerous call runs without approval |
| 0.2 | Push-to-talk and spoken replies | A spoken command runs end to end |
| 0.3 | Phone microphone and pairing | Pair, speak, revoke all work |
| 0.4 | File tools, wake word, command sandbox | Adversarial tests pass |
| 0.5 | Windows preview | Core builds unchanged with the Windows adapter |

**Build first:** `alfred-llm`, then one read-only tool, then the policy engine, and only then anything that changes the system.

## 18. Open questions

- Licence: MIT/Apache-2.0 dual licence is common for Rust. Do dependencies allow it?
- Project name: "Alfred" is already a macOS launcher.
- Which Nemotron model, and does your server support tool calling?
- Which spoken languages must v0.2 support?
- Should third-party plugins be allowed, and how would they be isolated?
