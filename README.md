```
   _____   .__    _____                     .___ 
  /  _  \  |  | _/ ____\_______   ____    __| _/ 
 /  /_\  \ |  | \   __\ \_  __ \_/ __ \  / __ |  
/    |    \|  |__|  |    |  | \/\  ___/ / /_/ |  
\____|__  /|____/|__|    |__|    \___  >\____ |  
        \/                           \/      \/  
```

# Alfred

Alfred is an open-source, local-first AI desktop agent written in Rust, first targeting **Linux (Hyprland / Wayland)**.

> **Design principle:** The model proposes, Alfred decides. Permissions, symlink-safe path rules, argument-bound 60 s confirmations, prompt-injection taint tracking, command sandboxing, and SQLite audit logging are all enforced in Rust — never by the prompt.

## Features

- **Daemon + CLI architecture:** `alfredd` background daemon + `alfred` CLI communicating over a `0600` Unix domain socket (`$XDG_RUNTIME_DIR/alfred.sock`). Refuses to start as root (`sudo` and `pkexec` blocked).
- **Any OpenAI-compatible LLM:** Streaming SSE client with native OpenAI tool calling and strict JSON action fallback (`Auto` / `Native` / `JsonFallback`). Never scrapes commands from free text.
- **Typed desktop & file tools:**
  - Read-only / Low: `list_windows` (Hyprland IPC), `focus_window`, `open_app` (XDG `.desktop` entries), `set_volume` (`wpctl`), `media_control` (MPRIS over D-Bus), `set_brightness` (`brightnessctl`), `notify` (`org.freedesktop.Notifications`), `system_info`, `search_files`.
  - Sensitive (ask by default, symlink-resolved `PathGuard`): `read_file`, `write_file`, `move_file`, `trash_file` (uses system Trash — no permanent delete tool), `screenshot` (`grim`).
  - Dangerous (ask every time): `run_command` (no implicit shell, `bubblewrap` `bwrap` sandbox when installed), `type_text` / `press_keys` (`wtype`), `manage_service` (`systemctl --user`), `install_package` (`flatpak --user`).
- **Prompt injection defense:** External content returned by tools (window titles, file names, file contents, command outputs) taints the session so any subsequent `Sensitive` or `Dangerous` action overrides auto-allow rules and requires fresh user confirmation showing what was read.
- **Local Voice (v0.2):** `cpal` 16 kHz mono capture + resampling, local `whisper-rs` (`whisper.cpp`) speech-to-text, sentence-streaming `piper` TTS (interrupted immediately on push-to-talk or `alfred stop`), and audio deleted after transcription unless `debug_keep_audio = true`.
- **Phone Microphone Gateway (v0.3):** Off by default (`[remote] enabled = false`). Self-signed or `mkcert`/Tailscale HTTPS + WebSocket server, `Origin` check, rate-limiting, 60 s recording limit, terminal QR pairing (`alfred pair`), PC approval prompt, and `alfred devices list|revoke`. Phone clients cannot approve `Dangerous` actions unless explicitly enabled on the PC, and voice alone cannot approve any action.

## Building

Requires Rust stable, `cmake`, `clang` / `libclang`, and `alsa-lib` headers (for `whisper-rs` and `cpal`):

```bash
cargo build --release
```

Binaries produced in `target/release/`:
- `alfredd` — daemon
- `alfred` — CLI client

## Quick Start

1. Run guided setup (pick a provider like Ollama, NVIDIA NIM, OpenAI, OpenRouter, or custom; store API keys securely in the system keyring; auto-discover models; and reload `alfredd`):
   ```bash
   alfred setup
   ```
2. Check health & compatibility:
   ```bash
   alfred doctor
   ```
3. Launch interactive chat (auto-starts `alfredd` and offers guided setup automatically if not configured yet):
   ```bash
   alfred
   ```

## CLI Reference

```bash
alfred                      # interactive chat (with /setup inside chat)
alfred setup                # guided provider, keyring API key & model setup
alfred ask "..."            # single request
alfred stop                 # cancel active task and child processes
alfred listen start|stop    # push-to-talk voice capture
alfred pair                 # show QR code & approve a phone mic client
alfred devices list         # list paired phone devices
alfred devices revoke <id>  # revoke a paired phone device
alfred log                  # view SQLite audit history
alfred doctor               # check LLM, tool mode, audio, desktop, and DB permissions
alfred config init|show     # create or inspect configuration
```

## Hyprland & Systemd Setup

Sample configs are provided in:
- [contrib/alfredd.service](contrib/alfredd.service) — systemd user unit
- [contrib/hyprland.conf](contrib/hyprland.conf) — suggested `SUPER+Escape` kill switch and `F9` push-to-talk bindings

## Testing

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
