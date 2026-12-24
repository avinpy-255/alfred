//! Alfred brand identity, ASCII art banner, and terminal presentation helpers.

/// Human-readable brand name.
pub const NAME: &str = "Alfred";
/// CLI binary name.
pub const CLI_NAME: &str = "alfred";
/// Daemon binary name.
pub const DAEMON_NAME: &str = "alfredd";
/// Package version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Short identity tagline.
pub const TAGLINE: &str = "Local-first AI desktop agent — permissions enforced in Rust";

/// Exact ASCII art banner loaded from `assets/banner.txt` (`Untitled Document`).
pub const BANNER: &str = include_str!("../../../assets/banner.txt");

/// Returns whether ANSI colors should be used (respecting `NO_COLOR`).
pub fn colors_enabled(is_tty: bool) -> bool {
    is_tty && std::env::var_os("NO_COLOR").is_none()
}

/// Renders the Alfred ASCII art banner, optionally colored for interactive terminals.
pub fn render_banner(use_color: bool) -> String {
    let trimmed = BANNER.trim_end_matches('\n');
    if !use_color {
        return trimmed.to_string();
    }
    // Crisp slate-cyan gradient / highlight that preserves exact ASCII characters.
    let mut out = String::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let code = match idx {
            0..=1 => "\x1b[1;36m",
            2..=3 => "\x1b[36m",
            _ => "\x1b[34m",
        };
        out.push_str(code);
        out.push_str(line);
        out.push_str("\x1b[0m\n");
    }
    out.trim_end_matches('\n').to_string()
}

/// Renders the full brand banner + identity & privacy notice shown when Alfred starts.
pub fn render_identity_block(
    use_color: bool,
    mode_label: &str,
    llm_info: Option<(&str, &str, bool)>,
    desktop_name: Option<&str>,
) -> String {
    let mut out = render_banner(use_color);
    out.push('\n');

    if use_color {
        out.push_str(&format!(
            "\x1b[1;37m{NAME}\x1b[0m \x1b[2mv{VERSION} · {mode_label}\x1b[0m\n"
        ));
        out.push_str(&format!("\x1b[2m{TAGLINE}\x1b[0m\n"));
    } else {
        out.push_str(&format!("{NAME} v{VERSION} · {mode_label}\n"));
        out.push_str(&format!("{TAGLINE}\n"));
    }

    if let Some((model, base_url, is_remote)) = llm_info {
        out.push_str(&format!("  Model:   {model} ({base_url})\n"));
        if is_remote {
            let notice =
                "  Privacy: Remote LLM configured — requests and tool results leave this computer.";
            if use_color {
                out.push_str(&format!("\x1b[33m{notice}\x1b[0m\n"));
            } else {
                out.push_str(&format!("{notice}\n"));
            }
        }
    }

    if let Some(desktop) = desktop_name {
        out.push_str(&format!("  Desktop: {desktop}\n"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_exact_untitled_document_banner() {
        assert!(BANNER.contains(r"/  _  \  |  | _/ ____\_______   ____    __| _/"));
        assert!(BANNER.contains(r"\____|__  /|____/|__|    |__|    \___  >\____ |"));
        assert_eq!(BANNER.lines().count(), 6);
    }

    #[test]
    fn renders_identity_block_with_remote_privacy_notice() {
        let block = render_identity_block(
            false,
            "interactive",
            Some(("nemotron", "https://integrate.api.nvidia.com/v1", true)),
            Some("Hyprland (Wayland)"),
        );
        assert!(block.contains("Alfred v"));
        assert!(block.contains("Remote LLM configured"));
        assert!(block.contains("Hyprland (Wayland)"));
    }
}
