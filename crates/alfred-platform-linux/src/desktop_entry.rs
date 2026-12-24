//! XDG `.desktop` entry discovery, parsing, and detached process launching.

use std::collections::HashSet;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use alfred_platform::PlatformError;

use crate::volume::find_executable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub try_exec: Option<String>,
    pub terminal: bool,
    pub no_display: bool,
    pub path: PathBuf,
}

/// Returns standard XDG application directories in priority order.
pub fn default_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data_home) = dirs::data_dir() {
        dirs.push(data_home.join("applications"));
    }
    let data_dirs = std::env::var_os("XDG_DATA_DIRS")
        .map(|v| v.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    for entry in data_dirs.split(':').filter(|s| !s.is_empty()) {
        let p = PathBuf::from(entry).join("applications");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

/// Scans XDG application directories and returns valid `[Desktop Entry]` applications.
pub fn scan_applications(app_dirs: &[PathBuf]) -> Vec<DesktopEntry> {
    let mut seen_ids = HashSet::new();
    let mut entries = Vec::new();

    for dir in app_dirs {
        if !dir.is_dir() {
            continue;
        }
        collect_dir(dir, dir, 0, &mut seen_ids, &mut entries);
    }

    entries.sort_by_key(|a| a.id.to_lowercase());
    entries
}

fn collect_dir(
    root: &Path,
    current: &Path,
    depth: usize,
    seen_ids: &mut HashSet<String>,
    out: &mut Vec<DesktopEntry>,
) {
    if depth > 4 {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(current) else {
        return;
    };
    let mut paths: Vec<PathBuf> = read_dir.filter_map(|r| r.ok().map(|e| e.path())).collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            // Follow symlinks only to files/dirs inside regular desktop entry setups, never loops
            let Ok(target_meta) = std::fs::metadata(&path) else {
                continue;
            };
            if target_meta.is_dir() {
                collect_dir(root, &path, depth + 1, seen_ids, out);
                continue;
            }
        } else if meta.is_dir() {
            collect_dir(root, &path, depth + 1, seen_ids, out);
            continue;
        }

        if path.extension().and_then(|s| s.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            continue;
        };
        let id = rel_str
            .strip_suffix(".desktop")
            .unwrap_or(rel_str)
            .replace('/', "-");
        if seen_ids.contains(&id) {
            continue;
        }
        if let Some(entry) = parse_desktop_file(&path, &id) {
            seen_ids.insert(id);
            out.push(entry);
        }
    }
}

/// Parses a single `.desktop` file's `[Desktop Entry]` group.
pub fn parse_desktop_file(path: &Path, id: &str) -> Option<DesktopEntry> {
    let content = std::fs::read_to_string(path).ok()?;
    let mut in_main_section = false;
    let mut entry_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut try_exec: Option<String> = None;
    let mut terminal = false;
    let mut no_display = false;
    let mut hidden = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_main_section {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "Type" => entry_type = Some(val.to_string()),
            "Name" => name = Some(val.to_string()),
            "Exec" => exec = Some(val.to_string()),
            "TryExec" => try_exec = Some(val.to_string()),
            "Terminal" => terminal = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || entry_type.as_deref() != Some("Application") {
        return None;
    }
    let exec = exec.filter(|s| !s.is_empty())?;
    let name = name.unwrap_or_else(|| id.to_string());

    if let Some(ref te) = try_exec
        && !is_executable_available(te)
    {
        return None;
    }

    Some(DesktopEntry {
        id: id.to_string(),
        name,
        exec,
        try_exec,
        terminal,
        no_display,
        path: path.to_path_buf(),
    })
}

fn is_executable_available(cmd: &str) -> bool {
    let p = Path::new(cmd);
    if p.is_absolute() {
        p.is_file()
    } else {
        find_executable(cmd).is_some()
    }
}

/// Resolves an `app_id` query against discovered `.desktop` entries.
pub fn resolve_app<'a>(
    entries: &'a [DesktopEntry],
    query: &str,
) -> Result<&'a DesktopEntry, PlatformError> {
    let raw = query.trim();
    if raw.is_empty() {
        return Err(PlatformError::InvalidArgument(
            "app_id cannot be empty".to_string(),
        ));
    }
    let normalized = raw.strip_suffix(".desktop").unwrap_or(raw);

    // 1. Exact ID match
    if let Some(e) = entries.iter().find(|e| e.id == normalized) {
        return Ok(e);
    }
    // 2. Case-insensitive ID match
    let ci_id: Vec<&DesktopEntry> = entries
        .iter()
        .filter(|e| e.id.eq_ignore_ascii_case(normalized))
        .collect();
    if ci_id.len() == 1 {
        return Ok(ci_id[0]);
    }
    // 3. Case-insensitive exact Name match (preferring visible entries)
    let mut ci_name: Vec<&DesktopEntry> = entries
        .iter()
        .filter(|e| e.name.eq_ignore_ascii_case(normalized))
        .collect();
    if ci_name.len() > 1 {
        let visible: Vec<&DesktopEntry> =
            ci_name.iter().copied().filter(|e| !e.no_display).collect();
        if !visible.is_empty() {
            ci_name = visible;
        }
    }
    if ci_name.len() == 1 {
        return Ok(ci_name[0]);
    }
    if ci_name.len() > 1 {
        let ids: Vec<&str> = ci_name.iter().map(|e| e.id.as_str()).collect();
        return Err(PlatformError::InvalidArgument(format!(
            "ambiguous app name '{raw}'; matches desktop IDs: {}",
            ids.join(", ")
        )));
    }

    let suggestions: Vec<String> = entries
        .iter()
        .filter(|e| {
            !e.no_display
                && (e.id.to_lowercase().contains(&normalized.to_lowercase())
                    || e.name.to_lowercase().contains(&normalized.to_lowercase()))
        })
        .take(5)
        .map(|e| format!("{} ({})", e.id, e.name))
        .collect();

    if suggestions.is_empty() {
        Err(PlatformError::NotFound(format!(
            "no installed desktop app matching '{raw}'"
        )))
    } else {
        Err(PlatformError::NotFound(format!(
            "no installed desktop app matching '{raw}'; did you mean: {}",
            suggestions.join(", ")
        )))
    }
}

/// Parses an XDG Desktop Entry `Exec=` value into argv tokens, stripping field codes (`%u`, `%f`, etc.).
pub fn parse_exec_line(exec: &str) -> Result<Vec<String>, PlatformError> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = exec.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => {
                    in_quotes = false;
                }
                '\\' => {
                    if let Some(esc) = chars.next() {
                        // In XDG Exec inside double quotes, \" \\ \$ \` and unescaped backslashes reduce
                        match esc {
                            '"' | '\\' | '$' | '`' => current.push(esc),
                            other => {
                                current.push('\\');
                                current.push(other);
                            }
                        }
                    } else {
                        current.push('\\');
                    }
                }
                '%' => {
                    if let Some(&next) = chars.peek() {
                        chars.next();
                        if next == '%' {
                            current.push('%');
                        }
                        // Other %X field codes expand to empty (no files/urls supplied)
                    } else {
                        current.push('%');
                    }
                }
                other => current.push(other),
            }
        } else {
            match ch {
                ' ' | '\t' => {
                    if in_token {
                        if !current.is_empty() {
                            args.push(std::mem::take(&mut current));
                        }
                        in_token = false;
                    }
                }
                '"' => {
                    in_quotes = true;
                    in_token = true;
                }
                '\\' => {
                    in_token = true;
                    if let Some(esc) = chars.next() {
                        current.push(esc);
                    }
                }
                '%' => {
                    if let Some(&next) = chars.peek() {
                        chars.next();
                        if next == '%' {
                            in_token = true;
                            current.push('%');
                        }
                        // Standalone %f / %u / %U etc. expands to nothing
                    } else {
                        in_token = true;
                        current.push('%');
                    }
                }
                other => {
                    in_token = true;
                    current.push(other);
                }
            }
        }
    }

    if in_quotes {
        return Err(PlatformError::ActionFailed(
            "unterminated quote in desktop entry Exec line".to_string(),
        ));
    }
    if in_token && !current.is_empty() {
        args.push(current);
    }
    if args.is_empty() {
        return Err(PlatformError::ActionFailed(
            "desktop entry Exec line produced no executable".to_string(),
        ));
    }
    Ok(args)
}

fn wrap_in_terminal(argv: Vec<String>) -> Result<Vec<String>, PlatformError> {
    let candidates: Vec<String> = std::env::var("TERMINAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .into_iter()
        .chain([
            "xdg-terminal-exec".to_string(),
            "foot".to_string(),
            "alacritty".to_string(),
            "kitty".to_string(),
            "ghostty".to_string(),
        ])
        .collect();

    for term in candidates {
        let term_name = Path::new(&term)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&term);
        if is_executable_available(&term) {
            let mut wrapped = vec![term.clone()];
            match term_name {
                "alacritty" | "ghostty" => wrapped.push("-e".to_string()),
                _ => {}
            }
            wrapped.extend(argv);
            return Ok(wrapped);
        }
    }

    Err(PlatformError::Unsupported(
        "desktop entry requires Terminal=true, but no terminal emulator was found".to_string(),
    ))
}

/// Launches a parsed `.desktop` entry without an intermediate shell.
pub async fn launch_entry(entry: &DesktopEntry) -> Result<(), PlatformError> {
    let mut argv = parse_exec_line(&entry.exec)?;
    if entry.terminal {
        argv = wrap_in_terminal(argv)?;
    }

    let program = &argv[0];
    let args = &argv[1..];

    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    let mut tokio_cmd = tokio::process::Command::from(cmd);
    let mut child = tokio_cmd.spawn().map_err(|e| {
        PlatformError::ActionFailed(format!(
            "failed to launch '{}' ({}): {e}",
            entry.id, program
        ))
    })?;

    // Reap detached child in the background to prevent zombie processes.
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exec_with_quotes_and_field_codes() {
        let args = parse_exec_line("chromium --new-window %U").unwrap();
        assert_eq!(args, vec!["chromium", "--new-window"]);

        let args = parse_exec_line("\"/opt/My App/bin\" --flag=\"a b\" %f %%done").unwrap();
        assert_eq!(args, vec!["/opt/My App/bin", "--flag=a b", "%done"]);
    }

    #[test]
    fn parses_desktop_file_ignoring_actions_section() {
        let tmp = std::env::temp_dir().join("alfred_test_desktop_entry.desktop");
        std::fs::write(
            &tmp,
            "[Desktop Entry]\nType=Application\nName=Test App\nExec=foot -e htop\nTerminal=false\n\n[Desktop Action New]\nName=Other\nExec=evil\n",
        )
        .unwrap();
        let parsed = parse_desktop_file(&tmp, "test-app").unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(parsed.id, "test-app");
        assert_eq!(parsed.name, "Test App");
        assert_eq!(parsed.exec, "foot -e htop");
        assert!(!parsed.terminal);
    }

    #[test]
    fn resolves_by_id_or_name() {
        let entries = vec![
            DesktopEntry {
                id: "foot".to_string(),
                name: "Foot".to_string(),
                exec: "foot".to_string(),
                try_exec: None,
                terminal: false,
                no_display: false,
                path: PathBuf::from("/usr/share/applications/foot.desktop"),
            },
            DesktopEntry {
                id: "WhatsApp".to_string(),
                name: "WhatsApp".to_string(),
                exec: "omarchy-launch-webapp https://web.whatsapp.com/".to_string(),
                try_exec: None,
                terminal: false,
                no_display: false,
                path: PathBuf::from("/home/user/.local/share/applications/WhatsApp.desktop"),
            },
        ];

        assert_eq!(resolve_app(&entries, "foot.desktop").unwrap().id, "foot");
        assert_eq!(resolve_app(&entries, "whatsapp").unwrap().id, "WhatsApp");
        assert!(resolve_app(&entries, "nonexistent").is_err());
    }
}
