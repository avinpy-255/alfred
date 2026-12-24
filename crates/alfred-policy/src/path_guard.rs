//! Symlink-resolving path validation against allowed roots and default sensitive deny lists.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use crate::PolicyError;

const MAX_SYMLINK_DEPTH: usize = 32;

/// Enforces symlink-resolved allowed roots and explicit deny paths for file tools.
#[derive(Debug, Clone)]
pub struct PathGuard {
    allowed_roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    home_dir: Option<PathBuf>,
}

impl PathGuard {
    /// Builds a `PathGuard` from user-configured `allowed_roots`, automatically
    /// enforcing default denied sensitive directories (`~/.ssh`, `~/.gnupg`,
    /// browser profiles, keyrings, and Alfred's own config/data).
    pub fn new(allowed_roots: &[String]) -> Self {
        let home = dirs::home_dir();
        let expanded_roots = allowed_roots
            .iter()
            .filter_map(|r| expand_path(r, home.as_deref()))
            .map(normalize_best_effort)
            .collect();

        let denied_paths = default_denied_paths(home.as_deref())
            .into_iter()
            .map(normalize_best_effort)
            .collect();

        Self {
            allowed_roots: expanded_roots,
            denied_paths,
            home_dir: home,
        }
    }

    /// Explicit constructor for isolated testing.
    pub fn with_roots(allowed_roots: Vec<PathBuf>, denied_paths: Vec<PathBuf>) -> Self {
        Self {
            allowed_roots: allowed_roots
                .into_iter()
                .map(normalize_best_effort)
                .collect(),
            denied_paths: denied_paths
                .into_iter()
                .map(normalize_best_effort)
                .collect(),
            home_dir: dirs::home_dir(),
        }
    }

    pub fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    pub fn denied_paths(&self) -> &[PathBuf] {
        &self.denied_paths
    }

    /// Resolves symlinks and validates that `raw_path` is not inside any denied
    /// directory and lies within at least one allowed root.
    pub fn resolve_and_check(&self, raw_path: &str) -> Result<PathBuf, PolicyError> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidPath("path cannot be empty".to_string()));
        }
        let expanded = expand_path(trimmed, self.home_dir.as_deref()).ok_or_else(|| {
            PolicyError::InvalidPath(format!("cannot expand home directory in '{raw_path}'"))
        })?;
        let abs = if expanded.is_absolute() {
            expanded
        } else if let Some(ref home) = self.home_dir {
            home.join(expanded)
        } else {
            std::env::current_dir()?.join(expanded)
        };

        let resolved = resolve_symlinks_and_normalize(&abs)?;
        self.check_resolved(&resolved)?;
        Ok(resolved)
    }

    /// Checks a filesystem path that has already been resolved or discovered during traversal.
    pub fn check_path(&self, path: &Path) -> Result<PathBuf, PolicyError> {
        let resolved = resolve_symlinks_and_normalize(path)?;
        self.check_resolved(&resolved)?;
        Ok(resolved)
    }

    fn check_resolved(&self, resolved: &Path) -> Result<(), PolicyError> {
        for denied in &self.denied_paths {
            if resolved == denied || resolved.starts_with(denied) {
                return Err(PolicyError::DeniedPath(resolved.display().to_string()));
            }
        }

        if self.allowed_roots.is_empty() {
            return Err(PolicyError::OutsideAllowedRoots(
                resolved.display().to_string(),
            ));
        }

        for root in &self.allowed_roots {
            if resolved == root || resolved.starts_with(root) {
                return Ok(());
            }
        }

        Err(PolicyError::OutsideAllowedRoots(
            resolved.display().to_string(),
        ))
    }
}

pub fn expand_path(raw: &str, home: Option<&Path>) -> Option<PathBuf> {
    if raw == "~" {
        return home.map(Path::to_path_buf);
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.map(|h| h.join(rest));
    }
    Some(PathBuf::from(raw))
}

pub fn default_denied_paths(home: Option<&Path>) -> Vec<PathBuf> {
    let mut denied = Vec::new();
    if let Some(h) = home {
        for rel in [
            ".ssh",
            ".gnupg",
            ".mozilla",
            ".zen",
            ".config/chromium",
            ".config/google-chrome",
            ".config/google-chrome-beta",
            ".config/google-chrome-unstable",
            ".config/BraveSoftware",
            ".config/vivaldi",
            ".config/opera",
            ".config/microsoft-edge",
            ".config/thorium",
            ".var/app/org.mozilla.firefox",
            ".var/app/com.google.Chrome",
            ".var/app/com.brave.Browser",
            ".var/app/org.chromium.Chromium",
            ".local/share/keyrings",
            ".gnome2/keyrings",
            ".local/share/kwalletd",
            ".config/alfred",
            ".local/share/alfred",
        ] {
            denied.push(h.join(rel));
        }
    }
    if let Some(cfg) = dirs::config_dir() {
        let p = cfg.join("alfred");
        if !denied.contains(&p) {
            denied.push(p);
        }
    }
    if let Some(data) = dirs::data_dir() {
        let p = data.join("alfred");
        if !denied.contains(&p) {
            denied.push(p);
        }
    }
    if let Some(runtime) = dirs::runtime_dir() {
        denied.push(runtime.join("alfred.sock"));
    }
    denied
}

fn normalize_best_effort(path: PathBuf) -> PathBuf {
    resolve_symlinks_and_normalize(&path).unwrap_or_else(|_| lexical_normalize(&path))
}

/// Resolves symlinks component-by-component, handling dangling symlink targets and cycles safely.
pub fn resolve_symlinks_and_normalize(path: &Path) -> Result<PathBuf, PolicyError> {
    let mut current = lexical_normalize(path);
    let mut seen_links = HashSet::new();

    for _ in 0..MAX_SYMLINK_DEPTH {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            return Ok(canon);
        }

        // Walk components from root to find the first symlink (including dangling symlinks)
        let mut prefix = PathBuf::new();
        let mut replaced = false;
        let components: Vec<Component<'_>> = current.components().collect();

        for (idx, comp) in components.iter().enumerate() {
            prefix.push(comp.as_os_str());
            if matches!(comp, Component::RootDir | Component::Prefix(_)) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&prefix)
                && meta.file_type().is_symlink()
            {
                if !seen_links.insert(prefix.clone()) {
                    return Err(PolicyError::InvalidPath(format!(
                        "symlink loop detected at {}",
                        prefix.display()
                    )));
                }
                let target = std::fs::read_link(&prefix)?;
                let resolved_target = if target.is_absolute() {
                    target
                } else {
                    prefix
                        .parent()
                        .unwrap_or_else(|| Path::new("/"))
                        .join(target)
                };
                let mut rebuilt = resolved_target;
                for rem in &components[idx + 1..] {
                    rebuilt.push(rem.as_os_str());
                }
                current = lexical_normalize(&rebuilt);
                replaced = true;
                break;
            }
        }

        if !replaced {
            return Ok(canonicalize_existing_ancestor(&current));
        }
    }

    Err(PolicyError::InvalidPath(format!(
        "too many levels of symbolic links resolving {}",
        path.display()
    )))
}

fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name().map(|n| n.to_os_string()) else {
            break;
        };
        tail.push(name);
        if !cur.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&cur).unwrap_or(cur);
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    lexical_normalize(&base)
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // At root, ignore extra `..`
                }
            }
            Component::Normal(c) => out.push(c),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_symlink_escape_to_denied_or_outside_root() {
        let base = std::env::temp_dir().join(format!("alfred_pg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let allowed = base.join("allowed");
        let secret = base.join("secret_ssh");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("id_rsa"), "PRIVATE").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, allowed.join("link_out")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", allowed.join("dangling_or_outside")).unwrap();

        let guard = PathGuard::with_roots(vec![allowed.clone()], vec![secret.clone()]);

        assert!(guard.resolve_and_check(&allowed.to_string_lossy()).is_ok());

        #[cfg(unix)]
        {
            let err1 = guard
                .resolve_and_check(&allowed.join("link_out/id_rsa").to_string_lossy())
                .unwrap_err();
            assert!(matches!(err1, PolicyError::DeniedPath(_)));

            let err2 = guard
                .resolve_and_check(&allowed.join("dangling_or_outside").to_string_lossy())
                .unwrap_err();
            assert!(matches!(err2, PolicyError::OutsideAllowedRoots(_)));
        }

        let err3 = guard
            .resolve_and_check(&format!("{}/../secret_ssh/id_rsa", allowed.display()))
            .unwrap_err();
        assert!(matches!(err3, PolicyError::DeniedPath(_)));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn blocks_dangling_symlink_into_denied_dir() {
        let base = std::env::temp_dir().join(format!("alfred_pg_dangling_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let allowed = base.join("allowed");
        let denied = base.join("alfred_cfg");
        std::fs::create_dir_all(&allowed).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(denied.join("config.toml"), allowed.join("cfg_link")).unwrap();

        let guard = PathGuard::with_roots(vec![allowed.clone()], vec![denied.clone()]);
        #[cfg(unix)]
        {
            let err = guard
                .resolve_and_check(&allowed.join("cfg_link").to_string_lossy())
                .unwrap_err();
            assert!(matches!(err, PolicyError::DeniedPath(_)));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
