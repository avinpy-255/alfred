//! Guided interactive provider & keyring setup (`alfred setup`).

use std::io::{IsTerminal, Write};

use alfred_core::brand;
use alfred_core::config::AlfredConfig;
use alfred_core::setup::{PROVIDERS, ProviderPreset, normalize_base_url, rank_models_for_preset};
use alfred_llm::{ActiveToolMode, LlmClient, is_remote_endpoint};
use alfred_platform::secrets::SecretStore;
use anyhow::{Context, bail};

fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut buf = String::new();
    let n = std::io::stdin().read_line(&mut buf)?;
    if n == 0 {
        bail!("aborted (EOF on stdin)");
    }
    Ok(buf.trim().to_string())
}

fn prompt_secret(prompt: &str) -> anyhow::Result<String> {
    if std::io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt)?;
        Ok(s.trim().to_string())
    } else {
        prompt_line(prompt)
    }
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> anyhow::Result<bool> {
    let suffix = if default_yes { "[Y/n]" } else { "[y/N]" };
    let ans = prompt_line(&format!("{prompt} {suffix}: "))?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Interactive provider picker + keyring secret storage + live `/models` discovery + hot reload.
pub async fn run_guided_setup(
    secret_store: &dyn SecretStore,
    use_color: bool,
    show_banner: bool,
) -> anyhow::Result<AlfredConfig> {
    if show_banner {
        println!(
            "{}",
            brand::render_identity_block(use_color, "guided setup", None, None)
        );
    } else {
        println!();
    }

    let (mut cfg, cfg_path_opt) = AlfredConfig::load_default()?;
    let cfg_path = cfg_path_opt.context("cannot determine XDG config directory")?;

    println!("Choose your LLM provider:");
    for (idx, p) in PROVIDERS.iter().enumerate() {
        let current_marker = if cfg.llm.provider.as_deref() == Some(p.id) {
            " (current)"
        } else {
            ""
        };
        let scope = if p.is_remote { "remote" } else { "local" };
        println!("  [{}] {} [{}]{}", idx + 1, p.label, scope, current_marker);
        println!("      {}", p.description);
    }
    println!();

    let chosen: &ProviderPreset = loop {
        let raw = prompt_line(&format!("Select provider [1-{}]: ", PROVIDERS.len()))?;
        if let Ok(n) = raw.parse::<usize>()
            && (1..=PROVIDERS.len()).contains(&n)
        {
            break &PROVIDERS[n - 1];
        }
        if let Some(p) = alfred_core::setup::find_provider(&raw) {
            break p;
        }
        println!("Please enter a number from 1 to {}.", PROVIDERS.len());
    };

    // Endpoint URL
    let default_url = if cfg.llm.provider.as_deref() == Some(chosen.id) {
        cfg.llm.base_url.as_str()
    } else {
        chosen.default_base_url
    };
    let base_url = loop {
        let raw = if chosen.id == "custom" || chosen.id == "local" {
            prompt_line(&format!("API Base URL [{default_url}]: "))?
        } else {
            prompt_line(&format!("API Base URL [Enter for {default_url}]: "))?
        };
        let candidate = if raw.is_empty() {
            default_url.to_string()
        } else {
            normalize_base_url(&raw)
        };
        if !candidate.is_empty() {
            break candidate;
        }
        println!("Base URL cannot be empty.");
    };

    let is_remote = is_remote_endpoint(&base_url);
    if is_remote {
        println!();
        if use_color {
            println!(
                "\x1b[33mPrivacy notice:\x1b[0m Remote LLM selected ({base_url}).\n\
                 Your requests, window titles, file names, and tool outputs will leave this computer."
            );
        } else {
            println!(
                "Privacy notice: Remote LLM selected ({base_url}).\n\
                 Your requests, window titles, file names, and tool outputs will leave this computer."
            );
        }
        if !prompt_yes_no("Continue with this remote provider?", true)? {
            bail!("setup cancelled by user");
        }
    }

    cfg.llm.provider = Some(chosen.id.to_string());
    cfg.llm.base_url = base_url;
    cfg.llm.keyring_account = chosen.keyring_account.to_string();

    // API key (stored in system keyring, never config.toml)
    let want_key = if chosen.api_key_required {
        true
    } else if chosen.api_key_optional || is_remote {
        prompt_yes_no("Does this endpoint require an API key?", is_remote)?
    } else {
        false
    };

    if want_key {
        let existing_keyring = secret_store
            .get_secret(&cfg.llm.keyring_account)
            .ok()
            .flatten();
        let existing_env = std::env::var(&cfg.llm.api_key_env)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let replace_key = if existing_keyring.is_some() {
            !prompt_yes_no(
                &format!(
                    "Found a saved API key in your system keyring ({}). Keep it?",
                    cfg.llm.keyring_account
                ),
                true,
            )?
        } else if existing_env.is_some() {
            !prompt_yes_no(
                &format!(
                    "Found API key in ${}. Save/use a different key in keyring instead?",
                    cfg.llm.api_key_env
                ),
                false,
            )?
        } else {
            true
        };

        if replace_key {
            loop {
                let entered = prompt_secret("Paste API key (input hidden): ")?;
                if entered.is_empty() {
                    println!("API key cannot be empty for this provider.");
                    continue;
                }
                match secret_store.set_secret(&cfg.llm.keyring_account, &entered) {
                    Ok(()) => {
                        println!(
                            "Saved API key securely to system keyring (never stored in config.toml)."
                        );
                    }
                    Err(e) => {
                        println!(
                            "Warning: could not store key in system keyring ({e}).\n\
                             Export it in your shell instead: export {}=<your-key>",
                            cfg.llm.api_key_env
                        );
                    }
                }
                break;
            }
        }
    }

    // Fetch available models (fast GET /models) & select model, then verify tool calling
    loop {
        println!("\nFetching models from {}...", cfg.llm.base_url);
        let probe_client = LlmClient::new(cfg.to_llm_config_with(secret_store))?;
        let discovered = match probe_client.list_models().await {
            Ok(m) => m,
            Err(e) => {
                println!(
                    "[warn] Could not fetch /models ({e}). You can still enter a model ID manually."
                );
                Vec::new()
            }
        };

        let selected_model = if !discovered.is_empty() {
            let ranked = rank_models_for_preset(chosen.id, discovered);
            let total = ranked.len();
            let fallback = if ranked.iter().any(|m| m == chosen.default_model) {
                chosen.default_model.to_string()
            } else {
                ranked[0].clone()
            };

            let preview_limit = 20.min(total);
            println!("Available models (showing top {preview_limit} of {total}):");
            for (idx, m) in ranked.iter().take(preview_limit).enumerate() {
                println!("  [{}] {m}", idx + 1);
            }
            if total > preview_limit {
                println!("  ... and {} more", total - preview_limit);
            }

            loop {
                let pick = prompt_line(&format!(
                    "Pick [1-{total}], 'all' to show all {total}, '/text' to filter (e.g. /free), or Enter [{fallback}]: "
                ))?;
                if pick.is_empty() {
                    break fallback.clone();
                }
                if pick.eq_ignore_ascii_case("all") || pick.eq_ignore_ascii_case("a") {
                    println!("\nAll {total} models:");
                    for (idx, m) in ranked.iter().enumerate() {
                        println!("  [{}] {m}", idx + 1);
                    }
                    println!();
                    continue;
                }
                if let Some(filter) = pick.strip_prefix('/').or_else(|| pick.strip_prefix('?')) {
                    let q = filter.trim().to_ascii_lowercase();
                    if q.is_empty() {
                        println!(
                            "Enter search text after `/` (for example `/free` or `/nemotron`)."
                        );
                        continue;
                    }
                    let matches: Vec<(usize, &String)> = ranked
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| m.to_ascii_lowercase().contains(&q))
                        .collect();
                    if matches.is_empty() {
                        println!("No models matched '{q}'.");
                    } else {
                        println!("\nMatching models ({}):", matches.len());
                        for (idx, m) in matches {
                            println!("  [{}] {m}", idx + 1);
                        }
                        println!();
                    }
                    continue;
                }
                if let Ok(n) = pick.parse::<usize>() {
                    if (1..=total).contains(&n) {
                        break ranked[n - 1].clone();
                    }
                    println!("Number out of range (1..={total}).");
                    continue;
                }
                break pick;
            }
        } else {
            let fallback = if cfg.llm.model != alfred_core::config::PLACEHOLDER_MODEL
                && !cfg.llm.model.is_empty()
            {
                cfg.llm.model.clone()
            } else {
                chosen.default_model.to_string()
            };
            let entered = prompt_line(&format!("Model ID [Enter for {fallback}]: "))?;
            if entered.is_empty() {
                fallback
            } else {
                entered
            }
        };

        cfg.llm.model = selected_model;

        // Verify selected model + tool calling mode
        println!("Testing {} at {}...", cfg.llm.model, cfg.llm.base_url);
        let final_client = LlmClient::new(cfg.to_llm_config_with(secret_store))?;
        let final_diag = final_client.probe_capabilities().await;
        if final_diag.reachable
            && (final_diag.native_tool_calling || final_diag.json_fallback_ready)
        {
            let mode_str = match final_diag.recommended_mode {
                ActiveToolMode::Native => "native tool calling",
                ActiveToolMode::JsonFallback => "strict JSON fallback",
            };
            println!(
                "[ok] Connected to {} using {} ({mode_str}).",
                cfg.llm.model, cfg.llm.base_url
            );
            break;
        }

        println!("[warn] Endpoint check did not fully succeed:");
        for detail in &final_diag.details {
            println!("  - {detail}");
        }
        let action = prompt_line("[S]ave config anyway / [R]etry / [A]bort? [S/r/a]: ")?;
        match action.to_ascii_lowercase().as_str() {
            "" | "s" | "save" => break,
            "r" | "retry" => continue,
            _ => bail!("setup aborted"),
        }
    }

    cfg.save_llm_settings(&cfg_path)?;
    println!("Saved config (mode 0600) to {}", cfg_path.display());

    Ok(cfg)
}
