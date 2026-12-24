//! Provider presets and helpers for simple guided Alfred setup (`alfred setup`).

#[derive(Debug, Clone, Copy)]
pub struct ProviderPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub default_base_url: &'static str,
    pub default_model: &'static str,
    pub api_key_required: bool,
    pub api_key_optional: bool,
    pub keyring_account: &'static str,
    pub is_remote: bool,
}

pub const PROVIDERS: &[ProviderPreset] = &[
    ProviderPreset {
        id: "ollama",
        label: "Ollama (Local)",
        description: "Local models via Ollama on http://localhost:11434/v1 — private, no API key",
        default_base_url: "http://localhost:11434/v1",
        default_model: "llama3.2",
        api_key_required: false,
        api_key_optional: false,
        keyring_account: "ollama",
        is_remote: false,
    },
    ProviderPreset {
        id: "local",
        label: "Local Server (vLLM / llama.cpp / LM Studio)",
        description: "Self-hosted OpenAI-compatible server on localhost",
        default_base_url: "http://localhost:8000/v1",
        default_model: "nvidia/nemotron",
        api_key_required: false,
        api_key_optional: true,
        keyring_account: "local",
        is_remote: false,
    },
    ProviderPreset {
        id: "nvidia-nim",
        label: "NVIDIA NIM (Nemotron)",
        description: "Hosted NVIDIA Nemotron & NIM models (API key stored in system keyring)",
        default_base_url: "https://integrate.api.nvidia.com/v1",
        default_model: "nvidia/llama-3.3-nemotron-super-49b-v1.5",
        api_key_required: true,
        api_key_optional: false,
        keyring_account: "nvidia-nim",
        is_remote: true,
    },
    ProviderPreset {
        id: "openai",
        label: "OpenAI",
        description: "OpenAI Chat Completions API (API key stored in system keyring)",
        default_base_url: "https://api.openai.com/v1",
        default_model: "gpt-4o-mini",
        api_key_required: true,
        api_key_optional: false,
        keyring_account: "openai",
        is_remote: true,
    },
    ProviderPreset {
        id: "openrouter",
        label: "OpenRouter",
        description: "Multi-model OpenRouter gateway (API key stored in system keyring)",
        default_base_url: "https://openrouter.ai/api/v1",
        default_model: "nvidia/llama-3.3-nemotron-super-49b-v1.5:free",
        api_key_required: true,
        api_key_optional: false,
        keyring_account: "openrouter",
        is_remote: true,
    },
    ProviderPreset {
        id: "custom",
        label: "Custom OpenAI-Compatible API",
        description: "Any custom local or remote /v1 endpoint",
        default_base_url: "http://localhost:8000/v1",
        default_model: "custom-model",
        api_key_required: false,
        api_key_optional: true,
        keyring_account: "custom",
        is_remote: false,
    },
];

pub fn find_provider(id: &str) -> Option<&'static ProviderPreset> {
    PROVIDERS
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(id.trim()))
}

pub fn normalize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    if trimmed.starts_with("localhost")
        || trimmed.starts_with("127.0.0.1")
        || trimmed.starts_with("[::1]")
    {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    }
}

/// Orders `/models` results so the most relevant models for `preset_id` appear first.
pub fn rank_models_for_preset(preset_id: &str, mut models: Vec<String>) -> Vec<String> {
    models.sort();
    models.dedup();
    models.sort_by_key(|m| {
        let lower = m.to_ascii_lowercase();
        match preset_id {
            "nvidia-nim" => {
                if lower.contains("nemotron") {
                    0
                } else {
                    1
                }
            }
            "openai" => {
                if lower.starts_with("gpt-4o") || lower.starts_with("gpt-4.1") {
                    0
                } else if lower.starts_with("gpt-") {
                    1
                } else {
                    2
                }
            }
            "openrouter" => {
                if lower.contains("nemotron") && lower.contains(":free") {
                    0
                } else if lower.contains(":free") {
                    1
                } else if lower.contains("nemotron")
                    || lower.starts_with("openai/gpt-4o")
                    || lower.starts_with("anthropic/claude")
                    || lower.starts_with("google/gemini")
                {
                    2
                } else {
                    3
                }
            }
            _ => 0,
        }
    });
    models
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_ranks_models() {
        assert_eq!(
            normalize_base_url("localhost:11434/v1/"),
            "http://localhost:11434/v1"
        );
        assert_eq!(
            normalize_base_url("integrate.api.nvidia.com/v1"),
            "https://integrate.api.nvidia.com/v1"
        );
        let ranked = rank_models_for_preset(
            "nvidia-nim",
            vec![
                "meta/llama-3.1-8b".to_string(),
                "nvidia/llama-3.3-nemotron-super-49b-v1.5".to_string(),
            ],
        );
        assert_eq!(ranked[0], "nvidia/llama-3.3-nemotron-super-49b-v1.5");
    }
}
