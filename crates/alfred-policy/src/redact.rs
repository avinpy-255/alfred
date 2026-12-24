//! Redaction of API keys, bearer tokens, and common credential patterns from logs and DB previews.

/// Redacts known secrets and common token patterns from `input`.
pub fn redact_secrets(input: &str, extra_secrets: &[&str]) -> String {
    let mut out = input.to_string();

    for secret in extra_secrets {
        let trimmed = secret.trim();
        if !trimmed.is_empty() && trimmed.len() >= 4 {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }

    out = redact_prefixed_tokens(&out, "Bearer ");
    out = redact_prefixed_tokens(&out, "bearer ");
    out = redact_prefixed_tokens(&out, "nvapi-");
    out = redact_prefixed_tokens(&out, "sk-");
    out = redact_prefixed_tokens(&out, "ghp_");
    out = redact_prefixed_tokens(&out, "xoxb-");
    out
}

fn redact_prefixed_tokens(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(idx) = rest.find(prefix) {
        result.push_str(&rest[..idx]);
        let after_prefix = &rest[idx + prefix.len()..];
        let token_len = after_prefix
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=' | b'+' | b'/')
            })
            .count();

        if token_len > 0 {
            if prefix.ends_with(' ') {
                result.push_str(prefix);
            }
            result.push_str("[REDACTED]");
            rest = &after_prefix[token_len..];
        } else {
            result.push_str(prefix);
            rest = after_prefix;
        }
    }

    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_explicit_and_pattern_secrets() {
        let raw = "Authorization: Bearer abc.def_123 and key nvapi-xyz987 and mysecretval";
        let redacted = redact_secrets(raw, &["mysecretval"]);
        assert!(!redacted.contains("abc.def_123"));
        assert!(!redacted.contains("nvapi-xyz987"));
        assert!(!redacted.contains("mysecretval"));
        assert!(redacted.contains("Bearer [REDACTED]"));
    }
}
