//! OpenAI-compatible streaming LLM client with native tool calling and strict JSON fallback.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use eventsource_stream::Eventsource;
use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolMode {
    #[default]
    Auto,
    Native,
    JsonFallback,
}

impl fmt::Display for ToolMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Native => f.write_str("native"),
            Self::JsonFallback => f.write_str("json_fallback"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveToolMode {
    Native,
    JsonFallback,
}

#[derive(Clone)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub tool_mode: ToolMode,
    pub timeout_secs: u64,
}

impl fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("tool_mode", &self.tool_mode)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: "http://localhost:8000/v1".to_string(),
            model: "nvidia/nemotron".to_string(),
            api_key: None,
            tool_mode: ToolMode::Auto,
            timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRequest {
    pub id: String,
    pub name: String,
    pub raw_arguments: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: Role,
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCallRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }

    pub fn assistant(content: Option<String>, tool_calls: Vec<ToolCallRequest>) -> Self {
        Self {
            role: Role::Assistant,
            content,
            tool_calls,
            tool_call_id: None,
            name: None,
        }
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: Role::Tool,
            content: Some(content.into()),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Debug, Clone)]
pub enum LlmStreamEvent {
    TextDelta(String),
    ToolCallStarted { id: String, name: String },
}

#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCallRequest>,
    pub finish_reason: Option<String>,
    pub mode_used: ActiveToolMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmDiagnostics {
    pub reachable: bool,
    pub is_remote: bool,
    pub models_found: Vec<String>,
    pub configured_model_present: bool,
    pub native_tool_calling: bool,
    pub json_fallback_ready: bool,
    pub recommended_mode: ActiveToolMode,
    pub details: Vec<String>,
}

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("request cancelled")]
    Cancelled,

    #[error("LLM HTTP error ({status}): {body}")]
    HttpStatus { status: u16, body: String },

    #[error("LLM transport error: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("invalid LLM response format: {0}")]
    InvalidResponse(String),

    #[error("malformed JSON action response: {0}")]
    MalformedJsonAction(String),
}

/// Returns true if the base URL targets a non-loopback host.
pub fn is_remote_endpoint(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

#[derive(Clone)]
pub struct LlmClient {
    config: LlmConfig,
    http: reqwest::Client,
}

impl fmt::Debug for LlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmClient")
            .field("config", &self.config)
            .finish()
    }
}

impl LlmClient {
    pub fn new(config: LlmConfig) -> Result<Self, LlmError> {
        let timeout = Duration::from_secs(config.timeout_secs.max(5));
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(timeout)
            .build()?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &LlmConfig {
        &self.config
    }

    fn endpoint(&self, path: &str) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        let path = path.trim_start_matches('/');
        format!("{base}/{path}")
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref key) = self.config.api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                let value = HeaderValue::from_str(&format!("Bearer {trimmed}")).map_err(|e| {
                    LlmError::InvalidResponse(format!("invalid API key header: {e}"))
                })?;
                headers.insert(AUTHORIZATION, value);
            }
        }
        Ok(headers)
    }

    /// Sends chat history and tool definitions, streaming reply deltas when supported.
    pub async fn chat_completion(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        events: Option<mpsc::UnboundedSender<LlmStreamEvent>>,
        cancel: CancellationToken,
    ) -> Result<LlmResponse, LlmError> {
        if cancel.is_cancelled() {
            return Err(LlmError::Cancelled);
        }

        match self.config.tool_mode {
            ToolMode::Native => self.complete_native(messages, tools, events, cancel).await,
            ToolMode::JsonFallback => {
                self.complete_json_fallback(messages, tools, events, cancel)
                    .await
            }
            ToolMode::Auto => {
                match self
                    .complete_native(messages, tools, events.clone(), cancel.clone())
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(LlmError::HttpStatus { status, ref body })
                        if is_tools_unsupported_error(status, body) && !tools.is_empty() =>
                    {
                        tracing::warn!(
                            status,
                            "LLM endpoint rejected native tools; falling back to strict JSON action mode"
                        );
                        self.complete_json_fallback(messages, tools, events, cancel)
                            .await
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    async fn complete_native(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        events: Option<mpsc::UnboundedSender<LlmStreamEvent>>,
        cancel: CancellationToken,
    ) -> Result<LlmResponse, LlmError> {
        let mut body = json!({
            "model": self.config.model,
            "messages": messages_to_openai_json(messages),
            "stream": true,
        });

        if !tools.is_empty() {
            body["tools"] = Value::Array(
                tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.parameters,
                            }
                        })
                    })
                    .collect(),
            );
            body["tool_choice"] = json!("auto");
        }

        let resp = self.send_chat_request(&body, &cancel).await?;
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/event-stream"));

        if is_sse {
            parse_sse_stream(resp, events, cancel, ActiveToolMode::Native).await
        } else {
            parse_non_streaming_json(resp, events, ActiveToolMode::Native).await
        }
    }

    async fn complete_json_fallback(
        &self,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        events: Option<mpsc::UnboundedSender<LlmStreamEvent>>,
        cancel: CancellationToken,
    ) -> Result<LlmResponse, LlmError> {
        let mut augmented = Vec::with_capacity(messages.len() + 1);
        augmented.push(ChatMessage::system(build_json_fallback_instructions(tools)));
        for msg in messages {
            match msg.role {
                Role::Tool => {
                    let tool_name = msg.name.as_deref().unwrap_or("tool");
                    let content = msg.content.as_deref().unwrap_or("");
                    augmented.push(ChatMessage::user(format!(
                        "[Tool Result: {tool_name}]\n{content}"
                    )));
                }
                Role::Assistant if !msg.tool_calls.is_empty() => {
                    if let Some(first) = msg.tool_calls.first() {
                        let args: Value = serde_json::from_str(&first.raw_arguments)
                            .unwrap_or_else(|_| Value::String(first.raw_arguments.clone()));
                        let serialized = json!({
                            "action": "tool_call",
                            "name": first.name,
                            "arguments": args,
                        });
                        augmented.push(ChatMessage::assistant(
                            Some(serialized.to_string()),
                            Vec::new(),
                        ));
                    }
                }
                _ => augmented.push(msg.clone()),
            }
        }

        let body = json!({
            "model": self.config.model,
            "messages": messages_to_openai_json(&augmented),
            "stream": true,
        });

        let resp = self.send_chat_request(&body, &cancel).await?;
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/event-stream"));

        // Buffer content first so we never stream unvalidated JSON wrapper text to user
        let raw = if is_sse {
            parse_sse_stream(resp, None, cancel, ActiveToolMode::JsonFallback).await?
        } else {
            parse_non_streaming_json(resp, None, ActiveToolMode::JsonFallback).await?
        };

        let parsed = parse_json_fallback_action(&raw.content)?;
        match parsed {
            FallbackAction::Final { content } => {
                if let Some(tx) = events {
                    let _ = tx.send(LlmStreamEvent::TextDelta(content.clone()));
                }
                Ok(LlmResponse {
                    content,
                    tool_calls: Vec::new(),
                    finish_reason: raw.finish_reason,
                    mode_used: ActiveToolMode::JsonFallback,
                })
            }
            FallbackAction::ToolCall { name, arguments } => {
                let id = format!("fallback_{}", uuid_like_id());
                if let Some(tx) = events {
                    let _ = tx.send(LlmStreamEvent::ToolCallStarted {
                        id: id.clone(),
                        name: name.clone(),
                    });
                }
                Ok(LlmResponse {
                    content: String::new(),
                    tool_calls: vec![ToolCallRequest {
                        id,
                        name,
                        raw_arguments: arguments.to_string(),
                    }],
                    finish_reason: Some("tool_calls".to_string()),
                    mode_used: ActiveToolMode::JsonFallback,
                })
            }
        }
    }

    async fn send_chat_request(
        &self,
        body: &Value,
        cancel: &CancellationToken,
    ) -> Result<reqwest::Response, LlmError> {
        let headers = self.headers()?;
        let url = self.endpoint("chat/completions");

        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(LlmError::Cancelled),
            res = self.http.post(url).headers(headers).json(body).send() => res?,
        };

        let status = resp.status();
        if !status.is_success() {
            let text = tokio::select! {
                _ = cancel.cancelled() => return Err(LlmError::Cancelled),
                t = resp.text() => t.unwrap_or_default(),
            };
            return Err(LlmError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }

        Ok(resp)
    }

    /// Lists model IDs reported by `GET /models` without running a completion call.
    pub async fn list_models(&self) -> Result<Vec<String>, LlmError> {
        let headers = self.headers()?;
        let resp = self
            .http
            .get(self.endpoint("models"))
            .headers(headers)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(LlmError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let json: Value = resp
            .json()
            .await
            .map_err(|e| LlmError::InvalidResponse(format!("invalid /models JSON: {e}")))?;
        let mut models = Vec::new();
        if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    models.push(id.to_string());
                }
            }
        }
        Ok(models)
    }

    /// Probes `/models` and tests tool calling compatibility for `alfred doctor`.
    pub async fn probe_capabilities(&self) -> LlmDiagnostics {
        let is_remote = is_remote_endpoint(&self.config.base_url);
        let mut details = Vec::new();
        let mut models_found = Vec::new();
        let mut reachable = false;

        let Ok(headers) = self.headers() else {
            return LlmDiagnostics {
                reachable: false,
                is_remote,
                models_found,
                configured_model_present: false,
                native_tool_calling: false,
                json_fallback_ready: false,
                recommended_mode: ActiveToolMode::JsonFallback,
                details: vec!["Invalid API key header formatting".to_string()],
            };
        };

        match self
            .http
            .get(self.endpoint("models"))
            .headers(headers.clone())
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    reachable = true;
                    if let Ok(json) = resp.json::<Value>().await
                        && let Some(arr) = json.get("data").and_then(|v| v.as_array())
                    {
                        for item in arr {
                            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                                models_found.push(id.to_string());
                            }
                        }
                    }
                    details.push(format!(
                        "/models reachable ({} models listed)",
                        models_found.len()
                    ));
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    details.push(format!(
                        "/models returned HTTP {}: {}",
                        status.as_u16(),
                        body
                    ));
                }
            }
            Err(e) => {
                details.push(format!("Cannot connect to {}: {e}", self.config.base_url));
            }
        }

        let configured_model_present = models_found.iter().any(|m| m == &self.config.model);

        let mut native_tool_calling = false;
        let mut json_fallback_ready = false;

        if reachable || !models_found.is_empty() {
            let probe_tool = ToolDefinition {
                name: "ping".to_string(),
                description: "No-op connectivity probe".to_string(),
                parameters: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            };
            let cancel = CancellationToken::new();
            let probe_msgs = vec![
                ChatMessage::system("Reply briefly with ok."),
                ChatMessage::user("ok"),
            ];

            match self
                .complete_native(
                    &probe_msgs,
                    std::slice::from_ref(&probe_tool),
                    None,
                    cancel.clone(),
                )
                .await
            {
                Ok(_) => {
                    native_tool_calling = true;
                    reachable = true;
                    details.push("Native OpenAI tool calling works".to_string());
                }
                Err(e) => {
                    details.push(format!("Native tool calling probe failed: {e}"));
                }
            }

            if !native_tool_calling {
                match self
                    .complete_json_fallback(&probe_msgs, &[probe_tool], None, cancel)
                    .await
                {
                    Ok(_) => {
                        json_fallback_ready = true;
                        reachable = true;
                        details.push("Strict JSON fallback action mode works".to_string());
                    }
                    Err(e) => {
                        details.push(format!("JSON fallback probe failed: {e}"));
                    }
                }
            } else {
                json_fallback_ready = true;
            }
        }

        let recommended_mode = if native_tool_calling {
            ActiveToolMode::Native
        } else {
            ActiveToolMode::JsonFallback
        };

        LlmDiagnostics {
            reachable,
            is_remote,
            models_found,
            configured_model_present,
            native_tool_calling,
            json_fallback_ready,
            recommended_mode,
            details,
        }
    }
}

fn is_tools_unsupported_error(status: u16, body: &str) -> bool {
    if status != 400 && status != 422 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("tool") || lower.contains("function") || lower.contains("tool_choice")
}

fn messages_to_openai_json(messages: &[ChatMessage]) -> Vec<Value> {
    messages
        .iter()
        .map(|m| {
            let role = match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            };
            let mut obj = json!({
                "role": role,
                "content": m.content,
            });
            if !m.tool_calls.is_empty() {
                obj["tool_calls"] = Value::Array(
                    m.tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.raw_arguments,
                                }
                            })
                        })
                        .collect(),
                );
            }
            if let Some(ref tc_id) = m.tool_call_id {
                obj["tool_call_id"] = json!(tc_id);
            }
            if let Some(ref name) = m.name {
                obj["name"] = json!(name);
            }
            obj
        })
        .collect()
}

#[derive(Default)]
struct PartialToolCall {
    id: String,
    name: String,
    arguments: String,
}

#[derive(Debug, Deserialize)]
struct StreamChunk {
    #[serde(default)]
    choices: Vec<StreamChoice>,
}

#[derive(Debug, Deserialize)]
struct StreamChoice {
    #[serde(default)]
    delta: StreamDelta,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct StreamDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<StreamToolCallDelta>>,
}

#[derive(Debug, Deserialize)]
struct StreamToolCallDelta {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<StreamFunctionDelta>,
}

#[derive(Debug, Deserialize)]
struct StreamFunctionDelta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

async fn parse_sse_stream(
    resp: reqwest::Response,
    events: Option<mpsc::UnboundedSender<LlmStreamEvent>>,
    cancel: CancellationToken,
    mode_used: ActiveToolMode,
) -> Result<LlmResponse, LlmError> {
    let mut stream = resp.bytes_stream().eventsource();
    let mut content = String::new();
    let mut tool_calls: BTreeMap<usize, PartialToolCall> = BTreeMap::new();
    let mut finish_reason = None;

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => return Err(LlmError::Cancelled),
            item = stream.next() => item,
        };
        let Some(item) = next else {
            break;
        };
        let ev = item.map_err(|e| LlmError::InvalidResponse(format!("SSE parse error: {e}")))?;
        let data = ev.data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            break;
        }
        let chunk: StreamChunk = serde_json::from_str(data)
            .map_err(|e| LlmError::InvalidResponse(format!("invalid SSE chunk JSON: {e}")))?;

        let Some(choice) = chunk.choices.into_iter().next() else {
            continue;
        };
        if let Some(reason) = choice.finish_reason {
            finish_reason = Some(reason);
        }
        if let Some(delta_text) = choice.delta.content
            && !delta_text.is_empty()
        {
            content.push_str(&delta_text);
            if let Some(ref tx) = events {
                let _ = tx.send(LlmStreamEvent::TextDelta(delta_text));
            }
        }
        if let Some(tc_deltas) = choice.delta.tool_calls {
            for tc in tc_deltas {
                let entry = tool_calls.entry(tc.index).or_default();
                let was_empty = entry.name.is_empty();
                if let Some(id) = tc.id
                    && !id.is_empty()
                {
                    entry.id = id;
                }
                if let Some(func) = tc.function {
                    if let Some(name) = func.name {
                        entry.name.push_str(&name);
                    }
                    if let Some(args) = func.arguments {
                        entry.arguments.push_str(&args);
                    }
                }
                if was_empty && !entry.name.is_empty() {
                    if entry.id.is_empty() {
                        entry.id = format!("call_{}", tc.index);
                    }
                    if let Some(ref tx) = events {
                        let _ = tx.send(LlmStreamEvent::ToolCallStarted {
                            id: entry.id.clone(),
                            name: entry.name.clone(),
                        });
                    }
                }
            }
        }
    }

    let finalized_calls = tool_calls
        .into_iter()
        .map(|(idx, tc)| ToolCallRequest {
            id: if tc.id.is_empty() {
                format!("call_{idx}")
            } else {
                tc.id
            },
            name: tc.name,
            raw_arguments: tc.arguments,
        })
        .collect();

    Ok(LlmResponse {
        content,
        tool_calls: finalized_calls,
        finish_reason,
        mode_used,
    })
}

#[derive(Debug, Deserialize)]
struct NonStreamResponse {
    #[serde(default)]
    choices: Vec<NonStreamChoice>,
}

#[derive(Debug, Deserialize)]
struct NonStreamChoice {
    message: NonStreamMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NonStreamMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<NonStreamToolCall>>,
}

#[derive(Debug, Deserialize)]
struct NonStreamToolCall {
    #[serde(default)]
    id: String,
    function: NonStreamFunction,
}

#[derive(Debug, Deserialize)]
struct NonStreamFunction {
    name: String,
    #[serde(default)]
    arguments: String,
}

async fn parse_non_streaming_json(
    resp: reqwest::Response,
    events: Option<mpsc::UnboundedSender<LlmStreamEvent>>,
    mode_used: ActiveToolMode,
) -> Result<LlmResponse, LlmError> {
    let parsed: NonStreamResponse = resp
        .json()
        .await
        .map_err(|e| LlmError::InvalidResponse(format!("invalid completion JSON: {e}")))?;
    let choice =
        parsed.choices.into_iter().next().ok_or_else(|| {
            LlmError::InvalidResponse("completion returned zero choices".to_string())
        })?;

    let content = choice.message.content.unwrap_or_default();
    if !content.is_empty()
        && let Some(ref tx) = events
    {
        let _ = tx.send(LlmStreamEvent::TextDelta(content.clone()));
    }

    let tool_calls = choice
        .message
        .tool_calls
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(i, tc)| ToolCallRequest {
            id: if tc.id.is_empty() {
                format!("call_{i}")
            } else {
                tc.id
            },
            name: tc.function.name,
            raw_arguments: tc.function.arguments,
        })
        .collect();

    Ok(LlmResponse {
        content,
        tool_calls,
        finish_reason: choice.finish_reason,
        mode_used,
    })
}

fn build_json_fallback_instructions(tools: &[ToolDefinition]) -> String {
    let tools_json = serde_json::to_string_pretty(tools).unwrap_or_else(|_| "[]".to_string());
    format!(
        "This backend does not use native tool calling. You MUST respond with ONLY a single valid JSON object (no surrounding prose).\n\
         To call a tool, respond exactly with:\n\
         {{\"action\":\"tool_call\",\"name\":\"<tool_name>\",\"arguments\":{{...}}}}\n\
         To give your final answer to the user, respond exactly with:\n\
         {{\"action\":\"final\",\"content\":\"<reply text>\"}}\n\
         Available tools and parameter schemas:\n{tools_json}"
    )
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum FallbackAction {
    ToolCall {
        name: String,
        #[serde(default)]
        arguments: Value,
    },
    Final {
        content: String,
    },
}

/// Parses a strict JSON action object in JSON-fallback mode.
///
/// Rejects free text containing embedded commands or prose around JSON.
fn parse_json_fallback_action(raw: &str) -> Result<FallbackAction, LlmError> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with("```") && trimmed.ends_with("```") {
        let inner = trimmed
            .strip_prefix("```json")
            .or_else(|| trimmed.strip_prefix("```"))
            .unwrap_or(trimmed);
        inner.strip_suffix("```").unwrap_or(inner).trim()
    } else {
        trimmed
    };

    if !candidate.starts_with('{') || !candidate.ends_with('}') {
        return Err(LlmError::MalformedJsonAction(
            "response is not a standalone JSON action object".to_string(),
        ));
    }

    let action: FallbackAction = serde_json::from_str(candidate)
        .map_err(|e| LlmError::MalformedJsonAction(format!("invalid JSON action object: {e}")))?;

    if let FallbackAction::ToolCall { ref arguments, .. } = action
        && !arguments.is_object()
    {
        return Err(LlmError::MalformedJsonAction(
            "`arguments` field must be a JSON object".to_string(),
        ));
    }

    Ok(action)
}

fn uuid_like_id() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_local_vs_remote_endpoints() {
        assert!(!is_remote_endpoint("http://localhost:8000/v1"));
        assert!(!is_remote_endpoint("http://127.0.0.1:11434/v1"));
        assert!(!is_remote_endpoint("http://[::1]:8000/v1"));
        assert!(is_remote_endpoint("https://integrate.api.nvidia.com/v1"));
        assert!(is_remote_endpoint("https://api.openai.com/v1"));
    }

    #[test]
    fn parses_strict_json_fallback_and_rejects_free_text() {
        let ok = parse_json_fallback_action(
            r#"{"action":"tool_call","name":"list_windows","arguments":{}}"#,
        )
        .unwrap();
        assert!(matches!(ok, FallbackAction::ToolCall { .. }));

        let fenced = parse_json_fallback_action(
            "```json\n{\"action\":\"final\",\"content\":\"Done.\"}\n```",
        )
        .unwrap();
        assert!(matches!(fenced, FallbackAction::Final { .. }));

        // Must NEVER extract commands out of free text!
        let prose = parse_json_fallback_action(
            "Sure! Here is the call: {\"action\":\"tool_call\",\"name\":\"run_command\",\"arguments\":{\"program\":\"ls\"}}",
        );
        assert!(prose.is_err());
    }

    #[test]
    fn redacts_api_key_in_debug() {
        let cfg = LlmConfig {
            api_key: Some("nvapi-super-secret-12345".to_string()),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("nvapi-super-secret-12345"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
