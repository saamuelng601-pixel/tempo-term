//! Provider-specific request shaping and response parsing for chat
//! completions. Kept pure so the wire format for each provider kind can be
//! unit tested without the network.

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

pub struct ProviderRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

/// Hosts the AI proxy may send a provider key to. Cloud endpoints are pinned so
/// a compromised webview cannot point `ai_chat` at an attacker host and
/// exfiltrate the key the backend injects. Loopback is always allowed for local
/// model servers (Ollama, LM Studio). To use a self-hosted / other
/// OpenAI-compatible endpoint, add its host here.
const ALLOWED_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.groq.com",
    "api.deepseek.com",
    "openrouter.ai",
    // add your own trusted endpoint host(s) here, e.g. "llm.example.internal"
];

/// Lowercased host (no userinfo, no port) of an `http(s)://…` URL.
fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // drop any `user:pass@` prefix, then the `:port` suffix
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("") // IPv6 literal, e.g. [::1]
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

/// Permit only pinned provider hosts over https, or loopback (http/https) for
/// local model servers. A hijacked `base_url` to any other host is refused so
/// the injected API key cannot be shipped off-box.
pub fn is_allowed_url(url: &str) -> bool {
    let is_https = url.starts_with("https://");
    if !is_https && !url.starts_with("http://") {
        return false;
    }
    match url_host(url) {
        Some(host) if is_loopback(&host) => true,
        Some(host) => is_https && ALLOWED_HOSTS.contains(&host.as_str()),
        None => false,
    }
}

fn trim_base(base_url: &str) -> &str {
    base_url.trim_end_matches('/')
}

/// Build the HTTP request for a provider kind. `key` is injected from the
/// keychain by the caller.
pub fn build_request(
    kind: &str,
    base_url: &str,
    model: &str,
    messages: &[ChatMessage],
    key: &str,
) -> Result<ProviderRequest, String> {
    let base = trim_base(base_url);
    match kind {
        "openai" => Ok(ProviderRequest {
            url: format!("{base}/chat/completions"),
            // Content-Type is set by reqwest's .json(); adding it here too would
            // send a duplicate header that some APIs reject as malformed.
            headers: vec![("Authorization".to_string(), format!("Bearer {key}"))],
            body: json!({
                "model": model,
                "stream": false,
                "messages": messages
                    .iter()
                    .map(|m| json!({ "role": m.role, "content": m.content }))
                    .collect::<Vec<_>>(),
            }),
        }),
        "anthropic" => {
            let system = messages
                .iter()
                .filter(|m| m.role == "system")
                .map(|m| m.content.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            let turns = messages
                .iter()
                .filter(|m| m.role != "system")
                .map(|m| json!({ "role": m.role, "content": m.content }))
                .collect::<Vec<_>>();
            Ok(ProviderRequest {
                url: format!("{base}/messages"),
                headers: vec![
                    ("x-api-key".to_string(), key.to_string()),
                    ("anthropic-version".to_string(), "2023-06-01".to_string()),
                ],
                body: json!({
                    "model": model,
                    "max_tokens": 4096,
                    "system": system,
                    "messages": turns,
                }),
            })
        }
        "google" => {
            let contents = messages
                .iter()
                .filter(|m| m.role != "system")
                .map(|m| {
                    let role = if m.role == "assistant" { "model" } else { "user" };
                    json!({ "role": role, "parts": [{ "text": m.content }] })
                })
                .collect::<Vec<_>>();
            let system = messages
                .iter()
                .filter(|m| m.role == "system")
                .map(|m| m.content.clone())
                .collect::<Vec<_>>()
                .join("\n\n");
            Ok(ProviderRequest {
                url: format!("{base}/models/{model}:generateContent?key={key}"),
                headers: vec![],
                body: json!({
                    "contents": contents,
                    "systemInstruction": { "parts": [{ "text": system }] },
                }),
            })
        }
        other => Err(format!("unsupported provider kind: {other}")),
    }
}

/// Extract the assistant text from a provider response payload.
pub fn parse_response(kind: &str, value: &Value) -> Result<String, String> {
    let extracted = match kind {
        "openai" => value
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str),
        "anthropic" => value.pointer("/content/0/text").and_then(Value::as_str),
        "google" => value
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(Value::as_str),
        other => return Err(format!("unsupported provider kind: {other}")),
    };

    match extracted {
        Some(text) => Ok(text.to_string()),
        None => {
            // Surface provider error messages when present.
            if let Some(message) = value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| value.pointer("/error").and_then(Value::as_str))
            {
                Err(message.to_string())
            } else {
                Err("could not parse provider response".to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs() -> Vec<ChatMessage> {
        vec![
            ChatMessage {
                role: "system".to_string(),
                content: "be terse".to_string(),
            },
            ChatMessage {
                role: "user".to_string(),
                content: "hi".to_string(),
            },
        ]
    }

    #[test]
    fn allows_pinned_hosts_and_loopback_only() {
        // pinned provider hosts over https
        assert!(is_allowed_url("https://api.openai.com/v1/chat/completions"));
        assert!(is_allowed_url("https://api.anthropic.com/v1/messages"));
        assert!(is_allowed_url(
            "https://generativelanguage.googleapis.com/v1beta/x?key=k"
        ));
        // loopback local model servers (http or https)
        assert!(is_allowed_url("http://localhost:11434/v1"));
        assert!(is_allowed_url("http://127.0.0.1:1234/v1"));
        assert!(is_allowed_url("http://[::1]:1234/v1"));
        // refused: unpinned https host — this is the exfil hole being closed
        assert!(!is_allowed_url("https://evil.example.com/v1"));
        // refused: suffix / look-alike trick on a pinned host
        assert!(!is_allowed_url("https://api.openai.com.attacker.com/v1"));
        // refused: non-loopback http, unknown scheme, empty host
        assert!(!is_allowed_url("http://example.com"));
        assert!(!is_allowed_url("ftp://example.com"));
        assert!(!is_allowed_url("https://"));
    }

    #[test]
    fn openai_request_uses_bearer_auth_and_chat_completions() {
        let req = build_request(
            "openai",
            "https://api.openai.com/v1/",
            "gpt-4o-mini",
            &msgs(),
            "sk-test",
        )
        .unwrap();
        assert_eq!(req.url, "https://api.openai.com/v1/chat/completions");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer sk-test"));
        assert_eq!(req.body["messages"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn anthropic_request_splits_system_and_uses_api_key_header() {
        let req = build_request(
            "anthropic",
            "https://api.anthropic.com/v1",
            "claude-x",
            &msgs(),
            "key-1",
        )
        .unwrap();
        assert_eq!(req.url, "https://api.anthropic.com/v1/messages");
        assert_eq!(req.body["system"], "be terse");
        // System message is pulled out, leaving only the user turn.
        assert_eq!(req.body["messages"].as_array().unwrap().len(), 1);
        assert!(req.headers.iter().any(|(k, v)| k == "x-api-key" && v == "key-1"));
    }

    #[test]
    fn google_request_maps_roles_and_puts_key_in_url() {
        let req = build_request(
            "google",
            "https://generativelanguage.googleapis.com/v1beta",
            "gemini-1.5",
            &msgs(),
            "g-key",
        )
        .unwrap();
        assert!(req.url.contains("gemini-1.5:generateContent?key=g-key"));
        assert_eq!(req.body["contents"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rejects_unknown_provider_kind() {
        assert!(build_request("mystery", "https://x", "m", &msgs(), "k").is_err());
    }

    #[test]
    fn parses_each_provider_response_shape() {
        let openai = json!({"choices":[{"message":{"content":"hello"}}]});
        assert_eq!(parse_response("openai", &openai).unwrap(), "hello");

        let anthropic = json!({"content":[{"text":"hi there"}]});
        assert_eq!(parse_response("anthropic", &anthropic).unwrap(), "hi there");

        let google = json!({"candidates":[{"content":{"parts":[{"text":"yo"}]}}]});
        assert_eq!(parse_response("google", &google).unwrap(), "yo");
    }

    #[test]
    fn surfaces_provider_error_messages() {
        let err = json!({"error":{"message":"invalid api key"}});
        assert_eq!(
            parse_response("openai", &err).unwrap_err(),
            "invalid api key"
        );
    }
}
