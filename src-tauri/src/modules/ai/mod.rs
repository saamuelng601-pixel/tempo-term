//! AI chat module: proxies chat-completion requests so API keys stay in the
//! backend keychain and provider calls are not blocked by the webview's CORS
//! policy.

mod provider;

pub use provider::ChatMessage;

use crate::modules::secrets;
use provider::{build_request, is_allowed_url, parse_response};

fn client_without_redirects() -> reqwest::Client {
    reqwest::Client::builder()
        // Provider credentials may be sent in a custom header or URL query, so
        // reqwest's default cross-origin header stripping is not sufficient.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("default reqwest client configuration is valid")
}

/// Send a chat request to a provider and return the assistant's reply text.
///
/// `provider` is the keychain account id; `kind` is the wire protocol
/// ("openai", "anthropic" or "google"); `base_url` is the API root.
#[tauri::command]
pub async fn ai_chat(
    provider: String,
    kind: String,
    base_url: String,
    model: String,
    messages: Vec<ChatMessage>,
) -> Result<String, String> {
    if model.trim().is_empty() {
        return Err("No model selected — choose or type a model in the chat header.".to_string());
    }

    let key = secrets::get_key(&provider)?.unwrap_or_default();
    let request = build_request(&kind, &base_url, &model, &messages, &key)?;

    if !is_allowed_url(&request.url) {
        return Err(format!("request URL is not permitted: {}", request.url));
    }

    let client = client_without_redirects();
    let mut builder = client.post(&request.url).json(&request.body);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }

    let response = builder.send().await.map_err(|e| e.to_string())?;
    let value: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
    parse_response(&kind, &value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn client_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let response = client_without_redirects()
            .post(format!("http://{address}/chat"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        server.await.unwrap();
    }
}
