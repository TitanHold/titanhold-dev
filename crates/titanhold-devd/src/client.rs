use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, LOCATION};
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use thiserror::Error;
use titanhold_intel_proto::{
    scrub_secret_tokens, validate_node_id, AgentHeartbeatRequest, AgentHeartbeatResponse,
    AgentPairRequest, AgentPairResponse, ClaimNextTaskRequest, ClaimNextTaskResponse, ProtoError,
    ReportTaskProgressRequest, WatchdogAcquireRequest, WatchdogHeartbeatRequest,
    WatchdogLeaseResponse, WatchdogReleaseRequest, HEADER_CONTENT_SHA256, HEADER_PROTOCOL,
    HEADER_SIGNATURE, PROTOCOL_VERSION,
};

use crate::config::{NodeConfig, RuntimeSecrets};
use crate::tls::build_hardened_tls_config;
use crate::AGENT_VERSION;

type HmacSha256 = Hmac<Sha256>;

const MAX_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Errors returned while communicating with the Ops Hub control plane.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    InvalidNodeId(#[from] ProtoError),
    #[error("invalid characters in secret header value for {0}")]
    InvalidSecretHeader(&'static str),
    #[error("failed to initialize TLS configuration: {0}")]
    TlsConfig(#[from] rustls::Error),
    #[error("failed to build HTTP client: {0}")]
    Build(reqwest::Error),
    #[error("failed to serialize request body: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("HTTP transport failure: {0}")]
    Transport(reqwest::Error),
    #[error("unexpected redirect HTTP {status} to '{location}'; verify Cloudflare Access Service Auth policy")]
    UnexpectedRedirect { status: u16, location: String },
    #[error("Ops Hub rejected request with HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("invalid response body: {0}")]
    DecodeResponse(String),
}

/// Authenticated HTTPS client for an Ops Hub behind Cloudflare Access Service Tokens.
///
/// Redirects are explicitly disabled so `CF-Access-Client-Id` and `CF-Access-Client-Secret`
/// are never forwarded across origins, and no browser `Origin` header is ever sent.
#[derive(Debug, Clone)]
pub struct IntelClient {
    http: Client,
    base_url: String,
    secrets: RuntimeSecrets,
}

impl IntelClient {
    /// Creates a new `IntelClient` from validated node configuration and runtime secrets.
    pub fn new(cfg: &NodeConfig, secrets: RuntimeSecrets) -> Result<Self, ClientError> {
        let tls_config = build_hardened_tls_config()?;
        Self::new_with_tls_config(cfg, secrets, tls_config)
    }

    /// Creates a new `IntelClient` using an explicit preconfigured `rustls::ClientConfig`.
    pub fn new_with_tls_config(
        cfg: &NodeConfig,
        secrets: RuntimeSecrets,
        tls_config: rustls::ClientConfig,
    ) -> Result<Self, ClientError> {
        validate_node_id(&cfg.node_id)?;
        HeaderValue::from_str(&secrets.cf_access_client_id)
            .map_err(|_| ClientError::InvalidSecretHeader("CF-Access-Client-Id"))?;
        HeaderValue::from_str(&secrets.cf_access_client_secret)
            .map_err(|_| ClientError::InvalidSecretHeader("CF-Access-Client-Secret"))?;
        if let Some(key) = secrets.hmac_key.as_deref() {
            HeaderValue::from_str(key)
                .map_err(|_| ClientError::InvalidSecretHeader("TITANHOLD_INTEL_HMAC_KEY"))?;
        }
        let http = Client::builder()
            .use_preconfigured_tls(tls_config)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(cfg.request_timeout_secs))
            .user_agent(format!("titanhold-devd/{AGENT_VERSION}"))
            .build()
            .map_err(ClientError::Build)?;

        Ok(Self {
            http,
            base_url: cfg.normalized_intel_base_url().to_string(),
            secrets,
        })
    }

    /// Redeems a 15-minute single-use `thp_*` pairing code via `POST /api/actions`.
    pub async fn pair_agent(
        &self,
        req: &AgentPairRequest,
    ) -> Result<AgentPairResponse, ClientError> {
        self.post_json("/api/actions", req).await
    }

    /// Records a paired harness heartbeat via `POST /api/actions`.
    pub async fn send_agent_heartbeat(
        &self,
        req: &AgentHeartbeatRequest,
    ) -> Result<AgentHeartbeatResponse, ClientError> {
        self.post_json("/api/actions", req).await
    }

    /// Claims or peeks the next eligible task via `POST /api/actions`.
    pub async fn claim_next_task(
        &self,
        req: &ClaimNextTaskRequest,
    ) -> Result<ClaimNextTaskResponse, ClientError> {
        self.post_json("/api/actions", req).await
    }

    /// Reports progress, completion, release, or blocker for a task via `POST /api/actions`.
    pub async fn report_task_progress(
        &self,
        req: &ReportTaskProgressRequest,
    ) -> Result<serde_json::Value, ClientError> {
        self.post_json("/api/actions", req).await
    }

    /// Acquires a VM lease via `POST /watchdog/lease/acquire`.
    pub async fn acquire_watchdog_lease(
        &self,
        req: &WatchdogAcquireRequest,
    ) -> Result<WatchdogLeaseResponse, ClientError> {
        self.post_json("/watchdog/lease/acquire", req).await
    }

    /// Renews an active VM lease via `POST /watchdog/lease/heartbeat`.
    pub async fn heartbeat_watchdog_lease(
        &self,
        req: &WatchdogHeartbeatRequest,
    ) -> Result<WatchdogLeaseResponse, ClientError> {
        self.post_json("/watchdog/lease/heartbeat", req).await
    }

    /// Releases a VM lease via `POST /watchdog/lease/release`.
    pub async fn release_watchdog_lease(
        &self,
        req: &WatchdogReleaseRequest,
    ) -> Result<serde_json::Value, ClientError> {
        self.post_json("/watchdog/lease/release", req).await
    }

    /// Sends a JSON-RPC message to `POST /mcp`, parsing either JSON or SSE `text/event-stream`.
    pub async fn post_mcp_message(
        &self,
        rpc_msg: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, ClientError> {
        let url = format!("{}/mcp", self.base_url);
        let body = serde_json::to_vec(rpc_msg)?;
        let mut headers = self.build_headers(&body);
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );

        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(ClientError::Transport)?;

        let resp = check_redirect_or_error(resp).await?;
        if resp.status() == StatusCode::ACCEPTED || resp.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let text_bytes = read_body_limited(resp, MAX_JSON_RESPONSE_BYTES).await?;
        let text = String::from_utf8(text_bytes).map_err(|e| {
            ClientError::DecodeResponse(format!("non-UTF-8 response from /mcp: {e}"))
        })?;
        if text.trim().is_empty() {
            return Ok(None);
        }

        let json_str = if content_type.contains("text/event-stream") {
            let expected_id = rpc_msg.as_object().and_then(|o| o.get("id"));
            let is_batch = rpc_msg.is_array();
            extract_matching_sse_data(&text, expected_id, is_batch).ok_or_else(|| {
                ClientError::DecodeResponse(
                    "SSE stream contained no matching JSON-RPC data event".to_string(),
                )
            })?
        } else {
            text
        };

        let value: serde_json::Value = serde_json::from_str(&json_str)
            .map_err(|e| ClientError::DecodeResponse(format!("invalid JSON from /mcp: {e}")))?;
        Ok(Some(value))
    }

    async fn post_json<TReq, TResp>(&self, path: &str, payload: &TReq) -> Result<TResp, ClientError>
    where
        TReq: serde::Serialize + ?Sized,
        TResp: serde::de::DeserializeOwned,
    {
        let url = format!("{}{path}", self.base_url);
        let body = serde_json::to_vec(payload)?;
        let headers = self.build_headers(&body);

        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(ClientError::Transport)?;

        let resp = check_redirect_or_error(resp).await?;
        let bytes = read_body_limited(resp, MAX_JSON_RESPONSE_BYTES).await?;
        serde_json::from_slice::<TResp>(&bytes)
            .map_err(|e| ClientError::DecodeResponse(e.to_string()))
    }

    fn build_headers(&self, body: &[u8]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(HEADER_PROTOCOL, HeaderValue::from_static(PROTOCOL_VERSION));

        if let Ok(id) = HeaderValue::from_str(&self.secrets.cf_access_client_id) {
            headers.insert("CF-Access-Client-Id", id);
        }
        if let Ok(sec) = HeaderValue::from_str(&self.secrets.cf_access_client_secret) {
            headers.insert("CF-Access-Client-Secret", sec);
        }

        let digest_hex = sha256_hex(body);
        if let Ok(val) = HeaderValue::from_str(&digest_hex) {
            headers.insert(HEADER_CONTENT_SHA256, val);
        }

        if let Some(key) = self.secrets.hmac_key.as_deref() {
            let sig = compute_hmac_sha256_header(key.as_bytes(), body);
            if let Ok(val) = HeaderValue::from_str(&sig) {
                headers.insert(HEADER_SIGNATURE, val);
            }
        }

        headers
    }
}

async fn read_body_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ClientError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(ClientError::DecodeResponse(format!(
                "response body length {len} exceeds maximum limit of {max_bytes} bytes"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ClientError::DecodeResponse(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ClientError::DecodeResponse(format!(
                "response body exceeded maximum limit of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn extract_matching_sse_data(
    sse_body: &str,
    expected_id: Option<&serde_json::Value>,
    expect_batch: bool,
) -> Option<String> {
    let mut events = Vec::new();
    let mut current_lines = Vec::new();

    for line in sse_body.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if !current_lines.is_empty() {
                events.push(current_lines.join("\n"));
                current_lines.clear();
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("data:") {
            current_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if !current_lines.is_empty() {
        events.push(current_lines.join("\n"));
    }

    let non_empty: Vec<String> = events
        .into_iter()
        .filter(|e| {
            let t = e.trim();
            !t.is_empty() && t != "[DONE]"
        })
        .collect();

    if let Some(req_id) = expected_id {
        for ev in &non_empty {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(ev)
            {
                let has_payload = map.contains_key("result") || map.contains_key("error");
                if has_payload && map.get("id") == Some(req_id) {
                    return Some(ev.clone());
                }
            }
        }
    }

    if expect_batch {
        for ev in non_empty.iter().rev() {
            if let Ok(serde_json::Value::Array(_)) = serde_json::from_str::<serde_json::Value>(ev) {
                return Some(ev.clone());
            }
        }
    }

    for ev in non_empty.iter().rev() {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(ev) {
            if map.contains_key("result") || map.contains_key("error") {
                return Some(ev.clone());
            }
        }
    }

    non_empty.into_iter().next_back()
}

async fn check_redirect_or_error(
    mut resp: reqwest::Response,
) -> Result<reqwest::Response, ClientError> {
    let status = resp.status();
    if status.is_redirection() {
        let raw_location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>");
        let location = sanitize_redirect_location(raw_location);
        return Err(ClientError::UnexpectedRedirect {
            status: status.as_u16(),
            location,
        });
    }
    if !status.is_success() {
        let mut buf = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let scrubbed = scrub_secret_tokens(&text);
        let snippet: String = scrubbed.chars().take(512).collect();
        return Err(ClientError::HttpStatus {
            status: status.as_u16(),
            body: snippet,
        });
    }
    Ok(resp)
}

fn sanitize_redirect_location(raw: &str) -> String {
    let without_query = raw.split_once('?').map(|(head, _)| head).unwrap_or(raw);
    let without_query_or_frag = without_query
        .split_once('#')
        .map(|(head, _)| head)
        .unwrap_or(without_query);
    scrub_secret_tokens(without_query_or_frag)
}

/// Computes lowercase hex SHA-256 of the raw body bytes.
pub fn sha256_hex(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    hex::encode(hasher.finalize())
}

/// Computes `hmac-sha256=<hex>` over the raw body bytes.
pub fn compute_hmac_sha256_header(key: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(body);
    format!("hmac-sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_matching_sse_data_ignores_trailing_notifications_and_done() {
        let sse = concat!(
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"done\"}}\n\n",
            "data: [DONE]\n\n"
        );
        let id = json!(7);
        let matched = extract_matching_sse_data(sse, Some(&id), false).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&matched).unwrap();
        assert_eq!(parsed["id"], 7);
        assert!(parsed.get("result").is_some());
    }

    #[test]
    fn rejects_invalid_secret_header_bytes_without_echoing_secret() {
        let cfg = NodeConfig::default();
        let bad = RuntimeSecrets {
            cf_access_client_id: "bad\r\nheader-secret".to_string(),
            cf_access_client_secret: "valid-secret".to_string(),
            hmac_key: None,
        };
        let err = IntelClient::new(&cfg, bad).unwrap_err();
        assert!(matches!(
            err,
            ClientError::InvalidSecretHeader("CF-Access-Client-Id")
        ));
        assert!(!err.to_string().contains("header-secret"));
    }

    #[test]
    fn sanitize_redirect_location_strips_query_and_fragment() {
        assert_eq!(
            sanitize_redirect_location(
                "https://team.cloudflareaccess.com/cdn-cgi/access/login?token=secret#frag"
            ),
            "https://team.cloudflareaccess.com/cdn-cgi/access/login"
        );
    }
}
