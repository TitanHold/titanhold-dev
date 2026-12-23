use std::time::Duration;

use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, LOCATION};
use reqwest::Client;
use sha2::{Digest, Sha256};
use thiserror::Error;
use titanhold_intel_proto::{
    validate_node_id, HeartbeatPayload, HeartbeatResponse, ProtoError, TelemetryEvent,
    HEADER_CONTENT_SHA256, HEADER_PROTOCOL, HEADER_SIGNATURE, PROTOCOL_VERSION,
};

use crate::config::{NodeConfig, RuntimeSecrets};
use crate::AGENT_VERSION;

type HmacSha256 = Hmac<Sha256>;

/// Errors returned while communicating with TitanHold-Intel endpoints.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    InvalidNodeId(#[from] ProtoError),
    #[error("failed to build HTTP client: {0}")]
    Build(reqwest::Error),
    #[error("failed to serialize request body: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("HTTP transport failure: {0}")]
    Transport(reqwest::Error),
    #[error("unexpected redirect HTTP {status} to '{location}'; verify Cloudflare Access Service Auth policy")]
    UnexpectedRedirect { status: u16, location: String },
    #[error("TitanHold-Intel rejected request with HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("invalid response body: {0}")]
    DecodeResponse(reqwest::Error),
}

/// Authenticated HTTPS client for TitanHold-Intel behind Cloudflare Access Service Tokens.
///
/// Redirects are explicitly disabled so `CF-Access-Client-Id` and `CF-Access-Client-Secret`
/// are never forwarded across origins (e.g., on an interactive login redirect).
#[derive(Debug, Clone)]
pub struct IntelClient {
    http: Client,
    base_url: String,
    node_id: String,
    secrets: RuntimeSecrets,
}

impl IntelClient {
    /// Creates a new `IntelClient` from validated node configuration and runtime secrets.
    pub fn new(cfg: &NodeConfig, secrets: RuntimeSecrets) -> Result<Self, ClientError> {
        validate_node_id(&cfg.node_id)?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(cfg.request_timeout_secs))
            .user_agent(format!("titanhold-devd/{AGENT_VERSION}"))
            .build()
            .map_err(ClientError::Build)?;

        Ok(Self {
            http,
            base_url: cfg.normalized_intel_base_url().to_string(),
            node_id: cfg.node_id.clone(),
            secrets,
        })
    }

    /// Sends a heartbeat to `POST {base}/api/v1/dev-nodes/{node_id}/heartbeat`.
    pub async fn send_heartbeat(
        &self,
        payload: &HeartbeatPayload,
    ) -> Result<HeartbeatResponse, ClientError> {
        let url = format!(
            "{}/api/v1/dev-nodes/{}/heartbeat",
            self.base_url, self.node_id
        );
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

        check_redirect_or_error(resp)
            .await?
            .json::<HeartbeatResponse>()
            .await
            .map_err(ClientError::DecodeResponse)
    }

    /// Sends a sanitized telemetry event to `POST {base}/api/v1/dev-nodes/{node_id}/events`.
    pub async fn send_event(&self, event: &TelemetryEvent) -> Result<(), ClientError> {
        let url = format!("{}/api/v1/dev-nodes/{}/events", self.base_url, self.node_id);
        let body = serde_json::to_vec(event)?;
        let headers = self.build_headers(&body);

        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(ClientError::Transport)?;

        let _ = check_redirect_or_error(resp).await?;
        Ok(())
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

async fn check_redirect_or_error(
    resp: reqwest::Response,
) -> Result<reqwest::Response, ClientError> {
    let status = resp.status();
    if status.is_redirection() {
        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>")
            .to_string();
        return Err(ClientError::UnexpectedRedirect {
            status: status.as_u16(),
            location,
        });
    }
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        let snippet: String = text.chars().take(512).collect();
        return Err(ClientError::HttpStatus {
            status: status.as_u16(),
            body: snippet,
        });
    }
    Ok(resp)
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
