#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical schema and wire-protocol identifier for TitanHold-Dev node messages.
pub const PROTOCOL_VERSION: &str = "titanhold-intel.dev-node.v1";

/// HTTP header carrying the protocol version identifier.
pub const HEADER_PROTOCOL: &str = "X-TitanHold-Protocol";

/// HTTP header carrying the hex-encoded SHA-256 digest of the raw request body.
pub const HEADER_CONTENT_SHA256: &str = "X-TitanHold-Content-SHA256";

/// HTTP header carrying the optional HMAC-SHA256 body signature (`hmac-sha256=<hex>`).
pub const HEADER_SIGNATURE: &str = "X-TitanHold-Signature";

const REDACTED_VALUE: &str = "[REDACTED]";

const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
];

/// Errors returned when validating protocol primitives.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("node_id must be 2..=63 ASCII lowercase alphanumeric characters or hyphens")]
    InvalidNodeIdLength,
    #[error("node_id must start and end with an ASCII lowercase letter or digit")]
    InvalidNodeIdBoundary,
    #[error("node_id contains invalid character '{0}'; only [a-z0-9-] are allowed")]
    InvalidNodeIdChar(char),
}

/// Validates a node identifier so it is safe for URL paths, filenames, and hostnames.
///
/// Allowed format: `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$` (length 2..=63, no trailing hyphen).
pub fn validate_node_id(id: &str) -> Result<(), ProtoError> {
    let len = id.len();
    if !(2..=63).contains(&len) {
        return Err(ProtoError::InvalidNodeIdLength);
    }

    let bytes = id.as_bytes();
    if !is_lower_alnum(bytes[0]) || !is_lower_alnum(bytes[len - 1]) {
        return Err(ProtoError::InvalidNodeIdBoundary);
    }

    for ch in id.chars() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-') {
            return Err(ProtoError::InvalidNodeIdChar(ch));
        }
    }

    Ok(())
}

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Scrubs sensitive keys and credential-like values in-place before emission or spooling.
///
/// Returns the number of entries replaced with `[REDACTED]`.
pub fn sanitize_attributes(attrs: &mut BTreeMap<String, String>) -> usize {
    let mut redacted = 0;

    for (key, value) in attrs.iter_mut() {
        let lower_key = key.to_ascii_lowercase();
        let key_sensitive = SENSITIVE_KEY_SUBSTRINGS
            .iter()
            .any(|needle| lower_key.contains(needle));

        let trimmed_value = value.trim();
        let value_sensitive = trimmed_value.starts_with("eyJ")
            || trimmed_value.starts_with("cf_")
            || trimmed_value.starts_with("sk-");

        if (key_sensitive || value_sensitive) && value != REDACTED_VALUE {
            *value = REDACTED_VALUE.to_string();
            redacted += 1;
        }
    }

    redacted
}

/// Local hypervisor running a TitanHold-Dev guest VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypervisorKind {
    HyperV,
    Kvm,
    AppleVz,
    Qemu,
    Unknown,
}

/// Host operating system family running the hypervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOsFamily {
    Windows,
    Linux,
    MacOs,
    Unknown,
}

/// Health state reported for managed systemd services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealth {
    Active,
    Inactive,
    Failed,
    NotInstalled,
    Unknown,
}

/// Severity levels for telemetry events sent to TitanHold-Intel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSeverity {
    Info,
    Notice,
    Warning,
    Critical,
}

/// Category classification for telemetry events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Enrollment,
    Tunnel,
    Antigravity,
    Directive,
    SecurityPosture,
    SystemHealth,
}

/// Allowlisted remote control directives issued by TitanHold-Intel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DirectiveAction {
    Ping,
    CollectDiagnostics,
    RestartAgyRemoteControl,
    VerifyToolchain,
}

/// Static and posture identity attributes for a TitanHold-Dev VM node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub node_id: String,
    pub hostname: String,
    pub environment: String,
    pub hypervisor: HypervisorKind,
    pub host_os: HostOsFamily,
    pub arch: String,
    pub tpm2_present: bool,
    pub secure_boot_enabled: Option<bool>,
}

/// Resource utilization metrics sampled inside the guest VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub uptime_secs: Option<u64>,
    pub load_avg_1m: Option<f64>,
    pub load_avg_5m: Option<f64>,
    pub load_avg_15m: Option<f64>,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub root_disk_total_bytes: Option<u64>,
    pub root_disk_avail_bytes: Option<u64>,
    pub workspace_disk_avail_bytes: Option<u64>,
}

/// Health of outbound Cloudflare Tunnel connectivity and SSH CA trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareTunnelStatus {
    pub service_state: ServiceHealth,
    pub metrics_reachable: bool,
    pub ha_connections: Option<u32>,
    pub ssh_ca_configured: bool,
}

/// Privacy-preserving Antigravity runtime and developer toolchain status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityStatus {
    pub agy_installed: bool,
    pub agy_version: Option<String>,
    pub remote_control_daemon_state: ServiceHealth,
    pub remote_control_instance_name: Option<String>,
    pub sdk_venv_ready: bool,
    pub git_sha256_capable: bool,
    pub active_agy_processes: u32,
}

/// Periodic heartbeat payload sent to `POST /api/v1/dev-nodes/{node_id}/heartbeat`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub schema_version: String,
    pub seq: u64,
    pub sent_at: DateTime<Utc>,
    pub agent_version: String,
    pub identity: NodeIdentity,
    pub system: SystemMetrics,
    pub cloudflare: CloudflareTunnelStatus,
    pub antigravity: AntigravityStatus,
    pub spool_depth: usize,
}

/// Directive envelope returned by TitanHold-Intel inside a heartbeat response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDirective {
    pub directive_id: String,
    pub issued_at: DateTime<Utc>,
    pub action: DirectiveAction,
}

/// Response body returned by TitanHold-Intel for a heartbeat request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub acknowledged: bool,
    pub server_time: DateTime<Utc>,
    #[serde(default)]
    pub next_interval_secs: Option<u64>,
    #[serde(default)]
    pub directives: Vec<ControlDirective>,
}

/// Result structure generated after executing an allowlisted directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectiveReport {
    pub directive_id: String,
    pub executed_at: DateTime<Utc>,
    pub succeeded: bool,
    pub summary: String,
    #[serde(default)]
    pub details: BTreeMap<String, String>,
}

/// Structured telemetry event sent to `POST /api/v1/dev-nodes/{node_id}/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub schema_version: String,
    pub event_id: String,
    pub occurred_at: DateTime<Utc>,
    pub node_id: String,
    pub severity: EventSeverity,
    pub category: EventCategory,
    pub summary: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl TelemetryEvent {
    /// Creates a new telemetry event and immediately sanitizes its attributes.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_id: String,
        node_id: String,
        severity: EventSeverity,
        category: EventCategory,
        summary: String,
        mut attributes: BTreeMap<String, String>,
    ) -> Self {
        sanitize_attributes(&mut attributes);
        Self {
            schema_version: PROTOCOL_VERSION.to_string(),
            event_id,
            occurred_at: Utc::now(),
            node_id,
            severity,
            category,
            summary,
            attributes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_node_id_accepts_valid_identifiers() {
        assert!(validate_node_id("dev-win-01").is_ok());
        assert!(validate_node_id("a1").is_ok());
        let max_len = "a".repeat(63);
        assert!(validate_node_id(&max_len).is_ok());
    }

    #[test]
    fn validate_node_id_rejects_invalid_identifiers() {
        assert_eq!(validate_node_id(""), Err(ProtoError::InvalidNodeIdLength));
        assert_eq!(validate_node_id("a"), Err(ProtoError::InvalidNodeIdLength));
        let too_long = "a".repeat(64);
        assert_eq!(
            validate_node_id(&too_long),
            Err(ProtoError::InvalidNodeIdLength)
        );
        assert_eq!(
            validate_node_id("-bad"),
            Err(ProtoError::InvalidNodeIdBoundary)
        );
        assert_eq!(
            validate_node_id("bad-"),
            Err(ProtoError::InvalidNodeIdBoundary)
        );
        assert_eq!(
            validate_node_id("Dev-01"),
            Err(ProtoError::InvalidNodeIdBoundary)
        );
        assert_eq!(
            validate_node_id("bad/path"),
            Err(ProtoError::InvalidNodeIdChar('/'))
        );
        assert_eq!(
            validate_node_id("bad_node"),
            Err(ProtoError::InvalidNodeIdChar('_'))
        );
    }

    #[test]
    fn sanitize_attributes_redacts_keys_and_token_prefixes() {
        let mut attrs = BTreeMap::new();
        attrs.insert("tunnel_token".to_string(), "raw-secret".to_string());
        attrs.insert("CF_Access_Client_Secret".to_string(), "abc".to_string());
        attrs.insert("password_hint".to_string(), "xyz".to_string());
        attrs.insert("apiKey".to_string(), "123".to_string());
        attrs.insert("authorization".to_string(), "Bearer foo".to_string());
        attrs.insert(
            "opaque_jwt".to_string(),
            "eyJhbGciOiJIUzI1NiJ9.payload.sig".to_string(),
        );
        attrs.insert("cf_header".to_string(), "cf_123456".to_string());
        attrs.insert("openai_ref".to_string(), "sk-abcdef".to_string());
        attrs.insert("safe_field".to_string(), "hyper_v".to_string());

        let count = sanitize_attributes(&mut attrs);
        assert_eq!(count, 8);
        assert_eq!(attrs["tunnel_token"], REDACTED_VALUE);
        assert_eq!(attrs["CF_Access_Client_Secret"], REDACTED_VALUE);
        assert_eq!(attrs["password_hint"], REDACTED_VALUE);
        assert_eq!(attrs["apiKey"], REDACTED_VALUE);
        assert_eq!(attrs["authorization"], REDACTED_VALUE);
        assert_eq!(attrs["opaque_jwt"], REDACTED_VALUE);
        assert_eq!(attrs["cf_header"], REDACTED_VALUE);
        assert_eq!(attrs["openai_ref"], REDACTED_VALUE);
        assert_eq!(attrs["safe_field"], "hyper_v");
        assert_eq!(sanitize_attributes(&mut attrs), 0);
    }

    #[test]
    fn heartbeat_and_directive_roundtrip_json() {
        let payload = HeartbeatPayload {
            schema_version: PROTOCOL_VERSION.to_string(),
            seq: 42,
            sent_at: Utc::now(),
            agent_version: "0.1.0-alpha.1".to_string(),
            identity: NodeIdentity {
                node_id: "titanhold-hv-01".to_string(),
                hostname: "titanhold-hv-01".to_string(),
                environment: "dev".to_string(),
                hypervisor: HypervisorKind::HyperV,
                host_os: HostOsFamily::Windows,
                arch: "x86_64".to_string(),
                tpm2_present: true,
                secure_boot_enabled: Some(true),
            },
            system: SystemMetrics {
                uptime_secs: Some(3600),
                load_avg_1m: Some(0.15),
                load_avg_5m: Some(0.10),
                load_avg_15m: Some(0.08),
                mem_total_bytes: 8 * 1024 * 1024 * 1024,
                mem_available_bytes: 6 * 1024 * 1024 * 1024,
                root_disk_total_bytes: Some(64 * 1024 * 1024 * 1024),
                root_disk_avail_bytes: Some(48 * 1024 * 1024 * 1024),
                workspace_disk_avail_bytes: Some(48 * 1024 * 1024 * 1024),
            },
            cloudflare: CloudflareTunnelStatus {
                service_state: ServiceHealth::Active,
                metrics_reachable: true,
                ha_connections: Some(4),
                ssh_ca_configured: true,
            },
            antigravity: AntigravityStatus {
                agy_installed: true,
                agy_version: Some("1.6.0".to_string()),
                remote_control_daemon_state: ServiceHealth::Active,
                remote_control_instance_name: Some("titanhold-hv-01".to_string()),
                sdk_venv_ready: true,
                git_sha256_capable: true,
                active_agy_processes: 1,
            },
            spool_depth: 0,
        };

        let encoded = serde_json::to_string(&payload).expect("serialize heartbeat");
        let decoded: HeartbeatPayload =
            serde_json::from_str(&encoded).expect("deserialize heartbeat");
        assert_eq!(decoded, payload);
        assert!(encoded.contains("\"hyper_v\""));

        let response = HeartbeatResponse {
            acknowledged: true,
            server_time: Utc::now(),
            next_interval_secs: Some(60),
            directives: vec![ControlDirective {
                directive_id: "dir-001".to_string(),
                issued_at: Utc::now(),
                action: DirectiveAction::VerifyToolchain,
            }],
        };
        let resp_json = serde_json::to_string(&response).expect("serialize response");
        assert!(resp_json.contains("\"type\":\"verify_toolchain\""));
        let decoded_resp: HeartbeatResponse =
            serde_json::from_str(&resp_json).expect("deserialize response");
        assert_eq!(decoded_resp, response);
    }
}
