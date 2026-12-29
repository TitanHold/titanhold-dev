#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical wire-protocol identifier matching the live TitanHold-Intel ops hub contract.
pub const PROTOCOL_VERSION: &str = "titanhold-intel.ops-hub.v1";

/// Default production TitanHold-Intel base URL behind Cloudflare Access.
pub const DEFAULT_OPS_BASE_URL: &str = "https://ops.titanhold.ca";

/// Maximum length accepted by TitanHold-Intel `paired_agents.host_summary`.
pub const MAX_HOST_SUMMARY_CHARS: usize = 140;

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
    "agent_key",
    "pairing_code",
];

/// Errors returned when validating protocol primitives.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("node_id must be 2..=63 ASCII lowercase alphanumeric characters, dots, underscores, or hyphens")]
    InvalidNodeIdLength,
    #[error("node_id must start and end with an ASCII lowercase letter or digit")]
    InvalidNodeIdBoundary,
    #[error("node_id must not contain '..'")]
    InvalidNodeIdSequence,
    #[error("node_id contains invalid character '{0}'; only [a-z0-9._-] are allowed")]
    InvalidNodeIdChar(char),
}

/// Validates a node/agent identifier matching TitanHold-Intel's `AGENT_ID_RE`.
///
/// Allowed format: length `2..=63`, starts and ends with `[a-z0-9]`, interior chars `[a-z0-9._-]`,
/// and no `".."` sequence.
pub fn validate_node_id(id: &str) -> Result<(), ProtoError> {
    let len = id.len();
    if !(2..=63).contains(&len) {
        return Err(ProtoError::InvalidNodeIdLength);
    }

    let bytes = id.as_bytes();
    if !is_lower_alnum(bytes[0]) || !is_lower_alnum(bytes[len - 1]) {
        return Err(ProtoError::InvalidNodeIdBoundary);
    }

    if id.contains("..") {
        return Err(ProtoError::InvalidNodeIdSequence);
    }

    for ch in id.chars() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')) {
            return Err(ProtoError::InvalidNodeIdChar(ch));
        }
    }

    Ok(())
}

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Scrubs credential-like token prefixes (`eyJ`, `cf_`, `sk-`, `thp_`, `thk_`) embedded in free-form text.
///
/// Matches token prefixes at the start of the string or after a non-token character
/// (`[^A-Za-z0-9_-]`) so ordinary identifiers containing substrings like `my_cf_var` are preserved.
pub fn scrub_secret_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || !is_token_char(bytes[i - 1]);
        if prev_ok {
            let matched_prefix = SECRET_TOKEN_PREFIXES
                .iter()
                .find(|(prefix, _)| text[i..].starts_with(prefix));
            if let Some(&(prefix, min_total_len)) = matched_prefix {
                let mut end = i + prefix.len();
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                if end - i >= min_total_len {
                    out.push_str(REDACTED_VALUE);
                    i = end;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().expect("valid UTF-8 char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

const SECRET_TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("eyJ", 10),
    ("cf_", 6),
    ("sk-", 6),
    ("thp_", 8),
    ("thk_", 8),
];

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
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
            || trimmed_value.starts_with("sk-")
            || trimmed_value.starts_with("thp_")
            || trimmed_value.starts_with("thk_")
            || scrub_secret_tokens(trimmed_value) != trimmed_value;

        if (key_sensitive || value_sensitive) && value != REDACTED_VALUE {
            *value = REDACTED_VALUE.to_string();
            redacted += 1;
        }
    }

    redacted
}

/// Harness types accepted by live TitanHold-Intel (`agent_pairing_codes` / `paired_agents`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessType {
    Agy,
    AntigravitySdk,
    GeminiCli,
    GeminiApi,
    Claude,
    Opencode,
    Hermes,
    Cli,
}

/// Model families accepted by live TitanHold-Intel for cross-family independent verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelFamily {
    Google,
    Anthropic,
    Openai,
    OpenWeights,
    Other,
}

/// Harness availability statuses stored in TitanHold-Intel `paired_agents.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Online,
    Idle,
    Busy,
    Offline,
    Revoked,
}

/// Task categories accepted by TitanHold-Intel `agent_tasks.task_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Build,
    Fix,
    Research,
    Verify,
    Ops,
}

/// Task report statuses accepted by `POST /api/actions` (`report_task_progress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskReportStatus {
    InProgress,
    Done,
    Blocked,
    ReviewNeeded,
    Released,
    Failed,
}

/// Standard `0600 ~/.config/titanhold/access-token-mcp.json` schema.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessTokenFile {
    pub client_id: String,
    pub client_secret: String,
}

impl fmt::Debug for AccessTokenFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenFile")
            .field("client_id", &REDACTED_VALUE)
            .field("client_secret", &REDACTED_VALUE)
            .finish()
    }
}

/// Standard `0600 ~/.config/titanhold/harness-key.json` schema storing the revocable `thk_*` key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessCredentials {
    pub agent_id: String,
    pub agent_key: String,
    pub harness_type: HarnessType,
    pub model_family: ModelFamily,
}

impl fmt::Debug for HarnessCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HarnessCredentials")
            .field("agent_id", &self.agent_id)
            .field("agent_key", &REDACTED_VALUE)
            .field("harness_type", &self.harness_type)
            .field("model_family", &self.model_family)
            .finish()
    }
}

/// `POST /api/actions` request redeeming a 15-minute single-use `thp_*` pairing code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPairRequest {
    pub action: String,
    pub pairing_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_summary: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl AgentPairRequest {
    pub fn new(
        pairing_code: String,
        host_summary: Option<String>,
        capabilities: Vec<String>,
    ) -> Self {
        Self {
            action: "agent_pair".to_string(),
            pairing_code,
            host_summary,
            capabilities,
        }
    }
}

impl fmt::Debug for AgentPairRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPairRequest")
            .field("action", &self.action)
            .field("pairing_code", &REDACTED_VALUE)
            .field("host_summary", &self.host_summary)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

/// Pairing result returned once by TitanHold-Intel containing the new `thk_*` agent key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPairResult {
    pub agent_id: String,
    pub agent_key: String,
    pub key_prefix: String,
    pub harness_type: HarnessType,
    pub model_family: ModelFamily,
    pub capabilities: Vec<String>,
    pub paired_at_iso: String,
}

impl fmt::Debug for AgentPairResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPairResult")
            .field("agent_id", &self.agent_id)
            .field("agent_key", &REDACTED_VALUE)
            .field("key_prefix", &self.key_prefix)
            .field("harness_type", &self.harness_type)
            .field("model_family", &self.model_family)
            .field("capabilities", &self.capabilities)
            .field("paired_at_iso", &self.paired_at_iso)
            .finish()
    }
}

/// Envelope returned by `POST /api/actions` with `action: "agent_pair"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPairResponse {
    pub ok: bool,
    pub paired: AgentPairResult,
    #[serde(default)]
    pub message: Option<String>,
}

/// `POST /api/actions` request recording a harness heartbeat on `ops.titanhold.ca`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHeartbeatRequest {
    pub action: String,
    pub agent_id: String,
    pub agent_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<AgentStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_task_id: Option<String>,
}

impl AgentHeartbeatRequest {
    pub fn new(
        agent_id: String,
        agent_key: String,
        status: Option<AgentStatus>,
        quota_pct: Option<u8>,
        host_summary: Option<String>,
        current_task_id: Option<String>,
    ) -> Self {
        Self {
            action: "agent_heartbeat".to_string(),
            agent_id,
            agent_key,
            status,
            quota_pct,
            host_summary,
            current_task_id,
        }
    }
}

impl fmt::Debug for AgentHeartbeatRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentHeartbeatRequest")
            .field("action", &self.action)
            .field("agent_id", &self.agent_id)
            .field("agent_key", &REDACTED_VALUE)
            .field("status", &self.status)
            .field("quota_pct", &self.quota_pct)
            .field("host_summary", &self.host_summary)
            .field("current_task_id", &self.current_task_id)
            .finish()
    }
}

/// Result object returned inside `AgentHeartbeatResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentHeartbeatResult {
    pub ok: bool,
    pub agent_id: String,
    pub status: AgentStatus,
    pub last_heartbeat_iso: String,
}

/// Envelope returned by `POST /api/actions` with `action: "agent_heartbeat"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHeartbeatResponse {
    pub ok: bool,
    pub heartbeat: AgentHeartbeatResult,
    #[serde(default)]
    pub message: Option<String>,
}

/// `POST /api/actions` request claiming or peeking the next eligible task.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimNextTaskRequest {
    pub action: String,
    pub agent_id: String,
    pub agent_key: String,
    pub claim: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_ttl_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_kinds: Option<Vec<TaskKind>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy_tiers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_idle_patrol: Option<bool>,
}

impl ClaimNextTaskRequest {
    pub fn new(agent_id: String, agent_key: String, claim: bool) -> Self {
        Self {
            action: "claim_next_task".to_string(),
            agent_id,
            agent_key,
            claim,
            lease_ttl_ms: None,
            task_kinds: None,
            privacy_tiers: None,
            allow_idle_patrol: None,
        }
    }
}

impl fmt::Debug for ClaimNextTaskRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimNextTaskRequest")
            .field("action", &self.action)
            .field("agent_id", &self.agent_id)
            .field("agent_key", &REDACTED_VALUE)
            .field("claim", &self.claim)
            .field("lease_ttl_ms", &self.lease_ttl_ms)
            .field("task_kinds", &self.task_kinds)
            .field("privacy_tiers", &self.privacy_tiers)
            .field("allow_idle_patrol", &self.allow_idle_patrol)
            .finish()
    }
}

/// Envelope returned by `POST /api/actions` with `action: "claim_next_task"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimNextTaskResponse {
    pub ok: bool,
    #[serde(default)]
    pub task: Option<serde_json::Value>,
    #[serde(default)]
    pub message: Option<String>,
}

/// `POST /api/actions` request reporting progress, completion, release, or blocker for a task.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTaskProgressRequest {
    pub action: String,
    pub task_id: String,
    pub agent_id: String,
    pub agent_key: String,
    pub status: TaskReportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_pct: Option<u8>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

impl ReportTaskProgressRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        task_id: String,
        agent_id: String,
        agent_key: String,
        status: TaskReportStatus,
        progress_pct: Option<u8>,
        summary: String,
        commit_sha64: Option<String>,
        pr_url: Option<String>,
        artifacts: Vec<String>,
    ) -> Self {
        Self {
            action: "report_task_progress".to_string(),
            task_id,
            agent_id,
            agent_key,
            status,
            progress_pct,
            summary,
            commit_sha64,
            pr_url,
            artifacts,
        }
    }
}

impl fmt::Debug for ReportTaskProgressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportTaskProgressRequest")
            .field("action", &self.action)
            .field("task_id", &self.task_id)
            .field("agent_id", &self.agent_id)
            .field("agent_key", &REDACTED_VALUE)
            .field("status", &self.status)
            .field("progress_pct", &self.progress_pct)
            .field("summary", &self.summary)
            .field("commit_sha64", &self.commit_sha64)
            .field("pr_url", &self.pr_url)
            .field("artifacts", &self.artifacts)
            .finish()
    }
}

/// Request body for `POST /watchdog/lease/acquire` (`BuilderWatchdogDO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogAcquireRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    pub vm_name: String,
    pub project_id: String,
    pub zone: String,
    pub owner: String,
    pub ttl_ms: u64,
}

/// Request body for `POST /watchdog/lease/heartbeat` (`BuilderWatchdogDO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogHeartbeatRequest {
    pub lease_id: String,
    pub ttl_ms: u64,
}

/// Request body for `POST /watchdog/lease/release` (`BuilderWatchdogDO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogReleaseRequest {
    pub lease_id: String,
}

/// Lease record stored inside `BuilderWatchdogDO` SQLite storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLease {
    pub lease_id: String,
    pub vm_name: String,
    pub project_id: String,
    pub zone: String,
    pub owner: String,
    pub status: String,
    pub acquired_at_ms: i64,
    pub expires_at_ms: i64,
    pub last_heartbeat_ms: i64,
}

/// Envelope returned by `POST /watchdog/lease/acquire` and `/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogLeaseResponse {
    pub ok: bool,
    #[serde(default)]
    pub lease: Option<ResourceLease>,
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

/// Severity levels for local diagnostic telemetry events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSeverity {
    Info,
    Notice,
    Warning,
    Critical,
}

/// Category classification for local diagnostic telemetry events.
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

/// Allowlisted local diagnostic actions.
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

/// Complete local diagnostic snapshot sampled inside the guest VM.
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

/// Local directive envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDirective {
    pub directive_id: String,
    pub issued_at: DateTime<Utc>,
    pub action: DirectiveAction,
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

/// Structured sanitized telemetry event.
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

/// Formats a compact posture string capped to `<= 140` chars for `paired_agents.host_summary`.
pub fn format_ops_host_summary(snap: &HeartbeatPayload) -> String {
    let hv = match snap.identity.hypervisor {
        HypervisorKind::HyperV => "hyper_v",
        HypervisorKind::Kvm => "kvm",
        HypervisorKind::AppleVz => "apple_vz",
        HypervisorKind::Qemu => "qemu",
        HypervisorKind::Unknown => "unknown",
    };
    let os = match snap.identity.host_os {
        HostOsFamily::Windows => "windows",
        HostOsFamily::Linux => "linux",
        HostOsFamily::MacOs => "mac_os",
        HostOsFamily::Unknown => "unknown",
    };
    let sb = match snap.identity.secure_boot_enabled {
        Some(true) => "1",
        Some(false) => "0",
        None => "?",
    };
    let load = snap
        .system
        .load_avg_1m
        .map(|v| format!("{v:.2}"))
        .unwrap_or_else(|| "?".to_string());
    let mem_avail_gb = snap.system.mem_available_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let mem_total_gb = snap.system.mem_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let cf = snap
        .cloudflare
        .ha_connections
        .map(|n| format!("{n}ha"))
        .unwrap_or_else(|| service_short(snap.cloudflare.service_state).to_string());
    let agy = service_short(snap.antigravity.remote_control_daemon_state);
    let tpm = if snap.identity.tpm2_present { "1" } else { "0" };

    let full = format!(
        "{} ({hv}/{os}; U24.04; tpm2={tpm} sb={sb}; load={load} mem={mem_avail_gb:.1}/{mem_total_gb:.1}G cf={cf} agy={agy})",
        snap.identity.node_id
    );
    truncate_utf8_chars(&full, MAX_HOST_SUMMARY_CHARS)
}

fn service_short(s: ServiceHealth) -> &'static str {
    match s {
        ServiceHealth::Active => "active",
        ServiceHealth::Inactive => "inactive",
        ServiceHealth::Failed => "failed",
        ServiceHealth::NotInstalled => "absent",
        ServiceHealth::Unknown => "unknown",
    }
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_node_id_matches_ops_hub_agent_id_rules() {
        assert!(validate_node_id("dev-win-01").is_ok());
        assert!(validate_node_id("agy.win_2025").is_ok());
        assert!(validate_node_id("a1").is_ok());
        let max_len = "a".repeat(63);
        assert!(validate_node_id(&max_len).is_ok());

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
            validate_node_id("bad."),
            Err(ProtoError::InvalidNodeIdBoundary)
        );
        assert_eq!(
            validate_node_id("Dev-01"),
            Err(ProtoError::InvalidNodeIdBoundary)
        );
        assert_eq!(
            validate_node_id("bad..node"),
            Err(ProtoError::InvalidNodeIdSequence)
        );
        assert_eq!(
            validate_node_id("bad/path"),
            Err(ProtoError::InvalidNodeIdChar('/'))
        );
    }

    #[test]
    fn sanitize_attributes_redacts_keys_and_token_prefixes() {
        let mut attrs = BTreeMap::new();
        attrs.insert("tunnel_token".to_string(), "raw-secret".to_string());
        attrs.insert("CF_Access_Client_Secret".to_string(), "abc".to_string());
        attrs.insert("agent_key".to_string(), "raw".to_string());
        attrs.insert("pairing_code".to_string(), "raw".to_string());
        attrs.insert("password_hint".to_string(), "xyz".to_string());
        attrs.insert("opaque_jwt".to_string(), "eyJhbGciOiJIUzI1NiJ9".to_string());
        attrs.insert("cf_header".to_string(), "cf_123456".to_string());
        attrs.insert("api_ref".to_string(), "sk-abcdef".to_string());
        attrs.insert("pair_ref".to_string(), "thp_0123456789abcdef".to_string());
        attrs.insert("key_ref".to_string(), "thk_0123456789abcdef".to_string());
        attrs.insert(
            "bearer_note".to_string(),
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9".to_string(),
        );
        attrs.insert(
            "err_note".to_string(),
            "invalid token thk_secretvalue123".to_string(),
        );
        attrs.insert("safe_field".to_string(), "hyper_v".to_string());
        attrs.insert("safe_var".to_string(), "my_cf_setting".to_string());

        let count = sanitize_attributes(&mut attrs);
        assert_eq!(count, 12);
        for (k, v) in &attrs {
            if k == "safe_field" {
                assert_eq!(v, "hyper_v");
            } else if k == "safe_var" {
                assert_eq!(v, "my_cf_setting");
            } else {
                assert_eq!(v, REDACTED_VALUE, "key {k} should be redacted");
            }
        }
        assert_eq!(sanitize_attributes(&mut attrs), 0);

        assert_eq!(
            scrub_secret_tokens("rejected thk_abc123456789 and thp_9876543210"),
            "rejected [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            scrub_secret_tokens("normal text with my_cf_flag and status=ok"),
            "normal text with my_cf_flag and status=ok"
        );
    }

    #[test]
    fn ops_hub_enums_and_credentials_serialize_and_redact_properly() {
        assert_eq!(serde_json::to_string(&HarnessType::Agy).unwrap(), "\"agy\"");
        assert_eq!(
            serde_json::to_string(&HarnessType::AntigravitySdk).unwrap(),
            "\"antigravity-sdk\""
        );
        assert_eq!(
            serde_json::to_string(&ModelFamily::OpenWeights).unwrap(),
            "\"open-weights\""
        );
        assert_eq!(
            serde_json::to_string(&TaskReportStatus::ReviewNeeded).unwrap(),
            "\"review_needed\""
        );

        let creds = HarnessCredentials {
            agent_id: "titanhold-hv-01".to_string(),
            agent_key: "thk_supersecretvalue".to_string(),
            harness_type: HarnessType::Agy,
            model_family: ModelFamily::Google,
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("thk_supersecretvalue"));
        assert!(dbg.contains("[REDACTED]"));

        let pair_req = AgentPairRequest::new(
            "thp_secretpairingcode".to_string(),
            Some("host".to_string()),
            vec!["rust".to_string()],
        );
        assert!(!format!("{pair_req:?}").contains("thp_secretpairingcode"));
    }

    #[test]
    fn format_ops_host_summary_respects_140_char_cap() {
        let snap = HeartbeatPayload {
            schema_version: PROTOCOL_VERSION.to_string(),
            seq: 1,
            sent_at: Utc::now(),
            agent_version: "0.1.0-alpha.1".to_string(),
            identity: NodeIdentity {
                node_id: "a".repeat(63),
                hostname: "long-host".to_string(),
                environment: "dev".to_string(),
                hypervisor: HypervisorKind::HyperV,
                host_os: HostOsFamily::Windows,
                arch: "x86_64".to_string(),
                tpm2_present: true,
                secure_boot_enabled: Some(true),
            },
            system: SystemMetrics {
                uptime_secs: Some(3600),
                load_avg_1m: Some(1.23),
                load_avg_5m: Some(0.50),
                load_avg_15m: Some(0.25),
                mem_total_bytes: 16 * 1024 * 1024 * 1024,
                mem_available_bytes: 12 * 1024 * 1024 * 1024,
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
                remote_control_instance_name: Some("node".to_string()),
                sdk_venv_ready: true,
                git_sha256_capable: true,
                active_agy_processes: 1,
            },
            spool_depth: 0,
        };
        let summary = format_ops_host_summary(&snap);
        assert!(summary.chars().count() <= MAX_HOST_SUMMARY_CHARS);
        assert!(summary.starts_with(&"a".repeat(63)));
    }
}
