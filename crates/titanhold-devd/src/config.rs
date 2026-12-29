use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use titanhold_intel_proto::{
    validate_node_id, AccessTokenFile, HarnessCredentials, HarnessType, HostOsFamily, ModelFamily,
    ProtoError, DEFAULT_OPS_BASE_URL,
};
use url::Url;

const MIN_HEARTBEAT_INTERVAL_SECS: u64 = 15;
const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 3600;
const MIN_WATCHDOG_TTL_SECS: u64 = 900;
const MAX_WATCHDOG_TTL_SECS: u64 = 86_400;

/// Errors returned while loading or validating node configuration and credentials.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {source}")]
    ParseConfig {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error(transparent)]
    InvalidNodeId(#[from] ProtoError),
    #[error("invalid intel_base_url '{url}': {reason}")]
    InvalidIntelUrl { url: String, reason: String },
    #[error("invalid cloudflared_metrics_url '{url}': {reason}")]
    InvalidMetricsUrl { url: String, reason: String },
    #[error("invalid credentials file {path}: {reason}")]
    InvalidSecretsFile { path: PathBuf, reason: String },
    #[error("failed to save credentials file {path}: {reason}")]
    WriteCredentials { path: PathBuf, reason: String },
    #[error("missing required secret environment variable: {0}")]
    MissingSecret(&'static str),
    #[error("empty environment name")]
    EmptyEnvironment,
    #[error("invalid agy_user '{0}'; expected ^[a-z_][a-z0-9_-]{{0,31}}$")]
    InvalidAgyUser(String),
    #[error("max_spool_entries must be at least 1")]
    InvalidSpoolCapacity,
}

/// Non-secret node configuration loaded from `/etc/titanhold-dev/node.toml`.
///
/// `deny_unknown_fields` rejects accidental secret keys such as `tunnel_token`,
/// `agent_key`, or `cf_access_client_secret` placed inside the non-secret config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub node_id: String,
    pub environment: String,
    #[serde(default = "default_host_os")]
    pub host_os: HostOsFamily,
    #[serde(default = "default_intel_base_url")]
    pub intel_base_url: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_spool_dir")]
    pub spool_dir: PathBuf,
    #[serde(default = "default_max_spool_entries")]
    pub max_spool_entries: usize,
    #[serde(default = "default_workspace_path")]
    pub workspace_path: PathBuf,
    #[serde(default = "default_cloudflared_metrics_url")]
    pub cloudflared_metrics_url: String,
    #[serde(default = "default_ssh_ca_path")]
    pub ssh_ca_path: PathBuf,
    #[serde(default = "default_agy_user")]
    pub agy_user: String,
    #[serde(default = "default_agy_sdk_python")]
    pub agy_sdk_python: PathBuf,
    #[serde(default = "default_directives_enabled")]
    pub directives_enabled: bool,
    #[serde(default = "default_harness_type")]
    pub harness_type: HarnessType,
    #[serde(default = "default_model_family")]
    pub model_family: ModelFamily,
    #[serde(default = "default_capabilities")]
    pub capabilities: Vec<String>,
    #[serde(default = "default_access_token_json_path")]
    pub access_token_json_path: PathBuf,
    #[serde(default = "default_harness_key_path")]
    pub harness_key_path: PathBuf,
    #[serde(default)]
    pub watchdog_enabled: bool,
    #[serde(default = "default_watchdog_ttl_secs")]
    pub watchdog_ttl_secs: u64,
}

fn default_host_os() -> HostOsFamily {
    HostOsFamily::Unknown
}

fn default_intel_base_url() -> String {
    DEFAULT_OPS_BASE_URL.to_string()
}

fn default_heartbeat_interval_secs() -> u64 {
    60
}

fn default_request_timeout_secs() -> u64 {
    15
}

fn default_spool_dir() -> PathBuf {
    PathBuf::from("/var/lib/titanhold-dev/spool")
}

fn default_max_spool_entries() -> usize {
    256
}

fn default_workspace_path() -> PathBuf {
    PathBuf::from("/home/titanhold")
}

fn default_cloudflared_metrics_url() -> String {
    "http://127.0.0.1:20241/metrics".to_string()
}

fn default_ssh_ca_path() -> PathBuf {
    PathBuf::from("/etc/ssh/cloudflare_ssh_ca.pub")
}

fn default_agy_user() -> String {
    "titanhold".to_string()
}

fn default_agy_sdk_python() -> PathBuf {
    PathBuf::from("/opt/titanhold-dev/venv/bin/python")
}

fn default_directives_enabled() -> bool {
    true
}

fn default_harness_type() -> HarnessType {
    HarnessType::Agy
}

fn default_model_family() -> ModelFamily {
    ModelFamily::Google
}

fn default_capabilities() -> Vec<String> {
    [
        "cloudflare",
        "docs",
        "git",
        "linux",
        "node",
        "ops",
        "python",
        "research",
        "rust",
        "typescript",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_access_token_json_path() -> PathBuf {
    PathBuf::from("/home/titanhold/.config/titanhold/access-token-mcp.json")
}

fn default_harness_key_path() -> PathBuf {
    PathBuf::from("/home/titanhold/.config/titanhold/harness-key.json")
}

fn default_watchdog_ttl_secs() -> u64 {
    3600
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_id: "titanhold-dev-01".to_string(),
            environment: "dev".to_string(),
            host_os: default_host_os(),
            intel_base_url: default_intel_base_url(),
            allow_insecure_loopback: false,
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            request_timeout_secs: default_request_timeout_secs(),
            spool_dir: default_spool_dir(),
            max_spool_entries: default_max_spool_entries(),
            workspace_path: default_workspace_path(),
            cloudflared_metrics_url: default_cloudflared_metrics_url(),
            ssh_ca_path: default_ssh_ca_path(),
            agy_user: default_agy_user(),
            agy_sdk_python: default_agy_sdk_python(),
            directives_enabled: default_directives_enabled(),
            harness_type: default_harness_type(),
            model_family: default_model_family(),
            capabilities: default_capabilities(),
            access_token_json_path: default_access_token_json_path(),
            harness_key_path: default_harness_key_path(),
            watchdog_enabled: false,
            watchdog_ttl_secs: default_watchdog_ttl_secs(),
        }
    }
}

impl NodeConfig {
    /// Loads and validates a TOML configuration file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadConfig {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw, path)
    }

    /// Parses and validates a TOML configuration string.
    pub fn parse_toml(raw: &str, path: &Path) -> Result<Self, ConfigError> {
        let mut cfg: Self = toml::from_str(raw).map_err(|source| ConfigError::ParseConfig {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates identifiers, URL TLS policy, and clamps interval and TTL bounds.
    pub fn validate(&mut self) -> Result<(), ConfigError> {
        validate_node_id(&self.node_id)?;
        validate_agy_user(&self.agy_user)?;
        if self.environment.trim().is_empty() {
            return Err(ConfigError::EmptyEnvironment);
        }
        if self.max_spool_entries == 0 {
            return Err(ConfigError::InvalidSpoolCapacity);
        }

        self.heartbeat_interval_secs = self
            .heartbeat_interval_secs
            .clamp(MIN_HEARTBEAT_INTERVAL_SECS, MAX_HEARTBEAT_INTERVAL_SECS);
        self.watchdog_ttl_secs = self
            .watchdog_ttl_secs
            .clamp(MIN_WATCHDOG_TTL_SECS, MAX_WATCHDOG_TTL_SECS);
        if self.request_timeout_secs == 0 {
            self.request_timeout_secs = default_request_timeout_secs();
        }

        validate_intel_url(&self.intel_base_url, self.allow_insecure_loopback)?;
        validate_cloudflared_metrics_url(&self.cloudflared_metrics_url)?;
        Ok(())
    }

    /// Returns the normalized base URL without a trailing slash.
    pub fn normalized_intel_base_url(&self) -> &str {
        self.intel_base_url.trim_end_matches('/')
    }
}

/// Validates a POSIX username for `agy_user` (`^[a-z_][a-z0-9_-]{0,31}$`).
pub fn validate_agy_user(user: &str) -> Result<(), ConfigError> {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ConfigError::InvalidAgyUser(user.to_string()));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(ConfigError::InvalidAgyUser(user.to_string()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(ConfigError::InvalidAgyUser(user.to_string()));
    }
    Ok(())
}

/// Enforces HTTPS for `intel_base_url`, allowing HTTP only when explicitly enabled for loopback.
pub fn validate_intel_url(raw: &str, allow_insecure_loopback: bool) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw).map_err(|err| ConfigError::InvalidIntelUrl {
        url: raw.to_string(),
        reason: err.to_string(),
    })?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_loopback {
                return Err(ConfigError::InvalidIntelUrl {
                    url: raw.to_string(),
                    reason: "http:// is rejected unless allow_insecure_loopback = true".to_string(),
                });
            }
            let host = parsed.host_str().unwrap_or_default();
            if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                return Err(ConfigError::InvalidIntelUrl {
                    url: raw.to_string(),
                    reason: format!(
                        "insecure loopback override only allows 127.0.0.1, localhost, or [::1] (got '{host}')"
                    ),
                });
            }
        }
        other => {
            return Err(ConfigError::InvalidIntelUrl {
                url: raw.to_string(),
                reason: format!("unsupported URL scheme '{other}'"),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidIntelUrl {
            url: raw.to_string(),
            reason: "embedded URL credentials are forbidden".to_string(),
        });
    }

    Ok(())
}

/// Validates `cloudflared_metrics_url`, permitting HTTP exclusively on loopback hosts.
pub fn validate_cloudflared_metrics_url(raw: &str) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw).map_err(|err| ConfigError::InvalidMetricsUrl {
        url: raw.to_string(),
        reason: err.to_string(),
    })?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                return Err(ConfigError::InvalidMetricsUrl {
                    url: raw.to_string(),
                    reason: format!(
                        "http:// metrics endpoint must be loopback (127.0.0.1, localhost, or [::1]; got '{host}')"
                    ),
                });
            }
        }
        other => {
            return Err(ConfigError::InvalidMetricsUrl {
                url: raw.to_string(),
                reason: format!("unsupported URL scheme '{other}'"),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidMetricsUrl {
            url: raw.to_string(),
            reason: "embedded URL credentials are forbidden".to_string(),
        });
    }

    Ok(())
}

/// Checks that a secret file is neither group- nor world-accessible (`mode & 0o077 == 0`) on Unix.
pub fn check_restrictive_permissions(path: &Path) -> Result<(), ConfigError> {
    let metadata = fs::metadata(path).map_err(|err| ConfigError::InvalidSecretsFile {
        path: path.to_path_buf(),
        reason: format!("cannot stat file: {err}"),
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(ConfigError::InvalidSecretsFile {
                path: path.to_path_buf(),
                reason: format!(
                    "insecure permissions {mode:04o}; file must not be group- or world-accessible (expected 0600)"
                ),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;

    Ok(())
}

/// Runtime Cloudflare Access credentials loaded from `secrets.env`, `access-token-mcp.json`, or env.
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeSecrets {
    pub cf_access_client_id: String,
    pub cf_access_client_secret: String,
    pub hmac_key: Option<String>,
}

impl fmt::Debug for RuntimeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeSecrets")
            .field("cf_access_client_id", &"[REDACTED]")
            .field("cf_access_client_secret", &"[REDACTED]")
            .field("hmac_key", &self.hmac_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl RuntimeSecrets {
    /// Loads secrets in priority order: explicit `secrets_file`, `0600` `access_json_path`, then env.
    pub fn load(secrets_file: Option<&Path>, access_json_path: &Path) -> Result<Self, ConfigError> {
        if let Some(path) = secrets_file {
            return Self::from_file(path);
        }
        if access_json_path.exists() {
            return Self::from_access_json(access_json_path);
        }
        Self::from_env()
    }

    /// Loads secrets from the current process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let lookup = |key: &'static str| env::var(key).ok().filter(|v| !v.trim().is_empty());
        Self::from_lookup(lookup)
    }

    /// Loads Cloudflare Access Service Token credentials from `0600 access-token-mcp.json`.
    pub fn from_access_json(path: &Path) -> Result<Self, ConfigError> {
        check_restrictive_permissions(path)?;
        let contents = fs::read_to_string(path).map_err(|err| ConfigError::InvalidSecretsFile {
            path: path.to_path_buf(),
            reason: format!("cannot read file: {err}"),
        })?;
        let token_file: AccessTokenFile =
            serde_json::from_str(&contents).map_err(|err| ConfigError::InvalidSecretsFile {
                path: path.to_path_buf(),
                reason: format!("invalid JSON: {err}"),
            })?;
        if token_file.client_id.trim().is_empty() || token_file.client_secret.trim().is_empty() {
            return Err(ConfigError::InvalidSecretsFile {
                path: path.to_path_buf(),
                reason: "client_id and client_secret must be non-empty".to_string(),
            });
        }
        let hmac_key = env::var("TITANHOLD_INTEL_HMAC_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        Ok(Self {
            cf_access_client_id: token_file.client_id,
            cf_access_client_secret: token_file.client_secret,
            hmac_key,
        })
    }

    /// Loads secrets from an explicit dotenv-style file after verifying restrictive Unix permissions.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        check_restrictive_permissions(path)?;
        let contents = fs::read_to_string(path).map_err(|err| ConfigError::InvalidSecretsFile {
            path: path.to_path_buf(),
            reason: format!("cannot read file: {err}"),
        })?;

        let map = parse_env_lines(&contents);
        Self::from_lookup(|key| map.get(key).cloned().filter(|v| !v.trim().is_empty()))
    }

    fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&'static str) -> Option<String>,
    {
        let cf_access_client_id = lookup("CF_ACCESS_CLIENT_ID")
            .ok_or(ConfigError::MissingSecret("CF_ACCESS_CLIENT_ID"))?;
        let cf_access_client_secret = lookup("CF_ACCESS_CLIENT_SECRET")
            .ok_or(ConfigError::MissingSecret("CF_ACCESS_CLIENT_SECRET"))?;
        let hmac_key = lookup("TITANHOLD_INTEL_HMAC_KEY");

        Ok(Self {
            cf_access_client_id,
            cf_access_client_secret,
            hmac_key,
        })
    }
}

/// Loads paired harness credentials (`thk_*`) from a `0600` JSON file.
pub fn load_harness_credentials(path: &Path) -> Result<HarnessCredentials, ConfigError> {
    check_restrictive_permissions(path)?;
    let contents = fs::read_to_string(path).map_err(|err| ConfigError::InvalidSecretsFile {
        path: path.to_path_buf(),
        reason: format!("cannot read harness key file: {err}"),
    })?;
    let creds: HarnessCredentials =
        serde_json::from_str(&contents).map_err(|err| ConfigError::InvalidSecretsFile {
            path: path.to_path_buf(),
            reason: format!("invalid harness key JSON: {err}"),
        })?;
    validate_node_id(&creds.agent_id)?;
    if !creds.agent_key.starts_with("thk_") {
        return Err(ConfigError::InvalidSecretsFile {
            path: path.to_path_buf(),
            reason: "agent_key must start with 'thk_'".to_string(),
        });
    }
    Ok(creds)
}

/// Atomically writes paired harness credentials (`0700` parent directory, `0600` file).
pub fn save_harness_credentials_atomic(
    path: &Path,
    creds: &HarnessCredentials,
) -> Result<(), ConfigError> {
    let parent = path.parent().ok_or_else(|| ConfigError::WriteCredentials {
        path: path.to_path_buf(),
        reason: "path has no parent directory".to_string(),
    })?;
    fs::create_dir_all(parent).map_err(|err| ConfigError::WriteCredentials {
        path: parent.to_path_buf(),
        reason: err.to_string(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|err| {
            ConfigError::WriteCredentials {
                path: parent.to_path_buf(),
                reason: err.to_string(),
            }
        })?;
    }

    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static CRED_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = CRED_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = RandomState::new().hash_one((std::process::id(), nanos, seq));
    let tmp_name = format!(
        ".tmp-{}-{}-{rand:016x}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("harness-key"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let mut bytes =
        serde_json::to_vec_pretty(creds).map_err(|err| ConfigError::WriteCredentials {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
    bytes.push(b'\n');

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|err| ConfigError::WriteCredentials {
            path: tmp_path.clone(),
            reason: err.to_string(),
        })?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::WriteCredentials {
            path: tmp_path,
            reason: err.to_string(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::WriteCredentials {
                path: tmp_path,
                reason: err.to_string(),
            });
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::WriteCredentials {
            path: path.to_path_buf(),
            reason: err.to_string(),
        });
    }
    Ok(())
}

fn parse_env_lines(contents: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim();
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(val);
            map.insert(key, unquoted.to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use tempfile::{NamedTempFile, TempDir};

    #[test]
    fn rejects_non_loopback_http_and_unknown_secret_fields() {
        let insecure = r#"
node_id = "titanhold-hv-01"
environment = "dev"
intel_base_url = "http://ops.titanhold.ca"
"#;
        let err = NodeConfig::parse_toml(insecure, Path::new("node.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidIntelUrl { .. }));

        let with_secret = r#"
node_id = "titanhold-hv-01"
environment = "dev"
intel_base_url = "https://ops.titanhold.ca"
agent_key = "thk_oops"
"#;
        let err = NodeConfig::parse_toml(with_secret, Path::new("node.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::ParseConfig { .. }));
    }

    #[test]
    fn allows_http_only_for_explicit_loopback_and_clamps_watchdog_ttl() {
        let ok = r#"
node_id = "titanhold-hv-01"
environment = "test"
intel_base_url = "http://127.0.0.1:8787"
allow_insecure_loopback = true
heartbeat_interval_secs = 5
watchdog_enabled = true
watchdog_ttl_secs = 120
"#;
        let cfg = NodeConfig::parse_toml(ok, Path::new("node.toml")).unwrap();
        assert_eq!(cfg.heartbeat_interval_secs, MIN_HEARTBEAT_INTERVAL_SECS);
        assert_eq!(cfg.watchdog_ttl_secs, MIN_WATCHDOG_TTL_SECS);
    }

    #[test]
    fn validates_cloudflared_metrics_url_is_loopback_or_https() {
        assert!(validate_cloudflared_metrics_url("http://127.0.0.1:20241/metrics").is_ok());
        assert!(validate_cloudflared_metrics_url("http://localhost:20241/metrics").is_ok());
        assert!(validate_cloudflared_metrics_url("http://[::1]:20241/metrics").is_ok());
        assert!(validate_cloudflared_metrics_url("https://metrics.example.com/metrics").is_ok());

        for bad in [
            "http://example.com:20241/metrics",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:20241/metrics",
        ] {
            assert!(
                matches!(
                    validate_cloudflared_metrics_url(bad),
                    Err(ConfigError::InvalidMetricsUrl { .. })
                ),
                "expected InvalidMetricsUrl for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_agy_user_posix_rules() {
        assert!(validate_agy_user("titanhold").is_ok());
        assert!(validate_agy_user("_svc-1").is_ok());
        assert!(validate_agy_user("a").is_ok());
        assert!(validate_agy_user(&"a".repeat(32)).is_ok());

        for bad in [
            "",
            "../root",
            "titanhold/evil",
            "-flag",
            "Titanhold",
            "user@host",
            "user\"injected",
            "user\nline",
        ] {
            assert!(
                matches!(validate_agy_user(bad), Err(ConfigError::InvalidAgyUser(_))),
                "expected InvalidAgyUser for {bad:?}"
            );
        }
        assert!(matches!(
            validate_agy_user(&"a".repeat(33)),
            Err(ConfigError::InvalidAgyUser(_))
        ));

        let bad_toml = r#"
node_id = "titanhold-hv-01"
environment = "dev"
intel_base_url = "https://ops.titanhold.ca"
agy_user = "../root"
"#;
        assert!(matches!(
            NodeConfig::parse_toml(bad_toml, Path::new("node.toml")),
            Err(ConfigError::InvalidAgyUser(_))
        ));
    }

    #[test]
    fn secrets_debug_redacts_all_values() {
        let secrets = RuntimeSecrets {
            cf_access_client_id: "super-id".to_string(),
            cf_access_client_secret: "super-secret".to_string(),
            hmac_key: Some("super-hmac".to_string()),
        };
        let rendered = format!("{secrets:?}");
        assert!(!rendered.contains("super-id"));
        assert!(!rendered.contains("super-secret"));
        assert!(!rendered.contains("super-hmac"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[cfg(unix)]
    #[test]
    fn enforces_0600_on_secrets_access_json_and_harness_keys() {
        use std::os::unix::fs::PermissionsExt;

        let mut env_file = NamedTempFile::new().unwrap();
        writeln!(env_file, "CF_ACCESS_CLIENT_ID=id-1").unwrap();
        writeln!(env_file, "CF_ACCESS_CLIENT_SECRET=sec-1").unwrap();
        fs::set_permissions(env_file.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(RuntimeSecrets::from_file(env_file.path()).is_err());
        fs::set_permissions(env_file.path(), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            RuntimeSecrets::from_file(env_file.path())
                .unwrap()
                .cf_access_client_id,
            "id-1"
        );

        let mut json_file = NamedTempFile::new().unwrap();
        writeln!(
            json_file,
            "{{\"client_id\":\"cid.access\",\"client_secret\":\"csec\"}}"
        )
        .unwrap();
        fs::set_permissions(json_file.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(RuntimeSecrets::from_access_json(json_file.path()).is_err());
        fs::set_permissions(json_file.path(), fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = RuntimeSecrets::load(None, json_file.path()).unwrap();
        assert_eq!(loaded.cf_access_client_id, "cid.access");

        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("titanhold").join("harness-key.json");
        let creds = HarnessCredentials {
            agent_id: "titanhold-hv-01".to_string(),
            agent_key: "thk_testkey123456789".to_string(),
            harness_type: HarnessType::Agy,
            model_family: ModelFamily::Google,
        };
        save_harness_credentials_atomic(&key_path, &creds).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_harness_credentials(&key_path).unwrap(), creds);
    }
}
