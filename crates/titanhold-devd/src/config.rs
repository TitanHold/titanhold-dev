use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use titanhold_intel_proto::{validate_node_id, HostOsFamily, ProtoError};
use url::Url;

const MIN_HEARTBEAT_INTERVAL_SECS: u64 = 15;
const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 3600;

/// Errors returned while loading or validating node configuration and secrets.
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
    #[error("invalid secrets file {path}: {reason}")]
    InvalidSecretsFile { path: PathBuf, reason: String },
    #[error("missing required secret environment variable: {0}")]
    MissingSecret(&'static str),
    #[error("empty environment name")]
    EmptyEnvironment,
    #[error("max_spool_entries must be at least 1")]
    InvalidSpoolCapacity,
}

/// Non-secret node configuration loaded from `/etc/titanhold-dev/node.toml`.
///
/// `deny_unknown_fields` rejects accidental secret keys such as `tunnel_token`
/// or `cf_access_client_secret` placed inside the non-secret config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub node_id: String,
    pub environment: String,
    #[serde(default = "default_host_os")]
    pub host_os: HostOsFamily,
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
}

fn default_host_os() -> HostOsFamily {
    HostOsFamily::Unknown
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

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_id: "titanhold-dev-01".to_string(),
            environment: "dev".to_string(),
            host_os: default_host_os(),
            intel_base_url: "https://intel.titanhold.example".to_string(),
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

    /// Validates identifiers, URL TLS policy, and clamps interval bounds.
    pub fn validate(&mut self) -> Result<(), ConfigError> {
        validate_node_id(&self.node_id)?;
        if self.environment.trim().is_empty() {
            return Err(ConfigError::EmptyEnvironment);
        }
        if self.max_spool_entries == 0 {
            return Err(ConfigError::InvalidSpoolCapacity);
        }

        self.heartbeat_interval_secs = self
            .heartbeat_interval_secs
            .clamp(MIN_HEARTBEAT_INTERVAL_SECS, MAX_HEARTBEAT_INTERVAL_SECS);
        if self.request_timeout_secs == 0 {
            self.request_timeout_secs = default_request_timeout_secs();
        }

        validate_intel_url(&self.intel_base_url, self.allow_insecure_loopback)?;
        Ok(())
    }

    /// Returns the normalized base URL without a trailing slash.
    pub fn normalized_intel_base_url(&self) -> &str {
        self.intel_base_url.trim_end_matches('/')
    }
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

/// Runtime credentials loaded exclusively from process environment or a `0600` secrets file.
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
    /// Loads secrets from the current process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let lookup = |key: &'static str| env::var(key).ok().filter(|v| !v.trim().is_empty());
        Self::from_lookup(lookup)
    }

    /// Loads secrets from an explicit dotenv-style file after verifying restrictive Unix permissions.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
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
                        "insecure permissions {mode:04o}; secrets file must not be group- or world-accessible (expected 0600)"
                    ),
                });
            }
        }
        #[cfg(not(unix))]
        let _ = metadata;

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
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn rejects_non_loopback_http_and_unknown_secret_fields() {
        let insecure = r#"
node_id = "titanhold-hv-01"
environment = "dev"
intel_base_url = "http://intel.titanhold.example"
"#;
        let err = NodeConfig::parse_toml(insecure, Path::new("node.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidIntelUrl { .. }));

        let with_secret = r#"
node_id = "titanhold-hv-01"
environment = "dev"
intel_base_url = "https://intel.titanhold.example"
cf_access_client_secret = "oops"
"#;
        let err = NodeConfig::parse_toml(with_secret, Path::new("node.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::ParseConfig { .. }));
    }

    #[test]
    fn allows_http_only_for_explicit_loopback() {
        let ok = r#"
node_id = "titanhold-hv-01"
environment = "test"
intel_base_url = "http://127.0.0.1:8787"
allow_insecure_loopback = true
heartbeat_interval_secs = 5
"#;
        let cfg = NodeConfig::parse_toml(ok, Path::new("node.toml")).unwrap();
        assert_eq!(cfg.heartbeat_interval_secs, MIN_HEARTBEAT_INTERVAL_SECS);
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
    fn secrets_file_rejects_group_or_world_readable_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "CF_ACCESS_CLIENT_ID=id-1").unwrap();
        writeln!(file, "CF_ACCESS_CLIENT_SECRET=sec-1").unwrap();

        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o644)).unwrap();
        let err = RuntimeSecrets::from_file(file.path()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSecretsFile { .. }));

        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = RuntimeSecrets::from_file(file.path()).unwrap();
        assert_eq!(loaded.cf_access_client_id, "id-1");
        assert_eq!(loaded.cf_access_client_secret, "sec-1");
        assert_eq!(loaded.hmac_key, None);
    }
}
