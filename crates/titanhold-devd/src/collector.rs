use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use titanhold_intel_proto::{
    AntigravityStatus, CloudflareTunnelStatus, HeartbeatPayload, HypervisorKind, NodeIdentity,
    ServiceHealth, SystemMetrics, PROTOCOL_VERSION,
};
use tokio::process::Command;

use crate::config::NodeConfig;
use crate::AGENT_VERSION;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Result of a single readiness check in `titanhold-devd doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Aggregate local readiness report produced by `titanhold-devd doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub hypervisor: HypervisorKind,
    pub arch: String,
    pub tpm2_present: bool,
    pub secure_boot_enabled: Option<bool>,
    pub checks: Vec<DoctorCheck>,
    pub all_required_ok: bool,
}

/// Detects the underlying hypervisor from DMI vendor/product strings and `/proc/cpuinfo`.
pub fn detect_hypervisor_from_facts(
    sys_vendor: Option<&str>,
    product_name: Option<&str>,
    cpuinfo: Option<&str>,
) -> HypervisorKind {
    let vendor = sys_vendor.unwrap_or_default().to_ascii_lowercase();
    let product = product_name.unwrap_or_default().to_ascii_lowercase();
    let cpu = cpuinfo.unwrap_or_default().to_ascii_lowercase();
    let has_cpu_token = |token: &str| cpu.split_whitespace().any(|t| t == token);

    if (vendor.contains("microsoft") && product.contains("virtual machine"))
        || has_cpu_token("hyperv")
    {
        return HypervisorKind::HyperV;
    }

    if (vendor.contains("apple") && product.contains("virtualization"))
        || product.contains("apple virtualization")
    {
        return HypervisorKind::AppleVz;
    }

    if vendor.contains("kvm") || product.contains("kvm") {
        return HypervisorKind::Kvm;
    }

    if vendor.contains("qemu") || product.contains("qemu") {
        if has_cpu_token("kvm") {
            return HypervisorKind::Kvm;
        }
        return HypervisorKind::Qemu;
    }

    HypervisorKind::Unknown
}

/// Parses whole seconds from `/proc/uptime`.
pub fn parse_proc_uptime(raw: &str) -> Option<u64> {
    let first = raw.split_whitespace().next()?;
    let secs = first.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        let floored = secs.floor();
        if floored == 0.0 {
            return Some(0);
        }
        format!("{floored:.0}").parse::<u64>().ok()
    } else {
        None
    }
}

/// Parses 1-, 5-, and 15-minute load averages from `/proc/loadavg`.
pub fn parse_proc_loadavg(raw: &str) -> Option<(f64, f64, f64)> {
    let mut parts = raw.split_whitespace();
    let l1 = parts.next()?.parse::<f64>().ok()?;
    let l5 = parts.next()?.parse::<f64>().ok()?;
    let l15 = parts.next()?.parse::<f64>().ok()?;
    Some((l1, l5, l15))
}

/// Parses `MemTotal` and `MemAvailable` (in bytes) from `/proc/meminfo`.
pub fn parse_proc_meminfo(raw: &str) -> (u64, u64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(v) = rest.split_whitespace().next() {
                total_kb = v.parse::<u64>().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(v) = rest.split_whitespace().next() {
                avail_kb = v.parse::<u64>().unwrap_or(0);
            }
        }
    }

    (total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024))
}

/// Parses `df -Pk <path>` output into `(total_bytes, avail_bytes)` without unsafe FFI.
pub fn parse_df_k_output(raw: &str) -> Option<(u64, u64)> {
    let data_line = raw.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kb = cols[1].parse::<u64>().ok()?;
    let avail_kb = cols[3].parse::<u64>().ok()?;
    Some((total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024)))
}

/// Extracts `cloudflared_tunnel_ha_connections` from a Prometheus `/metrics` body.
pub fn parse_cloudflared_ha_connections(prometheus_body: &str) -> Option<u32> {
    for line in prometheus_body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("cloudflared_tunnel_ha_connections") {
            let value_str = if rest.starts_with('{') {
                let Some(after_labels) = rest.split_once('}').map(|(_, after)| after) else {
                    continue;
                };
                after_labels.trim()
            } else if rest.starts_with(char::is_whitespace) {
                rest.trim()
            } else {
                continue;
            };
            if let Ok(parsed) = value_str.parse::<f64>() {
                if parsed.is_finite() && parsed >= 0.0 {
                    let clamped = parsed.round().clamp(0.0, f64::from(u32::MAX));
                    if clamped == 0.0 {
                        return Some(0);
                    }
                    if let Ok(val) = format!("{clamped:.0}").parse::<u32>() {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

/// Parses a 5-byte Linux efivars `SecureBoot-*` payload (4-byte attributes + 1-byte boolean).
pub fn parse_efi_secure_boot_var(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 5 {
        return None;
    }
    match bytes[4] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Returns true if `git --version` output indicates Git 2.41 or newer (SHA-256 object format support).
pub fn parse_git_sha256_capable(version_output: &str) -> bool {
    let token = version_output
        .split_whitespace()
        .find(|part| part.chars().next().is_some_and(|c| c.is_ascii_digit()));
    let Some(ver) = token else {
        return false;
    };
    let mut nums = ver.split('.');
    let major = nums.next().and_then(|s| s.parse::<u32>().ok());
    let minor = nums.next().and_then(|s| {
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });
    match (major, minor) {
        (Some(maj), Some(min)) => maj > 2 || (maj == 2 && min >= 41),
        _ => false,
    }
}

/// Collects a full live heartbeat snapshot inside the guest VM.
pub async fn collect_snapshot(cfg: &NodeConfig, seq: u64, spool_depth: usize) -> HeartbeatPayload {
    let hypervisor = detect_hypervisor_live();
    let hostname = read_hostname().await;
    let tpm2_present = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let secure_boot_enabled = read_efi_secure_boot();

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|raw| parse_proc_uptime(&raw));
    let (load_avg_1m, load_avg_5m, load_avg_15m) = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|raw| parse_proc_loadavg(&raw))
        .map(|(a, b, c)| (Some(a), Some(b), Some(c)))
        .unwrap_or((None, None, None));
    let (mem_total_bytes, mem_available_bytes) = fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|raw| parse_proc_meminfo(&raw))
        .unwrap_or((0, 0));

    let (root_disk_total_bytes, root_disk_avail_bytes) = query_disk_usage(Path::new("/"))
        .await
        .map(|(t, a)| (Some(t), Some(a)))
        .unwrap_or((None, None));
    let workspace_disk_avail_bytes = if cfg.workspace_path.exists() {
        query_disk_usage(&cfg.workspace_path).await.map(|(_, a)| a)
    } else {
        None
    };

    let cf_service = probe_cloudflared_service().await;
    let (metrics_reachable, ha_connections) =
        probe_cloudflared_metrics(&cfg.cloudflared_metrics_url).await;
    let ssh_ca_configured = cfg.ssh_ca_path.is_file();

    let agy_fallback = find_agy_user_binary(&cfg.agy_user);
    let mut agy_version_raw = run_command_stdout("agy", &["--version"]).await;
    if agy_version_raw.is_none() {
        if let Some(fb) = agy_fallback.as_deref() {
            agy_version_raw = run_user_binary_stdout(&cfg.agy_user, fb, &["--version"]).await;
        }
    }
    let agy_version = agy_version_raw
        .map(|s| s.lines().next().unwrap_or_default().trim().to_string())
        .filter(|s| !s.is_empty());
    let agy_installed = agy_version.is_some() || agy_fallback.is_some();
    let remote_control_daemon_state = probe_agy_daemon_service(&cfg.agy_user).await;
    let remote_control_instance_name = read_agy_instance_name(&cfg.agy_user);
    let sdk_venv_ready = cfg.agy_sdk_python.is_file();
    let git_sha256_capable = run_command_stdout("git", &["--version"])
        .await
        .is_some_and(|out| parse_git_sha256_capable(&out));
    let active_agy_processes = run_command_stdout("pgrep", &["-fc", "(^|/)agy( |$)"])
        .await
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    HeartbeatPayload {
        schema_version: PROTOCOL_VERSION.to_string(),
        seq,
        sent_at: Utc::now(),
        agent_version: AGENT_VERSION.to_string(),
        identity: NodeIdentity {
            node_id: cfg.node_id.clone(),
            hostname,
            environment: cfg.environment.clone(),
            hypervisor,
            host_os: cfg.host_os,
            arch: std::env::consts::ARCH.to_string(),
            tpm2_present,
            secure_boot_enabled,
        },
        system: SystemMetrics {
            uptime_secs,
            load_avg_1m,
            load_avg_5m,
            load_avg_15m,
            mem_total_bytes,
            mem_available_bytes,
            root_disk_total_bytes,
            root_disk_avail_bytes,
            workspace_disk_avail_bytes,
        },
        cloudflare: CloudflareTunnelStatus {
            service_state: cf_service,
            metrics_reachable,
            ha_connections,
            ssh_ca_configured,
        },
        antigravity: AntigravityStatus {
            agy_installed,
            agy_version,
            remote_control_daemon_state,
            remote_control_instance_name,
            sdk_venv_ready,
            git_sha256_capable,
            active_agy_processes,
        },
        spool_depth,
    }
}

/// Evaluates whether global `git` identity (`user.name` and `user.email`) is configured.
pub fn evaluate_git_identity(name: Option<&str>, email: Option<&str>) -> DoctorCheck {
    let clean_name = name.map(str::trim).filter(|s| !s.is_empty());
    let clean_email = email.map(str::trim).filter(|s| !s.is_empty());
    match (clean_name, clean_email) {
        (Some(n), Some(e)) => DoctorCheck {
            name: "git_identity".to_string(),
            ok: true,
            detail: format!("{n} <{e}>"),
        },
        _ => DoctorCheck {
            name: "git_identity".to_string(),
            ok: false,
            detail: "incomplete (pass --git-name/--git-email to enroll-node.sh or run git config --global user.name / user.email)".to_string(),
        },
    }
}

/// Evaluates `cf` CLI auth readiness using live `cf auth whoami` status and optional `0600 cf.env`.
pub fn evaluate_cf_auth(whoami_ok: bool, cf_env_path: &Path) -> DoctorCheck {
    if whoami_ok {
        return DoctorCheck {
            name: "cf_auth".to_string(),
            ok: true,
            detail: "authenticated (cf auth whoami)".to_string(),
        };
    }
    if cf_env_path.is_file() {
        let perms_ok = crate::config::check_restrictive_permissions(cf_env_path).is_ok();
        return DoctorCheck {
            name: "cf_auth".to_string(),
            ok: perms_ok,
            detail: if perms_ok {
                format!(
                    "{} (present, 0600-safe; source before running cf)",
                    cf_env_path.display()
                )
            } else {
                format!(
                    "{} (INSECURE permissions; expected 0600)",
                    cf_env_path.display()
                )
            },
        };
    }
    DoctorCheck {
        name: "cf_auth".to_string(),
        ok: false,
        detail: "not authenticated (run: cf auth login --no-browser, or provide CLOUDFLARE_API_TOKEN to enroll-node.sh)".to_string(),
    }
}

/// Runs local readiness checks for hypervisor integration, tooling, and Antigravity runtime.
pub async fn run_doctor(cfg: Option<&NodeConfig>) -> DoctorReport {
    let hypervisor = detect_hypervisor_live();
    let tpm2_present = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let secure_boot_enabled = read_efi_secure_boot();

    let mut checks = Vec::new();

    let git_version = run_command_stdout("git", &["--version"]).await;
    checks.push(DoctorCheck {
        name: "git_sha256".to_string(),
        ok: git_version.as_deref().is_some_and(parse_git_sha256_capable),
        detail: git_version
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| "git not found".to_string()),
    });

    let agy_user = cfg.map(|c| c.agy_user.as_str()).unwrap_or("titanhold");
    let rustc_fallback = find_user_binary(agy_user, ".cargo/bin/rustc");
    let agy_fallback = find_agy_user_binary(agy_user);

    for (name, program, args, fallback) in [
        (
            "rustc",
            "rustc",
            vec!["--version"],
            rustc_fallback.as_deref(),
        ),
        ("python3", "python3", vec!["--version"], None),
        ("node", "node", vec!["--version"], None),
        ("cf_cli", "cf", vec!["--version"], None),
        ("cloudflared", "cloudflared", vec!["--version"], None),
        ("agy_cli", "agy", vec!["--version"], agy_fallback.as_deref()),
    ] {
        let mut out = run_command_stdout(program, &args).await;
        if out.is_none() {
            if let Some(fb) = fallback {
                out = run_user_binary_stdout(agy_user, fb, &args).await;
            }
        }
        checks.push(DoctorCheck {
            name: name.to_string(),
            ok: out.is_some(),
            detail: out
                .map(|s| s.lines().next().unwrap_or_default().trim().to_string())
                .unwrap_or_else(|| format!("{program} not installed on PATH")),
        });
    }

    let git_name = run_command_stdout("git", &["config", "--global", "user.name"]).await;
    let git_email = run_command_stdout("git", &["config", "--global", "user.email"]).await;
    checks.push(evaluate_git_identity(
        git_name.as_deref(),
        git_email.as_deref(),
    ));

    let gh_auth_ok = run_command_stdout("gh", &["auth", "status"])
        .await
        .is_some();
    checks.push(DoctorCheck {
        name: "gh_auth".to_string(),
        ok: gh_auth_ok,
        detail: if gh_auth_ok {
            "authenticated (gh auth status)".to_string()
        } else {
            "not authenticated (run: gh auth login --git-protocol https && gh auth setup-git)"
                .to_string()
        },
    });

    let cf_whoami_ok = run_command_stdout("cf", &["auth", "whoami"])
        .await
        .is_some_and(|s| !s.trim().is_empty());
    let cf_env_path = cfg
        .and_then(|c| c.harness_key_path.parent().map(|p| p.join("cf.env")))
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/home/titanhold".to_string());
            PathBuf::from(home).join(".config/titanhold/cf.env")
        });
    checks.push(evaluate_cf_auth(cf_whoami_ok, &cf_env_path));

    if let Some(c) = cfg {
        checks.push(DoctorCheck {
            name: "ssh_ca".to_string(),
            ok: c.ssh_ca_path.is_file(),
            detail: format!(
                "{} (present={})",
                c.ssh_ca_path.display(),
                c.ssh_ca_path.is_file()
            ),
        });
        checks.push(DoctorCheck {
            name: "sdk_venv".to_string(),
            ok: c.agy_sdk_python.is_file(),
            detail: format!(
                "{} (present={})",
                c.agy_sdk_python.display(),
                c.agy_sdk_python.is_file()
            ),
        });
        for (name, path) in [
            ("access_token_json", &c.access_token_json_path),
            ("harness_key_json", &c.harness_key_path),
        ] {
            let exists = path.is_file();
            let perms_ok = exists && crate::config::check_restrictive_permissions(path).is_ok();
            checks.push(DoctorCheck {
                name: name.to_string(),
                ok: perms_ok,
                detail: if !exists {
                    format!("{} (absent)", path.display())
                } else if perms_ok {
                    format!("{} (present, 0600-safe)", path.display())
                } else {
                    format!("{} (INSECURE permissions; expected 0600)", path.display())
                },
            });
        }
    }

    let required_names = ["git_sha256", "rustc", "python3", "node"];
    let all_required_ok = checks
        .iter()
        .filter(|chk| required_names.contains(&chk.name.as_str()))
        .all(|chk| chk.ok);

    DoctorReport {
        hypervisor,
        arch: std::env::consts::ARCH.to_string(),
        tpm2_present,
        secure_boot_enabled,
        checks,
        all_required_ok,
    }
}

fn detect_hypervisor_live() -> HypervisorKind {
    let sys_vendor = fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok();
    let product_name = fs::read_to_string("/sys/class/dmi/id/product_name").ok();
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").ok();
    detect_hypervisor_from_facts(
        sys_vendor.as_deref(),
        product_name.as_deref(),
        cpuinfo.as_deref(),
    )
}

fn read_efi_secure_boot() -> Option<bool> {
    let dir = fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    for entry in dir.flatten() {
        let name = entry.file_name();
        if let Some(text) = name.to_str() {
            if text.starts_with("SecureBoot-") {
                let bytes = fs::read(entry.path()).ok()?;
                return parse_efi_secure_boot_var(&bytes);
            }
        }
    }
    None
}

async fn read_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    run_command_stdout("hostname", &[])
        .await
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn query_disk_usage(path: &Path) -> Option<(u64, u64)> {
    let path_str = path.to_str()?;
    let raw = run_command_stdout("df", &["-Pk", path_str]).await?;
    parse_df_k_output(&raw)
}

async fn probe_cloudflared_service() -> ServiceHealth {
    let primary = probe_systemd_unit("titanhold-cloudflared.service", false, None).await;
    if primary != ServiceHealth::NotInstalled && primary != ServiceHealth::Unknown {
        return primary;
    }
    probe_systemd_unit("cloudflared.service", false, None).await
}

async fn probe_agy_daemon_service(agy_user: &str) -> ServiceHealth {
    probe_systemd_unit("antigravity-cli-daemon.service", true, Some(agy_user)).await
}

async fn probe_systemd_unit(unit: &str, user_scope: bool, user: Option<&str>) -> ServiceHealth {
    let mut cmd = Command::new("systemctl");
    if user_scope {
        cmd.arg("--user");
        if let Some(u) = user {
            if crate::config::validate_agy_user(u).is_err() {
                return ServiceHealth::Unknown;
            }
            cmd.arg(format!("--machine={u}@.host"));
        }
    }
    cmd.args(["is-active", unit]);

    let Ok(Ok(output)) = tokio::time::timeout(PROBE_TIMEOUT, cmd.output()).await else {
        return ServiceHealth::Unknown;
    };

    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    match state.as_str() {
        "active" => ServiceHealth::Active,
        "inactive" | "deactivating" => ServiceHealth::Inactive,
        "failed" => ServiceHealth::Failed,
        "" => ServiceHealth::Unknown,
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("could not be found") {
                ServiceHealth::NotInstalled
            } else {
                ServiceHealth::Unknown
            }
        }
    }
}

/// Probes the configured `cloudflared` Prometheus `/metrics` endpoint using the hardened TLS 1.3 client.
pub async fn probe_cloudflared_metrics(metrics_url: &str) -> (bool, Option<u32>) {
    let Ok(tls_config) = crate::tls::build_hardened_tls_config() else {
        return (false, None);
    };
    probe_cloudflared_metrics_with_tls(metrics_url, tls_config).await
}

/// Probes a `cloudflared` Prometheus `/metrics` endpoint with an explicit `rustls::ClientConfig`.
pub async fn probe_cloudflared_metrics_with_tls(
    metrics_url: &str,
    tls_config: rustls::ClientConfig,
) -> (bool, Option<u32>) {
    let Ok(client) = Client::builder()
        .use_preconfigured_tls(tls_config)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PROBE_TIMEOUT)
        .build()
    else {
        return (false, None);
    };

    let mut resp = match client.get(metrics_url).send().await {
        Ok(r) => r,
        Err(_) => return (false, None),
    };
    if !resp.status().is_success() {
        return (false, None);
    }

    const MAX_METRICS_BYTES: usize = 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|len| usize::try_from(len).map_or(true, |n| n > MAX_METRICS_BYTES))
    {
        return (false, None);
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > MAX_METRICS_BYTES {
            return (false, None);
        }
        buf.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&buf);
    (true, parse_cloudflared_ha_connections(&body))
}

fn find_user_binary(agy_user: &str, rel_path: &str) -> Option<PathBuf> {
    crate::config::validate_agy_user(agy_user).ok()?;
    let mut candidates = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(rel_path));
    }
    candidates.push(PathBuf::from(format!("/home/{agy_user}/{rel_path}")));
    candidates.into_iter().find(|p| p.is_file())
}

fn find_agy_user_binary(agy_user: &str) -> Option<PathBuf> {
    let system_bin = PathBuf::from("/usr/local/bin/agy");
    if system_bin.is_file() {
        return Some(system_bin);
    }
    find_user_binary(agy_user, ".local/bin/agy")
}

fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    return rest.split_whitespace().next() == Some("0");
                }
            }
        }
    }
    false
}

/// Executes a binary safely without running user-writable home binaries as `root`.
///
/// When running as root on Unix and `bin` resides outside root-owned system locations
/// (such as `/home/<agy_user>/...`), drops privileges via `runuser -u <agy_user> --`.
async fn run_user_binary_stdout(agy_user: &str, bin: &Path, args: &[&str]) -> Option<String> {
    let bin_str = bin.to_str()?;
    let is_system_path = bin.starts_with("/usr/") || bin.starts_with("/bin/");
    if !is_system_path && is_running_as_root() {
        crate::config::validate_agy_user(agy_user).ok()?;
        let mut cmd = Command::new("runuser");
        cmd.args(["-u", agy_user, "--", bin_str]);
        cmd.args(args);
        let output = tokio::time::timeout(PROBE_TIMEOUT, cmd.output())
            .await
            .ok()?
            .ok()?;
        if !output.status.success() {
            return None;
        }
        return Some(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    run_command_stdout(bin_str, args).await
}

fn read_agy_instance_name(agy_user: &str) -> Option<String> {
    crate::config::validate_agy_user(agy_user).ok()?;
    let config_path = PathBuf::from(format!("/home/{agy_user}/.gemini/config/config.json"));
    let raw = fs::read_to_string(config_path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    json.get("cliRemoteControlHostname")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

pub(crate) async fn run_command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    let output = tokio::time::timeout(PROBE_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_hypervisors() {
        assert_eq!(
            detect_hypervisor_from_facts(
                Some("Microsoft Corporation"),
                Some("Virtual Machine"),
                None,
            ),
            HypervisorKind::HyperV
        );
        assert_eq!(
            detect_hypervisor_from_facts(None, None, Some("flags : fpu hypervisor hyperv")),
            HypervisorKind::HyperV
        );
        assert_eq!(
            detect_hypervisor_from_facts(
                Some("Apple Inc."),
                Some("Apple Virtualization Generic Platform"),
                None,
            ),
            HypervisorKind::AppleVz
        );
        assert_eq!(
            detect_hypervisor_from_facts(Some("QEMU"), Some("Standard PC"), Some("flags: kvm")),
            HypervisorKind::Kvm
        );
        assert_eq!(
            detect_hypervisor_from_facts(Some("QEMU"), Some("Standard PC"), None),
            HypervisorKind::Qemu
        );
        assert_eq!(
            detect_hypervisor_from_facts(Some("Dell Inc."), Some("Precision"), None),
            HypervisorKind::Unknown
        );
        assert_eq!(
            detect_hypervisor_from_facts(
                Some("Cloud Hypervisor"),
                Some("cloud-hypervisor"),
                Some("flags : fpu hypervisor"),
            ),
            HypervisorKind::Unknown
        );
    }

    #[test]
    fn parses_proc_and_df_metrics() {
        assert_eq!(parse_proc_uptime("12345.67 45678.90\n"), Some(12345));
        assert_eq!(parse_proc_uptime("0.9 0.0\n"), Some(0));
        assert_eq!(parse_proc_uptime("-0.0 0.0\n"), Some(0));
        assert_eq!(parse_proc_uptime("-1.5 0.0\n"), None);
        assert_eq!(parse_proc_uptime("NaN 0.0\n"), None);
        assert_eq!(parse_proc_uptime("1e30 0.0\n"), None);
        assert_eq!(
            parse_proc_loadavg("0.15 0.25 0.35 1/240 999\n"),
            Some((0.15, 0.25, 0.35))
        );
        let meminfo =
            "MemTotal:       8192000 kB\nMemFree:        100000 kB\nMemAvailable:   6144000 kB\n";
        assert_eq!(
            parse_proc_meminfo(meminfo),
            (8_192_000 * 1024, 6_144_000 * 1024)
        );
        let df_out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 67108864 16777216 50331648 25% /\n";
        assert_eq!(
            parse_df_k_output(df_out),
            Some((67_108_864 * 1024, 50_331_648 * 1024))
        );
    }

    #[test]
    fn parses_cloudflared_metrics_efi_and_git_version() {
        let prom = "# HELP cloudflared_tunnel_ha_connections Number of active HA connections\ncloudflared_tunnel_ha_connections 4\n";
        assert_eq!(parse_cloudflared_ha_connections(prom), Some(4));

        let labeled = "cloudflared_tunnel_ha_connections{region=\"yyz\"} 2\n";
        assert_eq!(parse_cloudflared_ha_connections(labeled), Some(2));

        let prefix_collision =
            "cloudflared_tunnel_ha_connections_failed{reason=\"x\"} 99\ncloudflared_tunnel_ha_connections 3\n";
        assert_eq!(parse_cloudflared_ha_connections(prefix_collision), Some(3));
        assert_eq!(
            parse_cloudflared_ha_connections(
                "cloudflared_tunnel_ha_connections_failed{reason=\"x\"} 99\n"
            ),
            None
        );
        assert_eq!(
            parse_cloudflared_ha_connections("cloudflared_tunnel_ha_connections 0\n"),
            Some(0)
        );
        assert_eq!(
            parse_cloudflared_ha_connections("cloudflared_tunnel_ha_connections -0.0\n"),
            Some(0)
        );
        assert_eq!(
            parse_cloudflared_ha_connections("cloudflared_tunnel_ha_connections 99999999999\n"),
            Some(u32::MAX)
        );
        assert_eq!(
            parse_cloudflared_ha_connections("cloudflared_tunnel_ha_connections -1\n"),
            None
        );

        assert_eq!(parse_efi_secure_boot_var(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(parse_efi_secure_boot_var(&[6, 0, 0, 0, 0]), Some(false));
        assert_eq!(parse_efi_secure_boot_var(&[6, 0, 0]), None);

        assert!(parse_git_sha256_capable("git version 2.41.0"));
        assert!(parse_git_sha256_capable("git version 2.56.1"));
        assert!(parse_git_sha256_capable("git version 3.0.0"));
        assert!(!parse_git_sha256_capable("git version 2.40.9"));
        assert!(!parse_git_sha256_capable("git version 1.9.5"));
    }

    #[test]
    fn evaluates_git_identity_and_cf_auth_readiness() {
        let ok = evaluate_git_identity(Some("Dev User\n"), Some("dev@example.com\n"));
        assert!(ok.ok);
        assert_eq!(ok.detail, "Dev User <dev@example.com>");

        let missing = evaluate_git_identity(Some("Dev User"), Some("   "));
        assert!(!missing.ok);

        let missing_cf = Path::new("/nonexistent/titanhold/cf.env");
        assert!(evaluate_cf_auth(true, missing_cf).ok);
        assert!(!evaluate_cf_auth(false, missing_cf).ok);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cf_file = tempfile::NamedTempFile::new().unwrap();
            fs::write(cf_file.path(), "CLOUDFLARE_API_TOKEN=redacted\n").unwrap();
            fs::set_permissions(cf_file.path(), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!evaluate_cf_auth(false, cf_file.path()).ok);
            fs::set_permissions(cf_file.path(), fs::Permissions::from_mode(0o600)).unwrap();
            assert!(evaluate_cf_auth(false, cf_file.path()).ok);
        }
    }
}
