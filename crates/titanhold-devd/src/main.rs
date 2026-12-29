#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use titanhold_devd::client::IntelClient;
use titanhold_devd::collector::{collect_snapshot, run_doctor};
use titanhold_devd::config::{
    load_harness_credentials, save_harness_credentials_atomic, NodeConfig, RuntimeSecrets,
};
use titanhold_devd::mcp_stdio::run_mcp_stdio_loop;
use titanhold_devd::spool::{DiskSpool, SpoolEnvelope, SpooledHeartbeat};
use titanhold_intel_proto::{
    format_ops_host_summary, AgentHeartbeatRequest, AgentPairRequest, AgentStatus,
    ClaimNextTaskRequest, HarnessCredentials, ReportTaskProgressRequest, TaskReportStatus,
    WatchdogAcquireRequest, WatchdogHeartbeatRequest, WatchdogReleaseRequest,
};

#[derive(Debug, Parser)]
#[command(
    name = "titanhold-devd",
    version,
    about = "TitanHold-Dev in-VM telemetry, pairing, task, and MCP bridge daemon for ops.titanhold.ca"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the continuous ops.titanhold.ca heartbeat, spool-flush, and optional watchdog lease loop.
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
    },
    /// Collect a snapshot and either print it or send an agent_heartbeat to ops.titanhold.ca.
    Oneshot {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        #[arg(long)]
        stdout_only: bool,
    },
    /// Redeem a 15-minute single-use thp_* pairing code and save 0600 harness-key.json.
    Pair {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        #[arg(long)]
        code: Option<String>,
    },
    /// Claim or peek tasks, or report progress, on ops.titanhold.ca.
    Task {
        #[command(subcommand)]
        action: TaskCommands,
    },
    /// Run the zero-secret Stdio MCP bridge proxying to POST https://ops.titanhold.ca/mcp.
    McpStdio {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
    },
    /// Run local readiness checks for hypervisor, tooling, credentials, and Antigravity runtime.
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Parse and validate a node configuration TOML file without starting the daemon.
    ValidateConfig {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum TaskCommands {
    /// Atomically claim (or peek) the highest-priority eligible task.
    Next {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        #[arg(long)]
        peek: bool,
        #[arg(long)]
        no_idle_patrol: bool,
    },
    /// Report progress, completion, blocker, or release for an active task.
    Report {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        #[arg(long)]
        task_id: String,
        #[arg(long, value_enum)]
        status: CliTaskStatus,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        progress_pct: Option<u8>,
        #[arg(long)]
        commit_sha64: Option<String>,
        #[arg(long)]
        pr_url: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTaskStatus {
    InProgress,
    Done,
    Blocked,
    ReviewNeeded,
    Released,
    Failed,
}

impl From<CliTaskStatus> for TaskReportStatus {
    fn from(value: CliTaskStatus) -> Self {
        match value {
            CliTaskStatus::InProgress => TaskReportStatus::InProgress,
            CliTaskStatus::Done => TaskReportStatus::Done,
            CliTaskStatus::Blocked => TaskReportStatus::Blocked,
            CliTaskStatus::ReviewNeeded => TaskReportStatus::ReviewNeeded,
            CliTaskStatus::Released => TaskReportStatus::Released,
            CliTaskStatus::Failed => TaskReportStatus::Failed,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let line = serde_json::json!({
                "level": "error",
                "component": "titanhold-devd",
                "message": err,
            });
            eprintln!("{line}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::ValidateConfig { config } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let line = serde_json::json!({
                "level": "info",
                "event": "config_valid",
                "node_id": cfg.node_id,
                "environment": cfg.environment,
                "intel_base_url": cfg.normalized_intel_base_url(),
                "harness_type": cfg.harness_type,
                "model_family": cfg.model_family,
                "heartbeat_interval_secs": cfg.heartbeat_interval_secs,
                "watchdog_enabled": cfg.watchdog_enabled,
            });
            println!("{line}");
            Ok(())
        }
        Commands::Doctor { config, json } => {
            let cfg = match config {
                Some(path) => Some(NodeConfig::load_from_path(&path).map_err(|e| e.to_string())?),
                None => None,
            };
            let report = run_doctor(cfg.as_ref()).await;
            if json {
                let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!(
                    "TitanHold-Dev Doctor | hypervisor={:?} arch={} tpm2={} secure_boot={:?}",
                    report.hypervisor, report.arch, report.tpm2_present, report.secure_boot_enabled
                );
                for check in &report.checks {
                    let marker = if check.ok { "OK" } else { "MISSING" };
                    println!("  [{marker}] {}: {}", check.name, check.detail);
                }
            }
            Ok(())
        }
        Commands::Oneshot {
            config,
            secrets_file,
            stdout_only,
        } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let spool_depth = DiskSpool::open(cfg.spool_dir.clone(), cfg.max_spool_entries)
                .map(|s| s.depth())
                .unwrap_or(0);
            let snapshot = collect_snapshot(&cfg, 1, spool_depth).await;
            let host_summary = format_ops_host_summary(&snapshot);
            if stdout_only {
                let out = serde_json::json!({
                    "snapshot": snapshot,
                    "host_summary": host_summary,
                });
                let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
                println!("{text}");
                return Ok(());
            }

            let secrets =
                RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                    .map_err(|e| e.to_string())?;
            let creds =
                load_harness_credentials(&cfg.harness_key_path).map_err(|e| e.to_string())?;
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            let req = AgentHeartbeatRequest::new(
                creds.agent_id,
                creds.agent_key,
                Some(AgentStatus::Online),
                None,
                Some(host_summary),
                None,
            );
            let resp = client
                .send_agent_heartbeat(&req)
                .await
                .map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        Commands::Pair {
            config,
            secrets_file,
            code,
        } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let secrets =
                RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                    .map_err(|e| e.to_string())?;
            let pairing_code = match code {
                Some(c) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "level": "warn",
                            "component": "titanhold-devd",
                            "event": "pairing_code_argv_deprecated",
                            "message": "prefer passing thp_* pairing code via stdin prompt instead of --code argv",
                        })
                    );
                    c.trim().to_string()
                }
                None => read_pairing_code_from_stdin()?,
            };
            if !pairing_code.starts_with("thp_") {
                return Err("pairing code must start with 'thp_'".to_string());
            }
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            let snapshot = collect_snapshot(&cfg, 1, 0).await;
            let host_summary = format_ops_host_summary(&snapshot);
            let req =
                AgentPairRequest::new(pairing_code, Some(host_summary), cfg.capabilities.clone());
            let resp = client.pair_agent(&req).await.map_err(|e| e.to_string())?;
            let creds = HarnessCredentials {
                agent_id: resp.paired.agent_id.clone(),
                agent_key: resp.paired.agent_key.clone(),
                harness_type: resp.paired.harness_type,
                model_family: resp.paired.model_family,
            };
            save_harness_credentials_atomic(&cfg.harness_key_path, &creds)
                .map_err(|e| e.to_string())?;

            let line = serde_json::json!({
                "ok": resp.ok,
                "agentId": resp.paired.agent_id,
                "keyPrefix": resp.paired.key_prefix,
                "harnessType": resp.paired.harness_type,
                "modelFamily": resp.paired.model_family,
                "savedKeyPath": cfg.harness_key_path.display().to_string(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&line).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Task { action } => match action {
            TaskCommands::Next {
                config,
                secrets_file,
                peek,
                no_idle_patrol,
            } => {
                let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
                let secrets =
                    RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                        .map_err(|e| e.to_string())?;
                let creds =
                    load_harness_credentials(&cfg.harness_key_path).map_err(|e| e.to_string())?;
                let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
                let mut req = ClaimNextTaskRequest::new(creds.agent_id, creds.agent_key, !peek);
                if no_idle_patrol {
                    req.allow_idle_patrol = Some(false);
                }
                let resp = client
                    .claim_next_task(&req)
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            TaskCommands::Report {
                config,
                secrets_file,
                task_id,
                status,
                summary,
                progress_pct,
                commit_sha64,
                pr_url,
            } => {
                let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
                let secrets =
                    RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                        .map_err(|e| e.to_string())?;
                let creds =
                    load_harness_credentials(&cfg.harness_key_path).map_err(|e| e.to_string())?;
                let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
                let req = ReportTaskProgressRequest::new(
                    task_id,
                    creds.agent_id,
                    creds.agent_key,
                    status.into(),
                    progress_pct,
                    summary,
                    commit_sha64,
                    pr_url,
                    vec![],
                );
                let resp = client
                    .report_task_progress(&req)
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                Ok(())
            }
        },
        Commands::McpStdio {
            config,
            secrets_file,
        } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let secrets =
                RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                    .map_err(|e| e.to_string())?;
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            run_mcp_stdio_loop(&client, &cfg).await
        }
        Commands::Run {
            config,
            secrets_file,
        } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let secrets =
                RuntimeSecrets::load(secrets_file.as_deref(), &cfg.access_token_json_path)
                    .map_err(|e| e.to_string())?;
            let creds =
                load_harness_credentials(&cfg.harness_key_path).map_err(|e| e.to_string())?;
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            let spool = DiskSpool::open(cfg.spool_dir.clone(), cfg.max_spool_entries)
                .map_err(|e| e.to_string())?;

            run_loop(&cfg, &creds, &client, &spool).await;
            Ok(())
        }
    }
}

fn read_pairing_code_from_stdin() -> Result<String, String> {
    eprint!("Enter pairing code (thp_...): ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read pairing code from stdin: {e}"))?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("pairing code cannot be empty".to_string());
    }
    Ok(trimmed)
}

async fn run_loop(
    cfg: &NodeConfig,
    creds: &HarnessCredentials,
    client: &IntelClient,
    spool: &DiskSpool,
) {
    let mut seq = 0u64;
    let lease_id = format!("lease:titanhold-dev:{}", cfg.node_id);
    let ttl_ms = cfg.watchdog_ttl_secs.saturating_mul(1000);
    let mut lease_acquired = false;

    if cfg.watchdog_enabled {
        let req = WatchdogAcquireRequest {
            lease_id: Some(lease_id.clone()),
            vm_name: cfg.node_id.clone(),
            project_id: cfg.environment.clone(),
            zone: format!("{:?}", cfg.host_os).to_ascii_lowercase(),
            owner: creds.agent_id.clone(),
            ttl_ms,
        };
        match client.acquire_watchdog_lease(&req).await {
            Ok(resp) if resp.ok => {
                lease_acquired = true;
                log_json(
                    "info",
                    "watchdog_lease_acquired",
                    serde_json::json!({ "lease_id": lease_id }),
                );
            }
            Ok(_) | Err(_) => {
                log_json(
                    "warn",
                    "watchdog_lease_acquire_failed",
                    serde_json::json!({ "lease_id": lease_id }),
                );
            }
        }
    }

    loop {
        flush_spool(creds, client, spool).await;

        seq = seq.saturating_add(1);
        let snapshot = collect_snapshot(cfg, seq, spool.depth()).await;
        let host_summary = format_ops_host_summary(&snapshot);
        let req = AgentHeartbeatRequest::new(
            creds.agent_id.clone(),
            creds.agent_key.clone(),
            Some(AgentStatus::Online),
            None,
            Some(host_summary.clone()),
            None,
        );

        match client.send_agent_heartbeat(&req).await {
            Ok(resp) => {
                log_json(
                    "info",
                    "heartbeat_ack",
                    serde_json::json!({
                        "seq": seq,
                        "agent_id": resp.heartbeat.agent_id,
                        "status": resp.heartbeat.status,
                    }),
                );
            }
            Err(err) => {
                log_json(
                    "warn",
                    "heartbeat_spooled",
                    serde_json::json!({ "seq": seq, "error": err.to_string() }),
                );
                let _ = spool.enqueue(&SpoolEnvelope::Heartbeat(SpooledHeartbeat {
                    status: Some(AgentStatus::Online),
                    quota_pct: None,
                    host_summary,
                    current_task_id: None,
                    captured_at: Utc::now(),
                }));
            }
        }

        if cfg.watchdog_enabled {
            if lease_acquired {
                let hb = WatchdogHeartbeatRequest {
                    lease_id: lease_id.clone(),
                    ttl_ms,
                };
                if client.heartbeat_watchdog_lease(&hb).await.is_err() {
                    lease_acquired = false;
                }
            } else {
                let acq = WatchdogAcquireRequest {
                    lease_id: Some(lease_id.clone()),
                    vm_name: cfg.node_id.clone(),
                    project_id: cfg.environment.clone(),
                    zone: format!("{:?}", cfg.host_os).to_ascii_lowercase(),
                    owner: creds.agent_id.clone(),
                    ttl_ms,
                };
                if matches!(client.acquire_watchdog_lease(&acq).await, Ok(r) if r.ok) {
                    lease_acquired = true;
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(cfg.heartbeat_interval_secs)) => {}
            _ = shutdown_signal() => {
                if lease_acquired {
                    let _ = client.release_watchdog_lease(&WatchdogReleaseRequest {
                        lease_id: lease_id.clone(),
                    }).await;
                    log_json(
                        "info",
                        "watchdog_lease_released",
                        serde_json::json!({ "lease_id": lease_id }),
                    );
                }
                log_json("info", "shutdown", serde_json::json!({ "seq": seq }));
                break;
            }
        }
    }
}

async fn flush_spool(creds: &HarnessCredentials, client: &IntelClient, spool: &DiskSpool) {
    let items = match spool.peek_oldest(16) {
        Ok(items) => items,
        Err(err) => {
            log_json(
                "warn",
                "spool_peek_failed",
                serde_json::json!({ "error": err.to_string() }),
            );
            return;
        }
    };
    for (path, env) in items {
        let result = match env {
            SpoolEnvelope::Heartbeat(hb) => {
                let req = AgentHeartbeatRequest::new(
                    creds.agent_id.clone(),
                    creds.agent_key.clone(),
                    hb.status,
                    hb.quota_pct,
                    Some(hb.host_summary),
                    hb.current_task_id,
                );
                client.send_agent_heartbeat(&req).await.map(|_| ())
            }
            SpoolEnvelope::TaskReport(rep) => {
                let req = ReportTaskProgressRequest::new(
                    rep.task_id,
                    creds.agent_id.clone(),
                    creds.agent_key.clone(),
                    rep.status,
                    rep.progress_pct,
                    rep.summary,
                    rep.commit_sha64,
                    rep.pr_url,
                    rep.artifacts,
                );
                client.report_task_progress(&req).await.map(|_| ())
            }
        };
        match result {
            Ok(()) => {
                let _ = spool.remove(&path);
            }
            Err(err) => {
                let permanent_rejection = matches!(
                    err,
                    titanhold_devd::client::ClientError::HttpStatus { status, .. }
                        if (400..500).contains(&status) && status != 408 && status != 429
                );
                if permanent_rejection {
                    let _ = spool.quarantine(&path, "rejected");
                    log_json(
                        "warn",
                        "spool_entry_deadlettered",
                        serde_json::json!({
                            "path": path.display().to_string(),
                            "error": err.to_string(),
                        }),
                    );
                    continue;
                }
                log_json(
                    "warn",
                    "spool_flush_paused",
                    serde_json::json!({ "error": err.to_string() }),
                );
                break;
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                log_json(
                    "warn",
                    "sigterm_handler_unavailable",
                    serde_json::json!({ "error": err.to_string() }),
                );
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn log_json(level: &str, event: &str, details: serde_json::Value) {
    let entry = serde_json::json!({
        "level": level,
        "component": "titanhold-devd",
        "event": event,
        "details": details,
    });
    println!("{entry}");
}
