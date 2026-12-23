#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use titanhold_devd::client::IntelClient;
use titanhold_devd::collector::{collect_snapshot, run_doctor};
use titanhold_devd::config::{NodeConfig, RuntimeSecrets};
use titanhold_devd::directives::execute_directive;
use titanhold_devd::spool::{DiskSpool, SpoolEnvelope};

#[derive(Debug, Parser)]
#[command(
    name = "titanhold-devd",
    version,
    about = "TitanHold-Dev in-VM telemetry and control daemon for TitanHold-Intel"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the continuous heartbeat, spool-flush, and directive loop.
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
    },
    /// Collect a single snapshot and either print it or send it to TitanHold-Intel.
    Oneshot {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        secrets_file: Option<PathBuf>,
        #[arg(long)]
        stdout_only: bool,
    },
    /// Run local readiness checks for hypervisor, tooling, and Antigravity runtime.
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
                "heartbeat_interval_secs": cfg.heartbeat_interval_secs,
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
            if stdout_only {
                let text = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
                println!("{text}");
                return Ok(());
            }

            let secrets = load_secrets(secrets_file.as_ref())?;
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            let resp = client
                .send_heartbeat(&snapshot)
                .await
                .map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
        Commands::Run {
            config,
            secrets_file,
        } => {
            let cfg = NodeConfig::load_from_path(&config).map_err(|e| e.to_string())?;
            let secrets = load_secrets(secrets_file.as_ref())?;
            let client = IntelClient::new(&cfg, secrets).map_err(|e| e.to_string())?;
            let spool = DiskSpool::open(cfg.spool_dir.clone(), cfg.max_spool_entries)
                .map_err(|e| e.to_string())?;

            run_loop(&cfg, &client, &spool).await;
            Ok(())
        }
    }
}

fn load_secrets(secrets_file: Option<&PathBuf>) -> Result<RuntimeSecrets, String> {
    match secrets_file {
        Some(path) => RuntimeSecrets::from_file(path).map_err(|e| e.to_string()),
        None => RuntimeSecrets::from_env().map_err(|e| e.to_string()),
    }
}

async fn run_loop(cfg: &NodeConfig, client: &IntelClient, spool: &DiskSpool) {
    let mut seq = 0u64;
    let mut interval_secs = cfg.heartbeat_interval_secs;

    loop {
        flush_spool(client, spool).await;

        seq = seq.saturating_add(1);
        let heartbeat = collect_snapshot(cfg, seq, spool.depth()).await;

        match client.send_heartbeat(&heartbeat).await {
            Ok(resp) => {
                if let Some(next) = resp.next_interval_secs {
                    interval_secs = next.clamp(15, 3600);
                }
                log_json("info", "heartbeat_ack", serde_json::json!({ "seq": seq }));
                if cfg.directives_enabled {
                    for directive in &resp.directives {
                        let (_report, event) = execute_directive(cfg, directive, false).await;
                        if let Err(err) = client.send_event(&event).await {
                            log_json(
                                "warn",
                                "directive_event_spooled",
                                serde_json::json!({
                                    "directive_id": directive.directive_id,
                                    "error": err.to_string(),
                                }),
                            );
                            let _ = spool.enqueue(&SpoolEnvelope::Event(event));
                        }
                    }
                }
            }
            Err(err) => {
                log_json(
                    "warn",
                    "heartbeat_spooled",
                    serde_json::json!({ "seq": seq, "error": err.to_string() }),
                );
                let _ = spool.enqueue(&SpoolEnvelope::Heartbeat(Box::new(heartbeat)));
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
            _ = shutdown_signal() => {
                log_json("info", "shutdown", serde_json::json!({ "seq": seq }));
                break;
            }
        }
    }
}

async fn flush_spool(client: &IntelClient, spool: &DiskSpool) {
    let Ok(items) = spool.peek_oldest(16) else {
        return;
    };
    for (path, env) in items {
        let result = match env {
            SpoolEnvelope::Heartbeat(ref hb) => client.send_heartbeat(hb).await.map(|_| ()),
            SpoolEnvelope::Event(ref ev) => client.send_event(ev).await,
        };
        match result {
            Ok(()) => {
                let _ = spool.remove(&path);
            }
            Err(err) => {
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
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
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
