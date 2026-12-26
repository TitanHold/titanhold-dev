use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use titanhold_intel_proto::{
    ControlDirective, DirectiveAction, DirectiveReport, EventCategory, EventSeverity,
    TelemetryEvent,
};
use tokio::process::Command;

use crate::collector::{collect_snapshot, run_command_stdout};
use crate::config::NodeConfig;

const DIRECTIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Executes an allowlisted TitanHold-Intel directive and returns a sanitized report and event.
pub async fn execute_directive(
    cfg: &NodeConfig,
    directive: &ControlDirective,
    dry_run: bool,
) -> (DirectiveReport, TelemetryEvent) {
    let (succeeded, summary, mut details) = match directive.action {
        DirectiveAction::Ping => (true, "pong".to_string(), BTreeMap::new()),
        DirectiveAction::CollectDiagnostics => {
            let snap = collect_snapshot(cfg, 0, 0).await;
            let mut details = BTreeMap::new();
            details.insert(
                "hypervisor".to_string(),
                format!("{:?}", snap.identity.hypervisor),
            );
            details.insert(
                "tpm2_present".to_string(),
                snap.identity.tpm2_present.to_string(),
            );
            details.insert(
                "secure_boot_enabled".to_string(),
                format!("{:?}", snap.identity.secure_boot_enabled),
            );
            details.insert(
                "cloudflared_state".to_string(),
                format!("{:?}", snap.cloudflare.service_state),
            );
            details.insert(
                "ha_connections".to_string(),
                snap.cloudflare
                    .ha_connections
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
            );
            details.insert(
                "agy_daemon_state".to_string(),
                format!("{:?}", snap.antigravity.remote_control_daemon_state),
            );
            (true, "collected node diagnostics".to_string(), details)
        }
        DirectiveAction::VerifyToolchain => {
            let mut details = BTreeMap::new();
            let tools = [
                ("git", vec!["--version"]),
                ("rustc", vec!["--version"]),
                ("python3", vec!["--version"]),
                ("node", vec!["--version"]),
                ("cf", vec!["--version"]),
                ("cloudflared", vec!["--version"]),
                ("agy", vec!["--version"]),
            ];
            let mut missing = 0usize;
            for (bin, args) in tools {
                match run_command_stdout(bin, &args).await {
                    Some(out) => {
                        let line = out.lines().next().unwrap_or_default().trim().to_string();
                        details.insert(bin.to_string(), line);
                    }
                    None => {
                        details.insert(bin.to_string(), "missing".to_string());
                        missing += 1;
                    }
                }
            }
            let ok = missing == 0;
            let summary = if ok {
                "all expected toolchain binaries present".to_string()
            } else {
                format!("{missing} toolchain binaries missing")
            };
            (ok, summary, details)
        }
        DirectiveAction::RestartAgyRemoteControl => {
            let mut details = BTreeMap::new();
            if dry_run {
                details.insert("dry_run".to_string(), "true".to_string());
                (
                    true,
                    "dry-run: would restart antigravity-cli-daemon.service".to_string(),
                    details,
                )
            } else if let Err(err) = crate::config::validate_agy_user(&cfg.agy_user) {
                details.insert("error".to_string(), err.to_string());
                (
                    false,
                    "invalid agy_user configuration; refusing to invoke systemctl".to_string(),
                    details,
                )
            } else {
                let machine = format!("--machine={}@.host", cfg.agy_user);
                let mut cmd = Command::new("systemctl");
                cmd.args([
                    "--user",
                    &machine,
                    "restart",
                    "antigravity-cli-daemon.service",
                ]);
                match tokio::time::timeout(DIRECTIVE_TIMEOUT, cmd.output()).await {
                    Ok(Ok(out)) if out.status.success() => (
                        true,
                        "restarted antigravity-cli-daemon.service".to_string(),
                        details,
                    ),
                    Ok(Ok(out)) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        details.insert("stderr".to_string(), stderr);
                        (
                            false,
                            "failed to restart antigravity-cli-daemon.service".to_string(),
                            details,
                        )
                    }
                    Ok(Err(err)) => {
                        details.insert("error".to_string(), err.to_string());
                        (
                            false,
                            "failed to invoke systemctl for antigravity-cli-daemon.service"
                                .to_string(),
                            details,
                        )
                    }
                    Err(_) => (
                        false,
                        "timed out restarting antigravity-cli-daemon.service".to_string(),
                        details,
                    ),
                }
            }
        }
    };

    details.insert("directive_id".to_string(), directive.directive_id.clone());
    details.insert("succeeded".to_string(), succeeded.to_string());

    let report = DirectiveReport {
        directive_id: directive.directive_id.clone(),
        executed_at: Utc::now(),
        succeeded,
        summary: summary.clone(),
        details: details.clone(),
    };

    let severity = if succeeded {
        EventSeverity::Info
    } else {
        EventSeverity::Warning
    };
    let event = TelemetryEvent::new(
        format!("dir-{}", directive.directive_id),
        cfg.node_id.clone(),
        severity,
        EventCategory::Directive,
        summary,
        details,
    );

    (report, event)
}
