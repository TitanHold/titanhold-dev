use serde_json::{json, Value};
use titanhold_intel_proto::{AgentPairResult, HarnessCredentials};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::client::IntelClient;
use crate::config::{load_harness_credentials, save_harness_credentials_atomic, NodeConfig};

const CRED_INJECT_TOOLS: &[&str] = &[
    "titanhold_agent_pair",
    "titanhold_task_next",
    "titanhold_task_report",
];

const SCRUBBED_KEY_MARKER: &str = "[SAVED_TO_0600_HARNESS_KEY_FILE]";

/// Processes a single JSON-RPC line for the zero-secret Stdio MCP bridge.
///
/// Automatically injects `agent_id` and `agent_key` from `0600 harness-key.json`
/// for pairing/task calls without exposing `thk_*` keys to `mcp_config.json` or LLM context,
/// and intercepts newly minted `agentKey` values returned from `titanhold_agent_pair`.
pub async fn process_stdio_rpc_line(
    client: &IntelClient,
    cfg: &NodeConfig,
    raw_line: &str,
) -> Result<Option<String>, String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut rpc_msg: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON-RPC input: {e}"))?;

    let mut is_pairing_code_call = false;

    if rpc_msg.get("method").and_then(Value::as_str) == Some("tools/call") {
        let tool_name = rpc_msg
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        if CRED_INJECT_TOOLS.contains(&tool_name.as_str()) {
            let has_pairing_code = rpc_msg
                .get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("pairing_code"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());

            is_pairing_code_call = tool_name == "titanhold_agent_pair" && has_pairing_code;

            if !has_pairing_code {
                if let Some(args_obj) = rpc_msg
                    .get_mut("params")
                    .and_then(|p| p.get_mut("arguments"))
                    .and_then(Value::as_object_mut)
                {
                    let needs_id = args_obj
                        .get("agent_id")
                        .and_then(Value::as_str)
                        .map_or(true, |s| s.trim().is_empty());
                    let needs_key = args_obj
                        .get("agent_key")
                        .and_then(Value::as_str)
                        .map_or(true, |s| s.trim().is_empty());
                    if needs_id || needs_key {
                        if let Ok(creds) = load_harness_credentials(&cfg.harness_key_path) {
                            if needs_id {
                                args_obj.insert("agent_id".to_string(), json!(creds.agent_id));
                            }
                            if needs_key {
                                args_obj.insert("agent_key".to_string(), json!(creds.agent_key));
                            }
                        }
                    }
                }
            }
        }
    }

    let Some(mut response) = client
        .post_mcp_message(&rpc_msg)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };

    if is_pairing_code_call {
        intercept_and_scrub_pair_key(cfg, &mut response)?;
    }

    serde_json::to_string(&response)
        .map(Some)
        .map_err(|e| format!("failed to serialize JSON-RPC response: {e}"))
}

fn intercept_and_scrub_pair_key(cfg: &NodeConfig, response: &mut Value) -> Result<(), String> {
    let Some(text_slot) = response
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(|item| item.get_mut("text"))
    else {
        return Ok(());
    };

    let Some(raw_text) = text_slot.as_str().map(str::to_string) else {
        return Ok(());
    };

    let Ok(parsed) = serde_json::from_str::<AgentPairResult>(&raw_text) else {
        return Ok(());
    };
    if !parsed.agent_key.starts_with("thk_") {
        return Ok(());
    }

    let creds = HarnessCredentials {
        agent_id: parsed.agent_id.clone(),
        agent_key: parsed.agent_key.clone(),
        harness_type: parsed.harness_type,
        model_family: parsed.model_family,
    };
    save_harness_credentials_atomic(&cfg.harness_key_path, &creds).map_err(|e| e.to_string())?;

    if let Ok(mut obj) = serde_json::from_str::<Value>(&raw_text) {
        if let Some(map) = obj.as_object_mut() {
            map.insert("agentKey".to_string(), json!(SCRUBBED_KEY_MARKER));
            map.insert(
                "savedKeyPath".to_string(),
                json!(cfg.harness_key_path.display().to_string()),
            );
            *text_slot = json!(serde_json::to_string_pretty(&obj)
                .map_err(|e| format!("failed to serialize scrubbed pair response: {e}"))?);
        }
    }

    Ok(())
}

/// Runs the persistent Stdio MCP bridge loop proxying stdin JSON-RPC lines to `POST /mcp`.
///
/// All diagnostics go to `stderr` so `stdout` carries exclusively valid JSON-RPC frames.
pub async fn run_mcp_stdio_loop(client: &IntelClient, cfg: &NodeConfig) -> Result<(), String> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("stdin read error: {e}"))?
    {
        match process_stdio_rpc_line(client, cfg, &line).await {
            Ok(Some(reply)) => {
                stdout
                    .write_all(reply.as_bytes())
                    .await
                    .map_err(|e| format!("stdout write error: {e}"))?;
                stdout
                    .write_all(b"\n")
                    .await
                    .map_err(|e| format!("stdout write error: {e}"))?;
                stdout
                    .flush()
                    .await
                    .map_err(|e| format!("stdout flush error: {e}"))?;
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "error",
                        "component": "titanhold-devd-mcp-stdio",
                        "message": err,
                    })
                );
                if let Ok(req) = serde_json::from_str::<Value>(&line) {
                    if let Some(id) = req.get("id") {
                        let rpc_err = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": err,
                            }
                        });
                        if let Ok(text) = serde_json::to_string(&rpc_err) {
                            let _ = stdout.write_all(text.as_bytes()).await;
                            let _ = stdout.write_all(b"\n").await;
                            let _ = stdout.flush().await;
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
