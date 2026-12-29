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

const MAX_STDIO_LINE_BYTES: usize = 256 * 1024;
const SCRUBBED_KEY_MARKER: &str = "[SAVED_TO_0600_HARNESS_KEY_FILE]";
const REDACTED_KEY_MARKER: &str = "[REDACTED_HARNESS_KEY]";

#[derive(Debug, PartialEq, Eq)]
enum ReadLineError {
    TooLong,
    Io(String),
    InvalidUtf8(String),
}

/// Processes a single JSON-RPC line (object or batch array) for the zero-secret Stdio MCP bridge.
///
/// Automatically injects `agent_id` and `agent_key` from `0600 harness-key.json`
/// for pairing/task calls without exposing `thk_*` keys to `mcp_config.json` or LLM context,
/// and intercepts/scrubs newly minted or rotated `agentKey` values across all response surfaces
/// (including `content[*]`, `structuredContent`, and JSON-RPC batch arrays).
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

    let is_pair_call = prepare_outbound_rpc_message(&mut rpc_msg, cfg)?;

    let Some(mut response) = client
        .post_mcp_message(&rpc_msg)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };

    intercept_and_scrub_response(cfg, &mut response, is_pair_call)?;

    serde_json::to_string(&response)
        .map(Some)
        .map_err(|e| format!("failed to serialize JSON-RPC response: {e}"))
}

fn prepare_outbound_rpc_message(rpc_msg: &mut Value, cfg: &NodeConfig) -> Result<bool, String> {
    match rpc_msg {
        Value::Object(_) => prepare_single_rpc_call(rpc_msg, cfg),
        Value::Array(items) => {
            let mut saw_pair_call = false;
            for item in items.iter_mut() {
                if prepare_single_rpc_call(item, cfg)? {
                    saw_pair_call = true;
                }
            }
            Ok(saw_pair_call)
        }
        _ => Ok(false),
    }
}

fn prepare_single_rpc_call(rpc_msg: &mut Value, cfg: &NodeConfig) -> Result<bool, String> {
    if rpc_msg.get("method").and_then(Value::as_str) != Some("tools/call") {
        return Ok(false);
    }

    let tool_name = rpc_msg
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    if !CRED_INJECT_TOOLS.contains(&tool_name.as_str()) {
        return Ok(false);
    }

    let is_pair_call = tool_name == "titanhold_agent_pair";
    let has_pairing_code = rpc_msg
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("pairing_code"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());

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
            if (needs_id || needs_key) && cfg.harness_key_path.exists() {
                let creds = load_harness_credentials(&cfg.harness_key_path).map_err(|err| {
                    format!(
                        "failed to load harness credentials from {}: {err}",
                        cfg.harness_key_path.display()
                    )
                })?;
                if needs_id {
                    args_obj.insert("agent_id".to_string(), json!(creds.agent_id));
                }
                if needs_key {
                    args_obj.insert("agent_key".to_string(), json!(creds.agent_key));
                }
            }
        }
    }

    Ok(is_pair_call)
}

fn intercept_and_scrub_response(
    cfg: &NodeConfig,
    response: &mut Value,
    is_pair_call: bool,
) -> Result<(), String> {
    match response {
        Value::Object(_) => intercept_and_scrub_single_response(cfg, response, is_pair_call),
        Value::Array(items) => {
            for item in items.iter_mut() {
                intercept_and_scrub_single_response(cfg, item, is_pair_call)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn intercept_and_scrub_single_response(
    cfg: &NodeConfig,
    response: &mut Value,
    is_pair_call: bool,
) -> Result<(), String> {
    let mut saved_key = false;

    if let Some(result) = response.get_mut("result") {
        // 1. Check MCP 2025-06+ structuredContent first.
        if let Some(structured) = result.get_mut("structuredContent") {
            if try_save_and_scrub_pair_value(cfg, structured, &mut saved_key)? {
                // saved and scrubbed in-place
            }
        }

        // 2. Check every entry in result.content[*].text (not just content[0]).
        if let Some(arr) = result.get_mut("content").and_then(Value::as_array_mut) {
            for item in arr.iter_mut() {
                let Some(text_slot) = item.get_mut("text") else {
                    continue;
                };
                let Some(raw_text) = text_slot.as_str().map(str::to_string) else {
                    continue;
                };
                if let Ok(mut parsed_val) = serde_json::from_str::<Value>(&raw_text) {
                    let changed =
                        try_save_and_scrub_pair_value(cfg, &mut parsed_val, &mut saved_key)?;
                    let fallback_changed = scrub_value_recursive(&mut parsed_val, saved_key);
                    if changed || fallback_changed {
                        *text_slot = json!(serde_json::to_string_pretty(&parsed_val).map_err(
                            |e| format!("failed to serialize scrubbed pair response: {e}")
                        )?);
                    }
                } else if is_pair_call || contains_full_thk_token(&raw_text) {
                    let scrubbed = scrub_thk_tokens_in_text(&raw_text);
                    if scrubbed != raw_text {
                        *text_slot = json!(scrubbed);
                    }
                }
            }
        }
    }

    // 3. Defensively scrub any remaining thk_* values anywhere in the JSON-RPC response.
    scrub_value_recursive(response, saved_key);
    Ok(())
}

fn try_save_and_scrub_pair_value(
    cfg: &NodeConfig,
    val: &mut Value,
    saved_key: &mut bool,
) -> Result<bool, String> {
    let Ok(parsed) = serde_json::from_value::<AgentPairResult>(val.clone()) else {
        return Ok(false);
    };
    if !parsed.agent_key.starts_with("thk_") {
        return Ok(false);
    }

    if !*saved_key {
        let creds = HarnessCredentials {
            agent_id: parsed.agent_id.clone(),
            agent_key: parsed.agent_key.clone(),
            harness_type: parsed.harness_type,
            model_family: parsed.model_family,
        };
        save_harness_credentials_atomic(&cfg.harness_key_path, &creds)
            .map_err(|e| e.to_string())?;
        *saved_key = true;
    }

    if let Some(map) = val.as_object_mut() {
        map.insert("agentKey".to_string(), json!(SCRUBBED_KEY_MARKER));
        map.insert(
            "savedKeyPath".to_string(),
            json!(cfg.harness_key_path.display().to_string()),
        );
        return Ok(true);
    }
    Ok(false)
}

fn scrub_value_recursive(val: &mut Value, saved_key: bool) -> bool {
    let mut changed = false;
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "keyPrefix" || k == "key_prefix" {
                    continue;
                }
                let is_key_field = k == "agentKey" || k == "agent_key";
                let is_pair_field = k == "pairingCode" || k == "pairing_code";
                if let Value::String(s) = v {
                    if is_key_field && s.starts_with("thk_") {
                        *s = if saved_key {
                            SCRUBBED_KEY_MARKER.to_string()
                        } else {
                            REDACTED_KEY_MARKER.to_string()
                        };
                        changed = true;
                    } else if is_pair_field && s.starts_with("thp_") {
                        *s = "[REDACTED_PAIRING_CODE]".to_string();
                        changed = true;
                    } else {
                        if !is_key_field && contains_full_thk_token(s) {
                            *s = scrub_thk_tokens_in_text(s);
                            changed = true;
                        }
                        if !is_pair_field && s.contains("thp_") {
                            let scrubbed = titanhold_intel_proto::scrub_secret_tokens(s);
                            if scrubbed != *s {
                                *s = scrubbed;
                                changed = true;
                            }
                        }
                    }
                } else if scrub_value_recursive(v, saved_key) {
                    changed = true;
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                if scrub_value_recursive(item, saved_key) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

fn is_thk_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn contains_full_thk_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(pos) = text[i..].find("thk_") {
        let start = i + pos;
        let prev_ok = start == 0 || !is_thk_token_char(bytes[start - 1]);
        if prev_ok {
            let mut end = start + 4;
            while end < bytes.len() && is_thk_token_char(bytes[end]) {
                end += 1;
            }
            if end - start >= 12 {
                return true;
            }
            i = end;
        } else {
            i = start + 4;
        }
    }
    false
}

fn scrub_thk_tokens_in_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(pos) = text[i..].find("thk_") {
        let start = i + pos;
        let prev_ok = start == 0 || !is_thk_token_char(bytes[start - 1]);
        if prev_ok {
            let mut end = start + 4;
            while end < bytes.len() && is_thk_token_char(bytes[end]) {
                end += 1;
            }
            if end - start >= 12 {
                out.push_str(&text[i..start]);
                out.push_str(REDACTED_KEY_MARKER);
                i = end;
                continue;
            }
            out.push_str(&text[i..end]);
            i = end;
        } else {
            let next = start + 4;
            out.push_str(&text[i..next]);
            i = next;
        }
    }
    out.push_str(&text[i..]);
    out
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, ReadLineError> {
    let mut buf = Vec::new();
    let mut too_long = false;

    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| ReadLineError::Io(e.to_string()))?;
        if available.is_empty() {
            if buf.is_empty() && !too_long {
                return Ok(None);
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !too_long {
                if buf.len().saturating_add(nl_pos) > max_bytes {
                    too_long = true;
                } else {
                    buf.extend_from_slice(&available[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            break;
        }

        let chunk_len = available.len();
        if !too_long {
            if buf.len().saturating_add(chunk_len) > max_bytes {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }

    if too_long {
        return Err(ReadLineError::TooLong);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| ReadLineError::InvalidUtf8(e.to_string()))
}

/// Runs the persistent Stdio MCP bridge loop proxying stdin JSON-RPC lines to `POST /mcp`.
///
/// All diagnostics go to `stderr` so `stdout` carries exclusively valid JSON-RPC frames.
pub async fn run_mcp_stdio_loop(client: &IntelClient, cfg: &NodeConfig) -> Result<(), String> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();

    loop {
        let line = match read_bounded_line(&mut stdin, MAX_STDIO_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(ReadLineError::TooLong) => {
                let msg = format!("JSON-RPC request line exceeded {MAX_STDIO_LINE_BYTES} bytes");
                eprintln!(
                    "{}",
                    json!({
                        "level": "error",
                        "component": "titanhold-devd-mcp-stdio",
                        "message": msg,
                    })
                );
                let rpc_err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": msg,
                    }
                });
                if let Ok(text) = serde_json::to_string(&rpc_err) {
                    let _ = stdout.write_all(text.as_bytes()).await;
                    let _ = stdout.write_all(b"\n").await;
                    let _ = stdout.flush().await;
                }
                continue;
            }
            Err(ReadLineError::Io(e)) => return Err(format!("stdin read error: {e}")),
            Err(ReadLineError::InvalidUtf8(e)) => {
                eprintln!(
                    "{}",
                    json!({
                        "level": "error",
                        "component": "titanhold-devd-mcp-stdio",
                        "message": format!("invalid UTF-8 on stdin: {e}"),
                    })
                );
                continue;
            }
        };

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    fn sample_cfg(tmp: &TempDir) -> NodeConfig {
        NodeConfig {
            node_id: "titanhold-test-01".to_string(),
            harness_key_path: tmp.path().join("harness-key.json"),
            ..NodeConfig::default()
        }
    }

    #[test]
    fn scrubs_batch_arrays_structured_content_and_secondary_content_items() {
        let tmp = TempDir::new().unwrap();
        let cfg = sample_cfg(&tmp);

        let pair_obj = json!({
            "agentId": "titanhold-batch-01",
            "agentKey": "thk_batchsecretkey123456",
            "keyPrefix": "thk_batchs",
            "harnessType": "agy",
            "modelFamily": "google",
            "capabilities": ["rust"],
            "pairedAtIso": "2026-12-23T04:00:00Z"
        });
        let mut resp = json!([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "structuredContent": pair_obj,
                    "content": [
                        { "type": "text", "text": "paired successfully" },
                        { "type": "text", "text": serde_json::to_string(&pair_obj).unwrap() }
                    ]
                }
            }
        ]);

        intercept_and_scrub_response(&cfg, &mut resp, true).unwrap();
        let rendered = serde_json::to_string(&resp).unwrap();
        assert!(!rendered.contains("thk_batchsecretkey123456"));
        assert!(rendered.contains(SCRUBBED_KEY_MARKER));
        assert!(rendered.contains("thk_batchs"));

        let saved = load_harness_credentials(&cfg.harness_key_path).unwrap();
        assert_eq!(saved.agent_id, "titanhold-batch-01");
        assert_eq!(saved.agent_key, "thk_batchsecretkey123456");
    }

    #[test]
    fn scrubs_stray_thk_tokens_without_pairing_code_flag() {
        let tmp = TempDir::new().unwrap();
        let cfg = sample_cfg(&tmp);

        let mut resp = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {
                "content": [
                    { "type": "text", "text": "rotated key: thk_rotatedsecret999999" }
                ]
            }
        });
        intercept_and_scrub_response(&cfg, &mut resp, false).unwrap();
        let rendered = serde_json::to_string(&resp).unwrap();
        assert!(!rendered.contains("thk_rotatedsecret999999"));
        assert!(rendered.contains(REDACTED_KEY_MARKER));
    }

    #[test]
    fn scrubs_both_thk_and_thp_tokens_in_same_string() {
        let tmp = TempDir::new().unwrap();
        let cfg = sample_cfg(&tmp);

        let mut resp = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "result": {
                "note": "paired thp_0123456789abcdef -> thk_9876543210fedcba",
                "pairing_code": "thp_fieldsecret12345"
            }
        });
        intercept_and_scrub_response(&cfg, &mut resp, false).unwrap();
        let rendered = serde_json::to_string(&resp).unwrap();
        assert!(!rendered.contains("thp_0123456789abcdef"));
        assert!(!rendered.contains("thk_9876543210fedcba"));
        assert!(!rendered.contains("thp_fieldsecret12345"));
        assert!(rendered.contains(REDACTED_KEY_MARKER));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("[REDACTED_PAIRING_CODE]"));
    }

    #[test]
    fn surfaces_corrupt_harness_key_error_instead_of_swallowing() {
        let tmp = TempDir::new().unwrap();
        let cfg = sample_cfg(&tmp);
        std::fs::write(&cfg.harness_key_path, "{not-valid-json").unwrap();

        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "titanhold_task_next",
                "arguments": { "claim": true }
            }
        });
        let err = prepare_outbound_rpc_message(&mut req, &cfg).unwrap_err();
        assert!(err.contains("failed to load harness credentials"));
    }

    #[tokio::test]
    async fn read_bounded_line_rejects_oversized_and_continues() {
        let data = format!("{}\n{{\"ok\":true}}\n", "a".repeat(64));
        let mut reader = BufReader::new(Cursor::new(data.into_bytes()));
        assert_eq!(
            read_bounded_line(&mut reader, 32).await,
            Err(ReadLineError::TooLong)
        );
        assert_eq!(
            read_bounded_line(&mut reader, 32).await.unwrap(),
            Some("{\"ok\":true}".to_string())
        );
        assert_eq!(read_bounded_line(&mut reader, 32).await.unwrap(), None);
    }
}
