use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::json;
use tempfile::TempDir;
use titanhold_devd::client::{compute_hmac_sha256_header, sha256_hex, ClientError, IntelClient};
use titanhold_devd::collector::collect_snapshot;
use titanhold_devd::config::{
    load_harness_credentials, save_harness_credentials_atomic, NodeConfig, RuntimeSecrets,
};
use titanhold_devd::mcp_stdio::process_stdio_rpc_line;
use titanhold_devd::spool::{DiskSpool, SpoolEnvelope, SpooledHeartbeat};
use titanhold_intel_proto::{
    format_ops_host_summary, AgentHeartbeatRequest, AgentPairRequest, AgentStatus,
    HarnessCredentials, HarnessType, ModelFamily, WatchdogAcquireRequest, WatchdogHeartbeatRequest,
    WatchdogReleaseRequest, HEADER_CONTENT_SHA256, HEADER_PROTOCOL, HEADER_SIGNATURE,
    MAX_HOST_SUMMARY_CHARS, PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

type MockResponse = (
    &'static str,
    &'static str,
    String,
    Vec<(&'static str, &'static str)>,
);

async fn spawn_mock_ops(
    responses: Vec<MockResponse>,
) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        for (status_line, content_type, body, extra_headers) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            recorded_clone.lock().unwrap().push(req);

            let mut head = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in extra_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });

    (format!("http://{addr}"), recorded)
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> RecordedRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading request headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap();
    let path = request_line.split_whitespace().nth(1).unwrap().to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading request body");
        buf.extend_from_slice(&tmp[..n]);
    }

    RecordedRequest {
        path,
        headers,
        body: buf[header_end..header_end + content_len].to_vec(),
    }
}

fn test_config(base_url: String, tmp: &TempDir) -> NodeConfig {
    let mut cfg = NodeConfig {
        node_id: "titanhold-test-01".to_string(),
        environment: "test".to_string(),
        intel_base_url: base_url,
        allow_insecure_loopback: true,
        spool_dir: tmp.path().join("spool"),
        access_token_json_path: tmp.path().join("access-token-mcp.json"),
        harness_key_path: tmp.path().join("harness-key.json"),
        max_spool_entries: 16,
        watchdog_enabled: true,
        ..NodeConfig::default()
    };
    cfg.validate().unwrap();
    cfg
}

fn test_secrets() -> RuntimeSecrets {
    RuntimeSecrets {
        cf_access_client_id: "client-id-test.access".to_string(),
        cf_access_client_secret: "client-secret-test".to_string(),
        hmac_key: Some("hmac-secret-key".to_string()),
    }
}

#[tokio::test]
async fn pair_heartbeat_and_watchdog_leases_match_live_ops_contract() {
    let tmp = TempDir::new().unwrap();
    let pair_resp = json!({
        "ok": true,
        "paired": {
            "agentId": "titanhold-test-01",
            "agentKey": "thk_mockagentkey00001111",
            "keyPrefix": "thk_mockag",
            "harnessType": "agy",
            "modelFamily": "google",
            "capabilities": ["rust", "ops"],
            "pairedAtIso": "2026-12-23T04:00:00Z"
        }
    })
    .to_string();
    let hb_resp = json!({
        "ok": true,
        "heartbeat": {
            "ok": true,
            "agentId": "titanhold-test-01",
            "status": "online",
            "lastHeartbeatIso": "2026-12-23T04:01:00Z"
        }
    })
    .to_string();
    let lease_resp = json!({
        "ok": true,
        "lease": {
            "lease_id": "lease:titanhold-dev:titanhold-test-01",
            "vm_name": "titanhold-test-01",
            "project_id": "test",
            "zone": "windows",
            "owner": "titanhold-test-01",
            "status": "active",
            "acquired_at_ms": 1000,
            "expires_at_ms": 3601000,
            "last_heartbeat_ms": 1000
        }
    })
    .to_string();
    let release_resp = json!({ "ok": true }).to_string();

    let (base_url, recorded) = spawn_mock_ops(vec![
        ("200 OK", "application/json", pair_resp, vec![]),
        ("200 OK", "application/json", hb_resp, vec![]),
        ("200 OK", "application/json", lease_resp.clone(), vec![]),
        ("200 OK", "application/json", lease_resp, vec![]),
        ("200 OK", "application/json", release_resp, vec![]),
    ])
    .await;

    let cfg = test_config(base_url, &tmp);
    let secrets = test_secrets();
    let client = IntelClient::new(&cfg, secrets.clone()).unwrap();

    let pair_res = client
        .pair_agent(&AgentPairRequest::new(
            "thp_0123456789abcdef".to_string(),
            Some("titanhold-test-01 (hyper_v)".to_string()),
            vec!["rust".to_string()],
        ))
        .await
        .unwrap();
    assert!(pair_res.ok);
    assert_eq!(pair_res.paired.agent_id, "titanhold-test-01");

    let snap = collect_snapshot(&cfg, 1, 0).await;
    let host_summary = format_ops_host_summary(&snap);
    assert!(host_summary.chars().count() <= MAX_HOST_SUMMARY_CHARS);

    let hb_res = client
        .send_agent_heartbeat(&AgentHeartbeatRequest::new(
            pair_res.paired.agent_id.clone(),
            pair_res.paired.agent_key.clone(),
            Some(AgentStatus::Online),
            Some(90),
            Some(host_summary),
            None,
        ))
        .await
        .unwrap();
    assert!(hb_res.ok);

    let acq = client
        .acquire_watchdog_lease(&WatchdogAcquireRequest {
            lease_id: Some("lease:titanhold-dev:titanhold-test-01".to_string()),
            vm_name: cfg.node_id.clone(),
            project_id: cfg.environment.clone(),
            zone: "windows".to_string(),
            owner: cfg.node_id.clone(),
            ttl_ms: 3_600_000,
        })
        .await
        .unwrap();
    assert!(acq.ok);

    let renew = client
        .heartbeat_watchdog_lease(&WatchdogHeartbeatRequest {
            lease_id: "lease:titanhold-dev:titanhold-test-01".to_string(),
            ttl_ms: 3_600_000,
        })
        .await
        .unwrap();
    assert!(renew.ok);

    let rel = client
        .release_watchdog_lease(&WatchdogReleaseRequest {
            lease_id: "lease:titanhold-dev:titanhold-test-01".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rel["ok"], true);

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[0].path, "/api/actions");
    assert_eq!(reqs[1].path, "/api/actions");
    assert_eq!(reqs[2].path, "/watchdog/lease/acquire");
    assert_eq!(reqs[3].path, "/watchdog/lease/heartbeat");
    assert_eq!(reqs[4].path, "/watchdog/lease/release");

    for req in reqs.iter() {
        assert!(!req.headers.contains_key("origin"));
        assert_eq!(
            req.headers["cf-access-client-id"],
            secrets.cf_access_client_id
        );
        assert_eq!(
            req.headers["cf-access-client-secret"],
            secrets.cf_access_client_secret
        );
        assert_eq!(
            req.headers[&HEADER_PROTOCOL.to_ascii_lowercase()],
            PROTOCOL_VERSION
        );
        assert_eq!(
            req.headers[&HEADER_CONTENT_SHA256.to_ascii_lowercase()],
            sha256_hex(&req.body)
        );
        assert_eq!(
            req.headers[&HEADER_SIGNATURE.to_ascii_lowercase()],
            compute_hmac_sha256_header(secrets.hmac_key.as_deref().unwrap().as_bytes(), &req.body)
        );
    }
}

#[tokio::test]
async fn rejects_cloudflare_access_redirect_without_following() {
    let tmp = TempDir::new().unwrap();
    let (base_url, recorded) = spawn_mock_ops(vec![(
        "302 Found",
        "text/plain",
        String::new(),
        vec![(
            "Location",
            "https://team.cloudflareaccess.com/cdn-cgi/access/login",
        )],
    )])
    .await;

    let cfg = test_config(base_url, &tmp);
    let client = IntelClient::new(&cfg, test_secrets()).unwrap();

    let err = client
        .send_agent_heartbeat(&AgentHeartbeatRequest::new(
            "titanhold-test-01".to_string(),
            "thk_mock".to_string(),
            Some(AgentStatus::Online),
            None,
            Some("test".to_string()),
            None,
        ))
        .await
        .unwrap_err();
    match err {
        ClientError::UnexpectedRedirect { status, location } => {
            assert_eq!(status, 302);
            assert!(location.contains("cloudflareaccess.com"));
        }
        other => panic!("expected UnexpectedRedirect, got {other:?}"),
    }
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn offline_failure_spools_without_secrets_and_flushes_on_recovery() {
    let tmp = TempDir::new().unwrap();
    let spool = DiskSpool::open(tmp.path().join("spool"), 16).unwrap();

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let dead_cfg = test_config(format!("http://{dead_addr}"), &tmp);
    let dead_client = IntelClient::new(&dead_cfg, test_secrets()).unwrap();
    let creds = HarnessCredentials {
        agent_id: "titanhold-test-01".to_string(),
        agent_key: "thk_never_spool_this_value".to_string(),
        harness_type: HarnessType::Agy,
        model_family: ModelFamily::Google,
    };
    save_harness_credentials_atomic(&dead_cfg.harness_key_path, &creds).unwrap();

    assert!(dead_client
        .send_agent_heartbeat(&AgentHeartbeatRequest::new(
            creds.agent_id.clone(),
            creds.agent_key.clone(),
            Some(AgentStatus::Online),
            None,
            Some("offline host".to_string()),
            None,
        ))
        .await
        .is_err());

    let spooled_path = spool
        .enqueue(&SpoolEnvelope::Heartbeat(SpooledHeartbeat {
            status: Some(AgentStatus::Online),
            quota_pct: None,
            host_summary: "offline host".to_string(),
            current_task_id: None,
            captured_at: Utc::now(),
        }))
        .unwrap();
    let raw_spooled = fs::read_to_string(&spooled_path).unwrap();
    assert!(!raw_spooled.contains("thk_never_spool_this_value"));
    assert_eq!(spool.depth(), 1);

    let ok_resp = json!({
        "ok": true,
        "heartbeat": {
            "ok": true,
            "agentId": "titanhold-test-01",
            "status": "online",
            "lastHeartbeatIso": "2026-12-23T04:02:00Z"
        }
    })
    .to_string();
    let (live_url, recorded) =
        spawn_mock_ops(vec![("200 OK", "application/json", ok_resp, vec![])]).await;
    let live_cfg = test_config(live_url, &tmp);
    let live_client = IntelClient::new(&live_cfg, test_secrets()).unwrap();
    let loaded = load_harness_credentials(&live_cfg.harness_key_path).unwrap();

    for (path, env) in spool.peek_oldest(10).unwrap() {
        if let SpoolEnvelope::Heartbeat(hb) = env {
            live_client
                .send_agent_heartbeat(&AgentHeartbeatRequest::new(
                    loaded.agent_id.clone(),
                    loaded.agent_key.clone(),
                    hb.status,
                    hb.quota_pct,
                    Some(hb.host_summary),
                    hb.current_task_id,
                ))
                .await
                .unwrap();
            spool.remove(&path).unwrap();
        }
    }

    assert_eq!(spool.depth(), 0);
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn mcp_stdio_saves_and_scrubs_pair_key_then_injects_and_parses_sse() {
    let tmp = TempDir::new().unwrap();

    let pair_mcp_inner = json!({
        "agentId": "titanhold-mcp-01",
        "agentKey": "thk_supersecretmcpkey999",
        "keyPrefix": "thk_supers",
        "harnessType": "agy",
        "modelFamily": "google",
        "capabilities": ["rust"],
        "pairedAtIso": "2026-12-23T04:00:00Z"
    })
    .to_string();
    let pair_rpc_resp = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{ "type": "text", "text": pair_mcp_inner }]
        }
    })
    .to_string();

    let sse_next_resp = format!(
        "event: message\ndata: {}\n\n",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{ "type": "text", "text": "{\"task\": null}" }]
            }
        })
    );

    let (base_url, recorded) = spawn_mock_ops(vec![
        ("200 OK", "application/json", pair_rpc_resp, vec![]),
        ("200 OK", "text/event-stream", sse_next_resp, vec![]),
    ])
    .await;

    let cfg = test_config(base_url, &tmp);
    let client = IntelClient::new(&cfg, test_secrets()).unwrap();

    // Step 1: pair via MCP stdio; key must be saved 0600 and scrubbed from stdout JSON-RPC line.
    let pair_line = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "titanhold_agent_pair",
            "arguments": {
                "pairing_code": "thp_1111222233334444",
                "host_summary": "titanhold-mcp-01"
            }
        }
    })
    .to_string();

    let reply1 = process_stdio_rpc_line(&client, &cfg, &pair_line)
        .await
        .unwrap()
        .unwrap();
    assert!(!reply1.contains("thk_supersecretmcpkey999"));
    assert!(reply1.contains("SAVED_TO_0600_HARNESS_KEY_FILE"));

    let saved = load_harness_credentials(&cfg.harness_key_path).unwrap();
    assert_eq!(saved.agent_id, "titanhold-mcp-01");
    assert_eq!(saved.agent_key, "thk_supersecretmcpkey999");

    // Step 2: subsequent tools/call omits agent_id/agent_key; bridge injects them and parses SSE.
    let next_line = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "titanhold_task_next",
            "arguments": { "claim": true }
        }
    })
    .to_string();

    let reply2 = process_stdio_rpc_line(&client, &cfg, &next_line)
        .await
        .unwrap()
        .unwrap();
    assert!(reply2.contains("task"));

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].path, "/mcp");
    assert_eq!(reqs[1].path, "/mcp");
    assert!(!reqs[1].headers.contains_key("origin"));
    assert!(reqs[1].headers["accept"].contains("text/event-stream"));

    let sent_next: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert_eq!(
        sent_next["params"]["arguments"]["agent_id"],
        "titanhold-mcp-01"
    );
    assert_eq!(
        sent_next["params"]["arguments"]["agent_key"],
        "thk_supersecretmcpkey999"
    );
}
