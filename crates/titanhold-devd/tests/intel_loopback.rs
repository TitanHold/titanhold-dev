use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use serde_json::json;
use tempfile::TempDir;
use titanhold_devd::client::{compute_hmac_sha256_header, sha256_hex, ClientError, IntelClient};
use titanhold_devd::collector::{
    collect_snapshot, probe_cloudflared_metrics, probe_cloudflared_metrics_with_tls,
};
use titanhold_devd::config::{
    load_harness_credentials, save_harness_credentials_atomic, NodeConfig, RuntimeSecrets,
};
use titanhold_devd::mcp_stdio::process_stdio_rpc_line;
use titanhold_devd::spool::{DiskSpool, SpoolEnvelope, SpooledHeartbeat};
use titanhold_devd::tls::{build_hardened_tls_config_with_roots, X25519MLKEM768};
use titanhold_intel_proto::{
    format_ops_host_summary, AgentHeartbeatRequest, AgentPairRequest, AgentStatus,
    HarnessCredentials, HarnessType, ModelFamily, WatchdogAcquireRequest, WatchdogHeartbeatRequest,
    WatchdogReleaseRequest, HEADER_CONTENT_SHA256, HEADER_PROTOCOL, HEADER_SIGNATURE,
    MAX_HOST_SUMMARY_CHARS, PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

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

#[tokio::test]
async fn probe_cloudflared_metrics_works_over_http_loopback_with_preconfigured_tls() {
    let body = "# HELP cloudflared_tunnel_ha_connections Number of active HA connections\ncloudflared_tunnel_ha_connections 4\n".to_string();
    let (base_url, recorded) =
        spawn_mock_ops(vec![("200 OK", "text/plain; version=0.0.4", body, vec![])]).await;

    let (reachable, ha_conns) = probe_cloudflared_metrics(&format!("{base_url}/metrics")).await;
    assert!(reachable);
    assert_eq!(ha_conns, Some(4));
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, "/metrics");
}

#[tokio::test]
async fn https_loopback_negotiates_x25519mlkem768_for_intel_client_and_metrics_probe() {
    let tmp = TempDir::new().unwrap();
    let (roots, cert_chain, key_der) = build_loopback_pki();

    let server_cfg = build_tls_server_config(
        vec![&X25519MLKEM768, rustls::crypto::ring::kx_group::SECP384R1],
        cert_chain.clone(),
        key_der.clone_key(),
    );
    let hb_resp = json!({
        "ok": true,
        "heartbeat": {
            "ok": true,
            "agentId": "titanhold-test-01",
            "status": "online",
            "lastHeartbeatIso": "2026-12-31T17:00:00Z"
        }
    })
    .to_string();
    let metrics_body = "cloudflared_tunnel_ha_connections 4\n".to_string();

    let (https_base_url, negotiated) = spawn_tls_mock_server(
        server_cfg,
        vec![
            ("200 OK", "application/json", hb_resp),
            ("200 OK", "text/plain", metrics_body),
        ],
    )
    .await;

    let mut cfg = test_config(https_base_url.clone(), &tmp);
    cfg.allow_insecure_loopback = false;
    cfg.validate().unwrap();

    let tls_for_client = build_hardened_tls_config_with_roots(roots.clone()).unwrap();
    let client = IntelClient::new_with_tls_config(&cfg, test_secrets(), tls_for_client).unwrap();
    let hb_res = client
        .send_agent_heartbeat(&AgentHeartbeatRequest::new(
            "titanhold-test-01".to_string(),
            "thk_mock".to_string(),
            Some(AgentStatus::Online),
            None,
            Some("pqc-https".to_string()),
            None,
        ))
        .await
        .unwrap();
    assert!(hb_res.ok);

    let tls_for_probe = build_hardened_tls_config_with_roots(roots.clone()).unwrap();
    let (reachable, ha_conns) =
        probe_cloudflared_metrics_with_tls(&format!("{https_base_url}/metrics"), tls_for_probe)
            .await;
    assert!(reachable);
    assert_eq!(ha_conns, Some(4));

    {
        let observed = negotiated.lock().unwrap();
        assert_eq!(
            observed.as_slice(),
            &[
                (ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)),
                (ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)),
            ]
        );
    }

    // Standalone X25519-only server must be rejected by both IntelClient and metrics probe.
    let weak_server_cfg = build_tls_server_config(
        vec![rustls::crypto::ring::kx_group::X25519],
        cert_chain,
        key_der,
    );
    let (weak_url, _) = spawn_tls_mock_server_expect_fail(weak_server_cfg, 2).await;
    let mut weak_cfg = test_config(weak_url.clone(), &tmp);
    weak_cfg.allow_insecure_loopback = false;
    weak_cfg.validate().unwrap();

    let weak_client = IntelClient::new_with_tls_config(
        &weak_cfg,
        test_secrets(),
        build_hardened_tls_config_with_roots(roots.clone()).unwrap(),
    )
    .unwrap();
    let err = weak_client
        .send_agent_heartbeat(&AgentHeartbeatRequest::new(
            "titanhold-test-01".to_string(),
            "thk_mock".to_string(),
            Some(AgentStatus::Online),
            None,
            Some("weak".to_string()),
            None,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Transport(_)));

    let (weak_reachable, weak_conns) = probe_cloudflared_metrics_with_tls(
        &format!("{weak_url}/metrics"),
        build_hardened_tls_config_with_roots(roots).unwrap(),
    )
    .await;
    assert!(!weak_reachable);
    assert_eq!(weak_conns, None);
}

type TlsObservation = Arc<Mutex<Vec<(ProtocolVersion, Option<NamedGroup>)>>>;

async fn spawn_tls_mock_server(
    server_cfg: Arc<ServerConfig>,
    responses: Vec<(&'static str, &'static str, String)>,
) -> (String, TlsObservation) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);

    tokio::spawn(async move {
        for (status_line, content_type, body) in responses {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls_stream = acceptor.accept(tcp).await.unwrap();
            {
                let (_, server_conn) = tls_stream.get_ref();
                observed_clone.lock().unwrap().push((
                    server_conn.protocol_version().unwrap(),
                    server_conn
                        .negotiated_key_exchange_group()
                        .map(|g| g.name()),
                ));
            }
            let _ = read_http_request_generic(&mut tls_stream).await;
            let head = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls_stream.write_all(head.as_bytes()).await.unwrap();
            tls_stream.write_all(body.as_bytes()).await.unwrap();
            let _ = tls_stream.shutdown().await;
        }
    });

    (format!("https://{addr}"), observed)
}

async fn spawn_tls_mock_server_expect_fail(
    server_cfg: Arc<ServerConfig>,
    attempts: usize,
) -> (String, TlsObservation) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let observed = Arc::new(Mutex::new(Vec::new()));

    tokio::spawn(async move {
        for _ in 0..attempts {
            if let Ok((tcp, _)) = listener.accept().await {
                let res = acceptor.accept(tcp).await;
                assert!(res.is_err(), "weak TLS handshake must fail");
            }
        }
    });

    (format!("https://{addr}"), observed)
}

async fn read_http_request_generic<S>(stream: &mut S) -> RecordedRequest
where
    S: tokio::io::AsyncRead + Unpin,
{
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

fn build_tls_server_config(
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = kx_groups;
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .unwrap(),
    )
}

fn build_loopback_pki() -> (
    RootCertStore,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let rng = SystemRandom::new();
    let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let ca_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng).unwrap();

    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let leaf_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
            .unwrap();

    let ca_cert = sign_p384_x509(
        1,
        "TitanHold Test CA",
        "TitanHold Test CA",
        ca_pair.public_key().as_ref(),
        true,
        &ca_pair,
        &rng,
    );
    let leaf_cert = sign_p384_x509(
        2,
        "TitanHold Test CA",
        "localhost",
        leaf_pair.public_key().as_ref(),
        false,
        &ca_pair,
        &rng,
    );

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.clone()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));
    (roots, vec![leaf_cert, ca_cert], key)
}

fn sign_p384_x509(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    pubkey_sec1: &[u8],
    is_ca: bool,
    signer: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> CertificateDer<'static> {
    let sig_alg = der_seq(&[&der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03])]);
    let version = der_explicit(0, &der_integer(&[2]));
    let serial_der = der_integer(&[serial]);
    let issuer = der_cn(issuer_cn);
    let subject = der_cn(subject_cn);
    let validity = der_seq(&[
        &der_tag(0x17, b"200101000000Z"),
        &der_tag(0x17, b"491231235959Z"),
    ]);
    let spki = der_seq(&[
        &der_seq(&[
            &der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            &der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
        ]),
        &der_bit_string(pubkey_sec1),
    ]);

    let mut exts = Vec::new();
    let bc_val = if is_ca {
        der_seq(&[&der_tag(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x13], true, &bc_val));

    let ku_bits = if is_ca {
        der_tag(0x03, &[0x01, 0x04])
    } else {
        der_tag(0x03, &[0x07, 0x80])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x0f], true, &ku_bits));

    if !is_ca {
        let eku = der_seq(&[&der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &eku));

        let san = der_seq(&[
            &der_tag(0x82, b"localhost"),
            &der_tag(0x87, &[127, 0, 0, 1]),
        ]);
        exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &san));
    }

    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let extensions = der_explicit(3, &der_seq(&ext_refs));

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &extensions,
    ]);
    let sig = signer.sign(rng, &tbs).unwrap();
    let cert_bytes = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);
    CertificateDer::from(cert_bytes)
}

fn der_tag(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap());
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tag(0x30, &body)
}

fn der_explicit(idx: u8, inner: &[u8]) -> Vec<u8> {
    der_tag(0xa0 | idx, inner)
}

fn der_integer(val: &[u8]) -> Vec<u8> {
    der_tag(0x02, val)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tag(0x06, oid)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tag(0x03, &body)
}

fn der_cn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[&der_oid(&[0x55, 0x04, 0x03]), &der_tag(0x0c, cn.as_bytes())]);
    let rdn = der_tag(0x31, &atv);
    der_seq(&[&rdn])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let oct = der_tag(0x04, value);
    if critical {
        let crit = der_tag(0x01, &[0xff]);
        der_seq(&[&oid_der, &crit, &oct])
    } else {
        der_seq(&[&oid_der, &oct])
    }
}
