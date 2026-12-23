use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tempfile::TempDir;
use titanhold_devd::client::{compute_hmac_sha256_header, sha256_hex, ClientError, IntelClient};
use titanhold_devd::collector::collect_snapshot;
use titanhold_devd::config::{NodeConfig, RuntimeSecrets};
use titanhold_devd::directives::execute_directive;
use titanhold_devd::spool::{DiskSpool, SpoolEnvelope};
use titanhold_intel_proto::{
    ControlDirective, DirectiveAction, HeartbeatResponse, HEADER_CONTENT_SHA256, HEADER_PROTOCOL,
    HEADER_SIGNATURE, PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

type MockResponse = (&'static str, String, Vec<(&'static str, &'static str)>);

async fn spawn_mock_intel(
    responses: Vec<MockResponse>,
) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        for (status_line, body, extra_headers) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            recorded_clone.lock().unwrap().push(req);

            let mut head = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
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

fn test_config(base_url: String, spool_dir: std::path::PathBuf) -> NodeConfig {
    let mut cfg = NodeConfig {
        node_id: "titanhold-test-01".to_string(),
        environment: "test".to_string(),
        intel_base_url: base_url,
        allow_insecure_loopback: true,
        spool_dir,
        max_spool_entries: 16,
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
async fn heartbeat_sends_access_headers_signatures_and_executes_directives() {
    let tmp = TempDir::new().unwrap();
    let hb_resp = HeartbeatResponse {
        acknowledged: true,
        server_time: Utc::now(),
        next_interval_secs: Some(30),
        directives: vec![
            ControlDirective {
                directive_id: "d-ping".to_string(),
                issued_at: Utc::now(),
                action: DirectiveAction::Ping,
            },
            ControlDirective {
                directive_id: "d-tools".to_string(),
                issued_at: Utc::now(),
                action: DirectiveAction::VerifyToolchain,
            },
        ],
    };
    let hb_resp_json = serde_json::to_string(&hb_resp).unwrap();

    let (base_url, recorded) = spawn_mock_intel(vec![
        ("200 OK", hb_resp_json, vec![]),
        ("200 OK", "{}".to_string(), vec![]),
        ("200 OK", "{}".to_string(), vec![]),
    ])
    .await;

    let cfg = test_config(base_url, tmp.path().to_path_buf());
    let secrets = test_secrets();
    let client = IntelClient::new(&cfg, secrets.clone()).unwrap();

    let snapshot = collect_snapshot(&cfg, 7, 0).await;
    let resp = client.send_heartbeat(&snapshot).await.unwrap();
    assert!(resp.acknowledged);
    assert_eq!(resp.directives.len(), 2);

    for directive in &resp.directives {
        let (_report, event) = execute_directive(&cfg, directive, true).await;
        client.send_event(&event).await.unwrap();
    }

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(
        reqs[0].path,
        "/api/v1/dev-nodes/titanhold-test-01/heartbeat"
    );
    assert_eq!(reqs[1].path, "/api/v1/dev-nodes/titanhold-test-01/events");
    assert_eq!(reqs[2].path, "/api/v1/dev-nodes/titanhold-test-01/events");

    let h0 = &reqs[0].headers;
    assert_eq!(h0["cf-access-client-id"], secrets.cf_access_client_id);
    assert_eq!(
        h0["cf-access-client-secret"],
        secrets.cf_access_client_secret
    );
    assert_eq!(h0[&HEADER_PROTOCOL.to_ascii_lowercase()], PROTOCOL_VERSION);
    assert_eq!(
        h0[&HEADER_CONTENT_SHA256.to_ascii_lowercase()],
        sha256_hex(&reqs[0].body)
    );
    assert_eq!(
        h0[&HEADER_SIGNATURE.to_ascii_lowercase()],
        compute_hmac_sha256_header(
            secrets.hmac_key.as_deref().unwrap().as_bytes(),
            &reqs[0].body
        )
    );
}

#[tokio::test]
async fn rejects_cloudflare_access_redirect_without_following() {
    let tmp = TempDir::new().unwrap();
    let (base_url, recorded) = spawn_mock_intel(vec![(
        "302 Found",
        String::new(),
        vec![(
            "Location",
            "https://example.cloudflareaccess.com/cdn-cgi/access/login",
        )],
    )])
    .await;

    let cfg = test_config(base_url, tmp.path().to_path_buf());
    let client = IntelClient::new(&cfg, test_secrets()).unwrap();
    let snapshot = collect_snapshot(&cfg, 1, 0).await;

    let err = client.send_heartbeat(&snapshot).await.unwrap_err();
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
async fn offline_failure_spools_and_recovers_on_reconnect() {
    let tmp = TempDir::new().unwrap();
    let spool = DiskSpool::open(tmp.path().join("spool"), 16).unwrap();

    // Closed port simulates offline state.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let dead_cfg = test_config(format!("http://{dead_addr}"), tmp.path().join("spool"));
    let dead_client = IntelClient::new(&dead_cfg, test_secrets()).unwrap();
    let snapshot = collect_snapshot(&dead_cfg, 1, 0).await;

    assert!(dead_client.send_heartbeat(&snapshot).await.is_err());
    spool
        .enqueue(&SpoolEnvelope::Heartbeat(Box::new(snapshot)))
        .unwrap();
    assert_eq!(spool.depth(), 1);

    // Reconnect against healthy mock server and flush.
    let ok_resp = serde_json::to_string(&HeartbeatResponse {
        acknowledged: true,
        server_time: Utc::now(),
        next_interval_secs: None,
        directives: vec![],
    })
    .unwrap();
    let (live_url, recorded) = spawn_mock_intel(vec![("200 OK", ok_resp, vec![])]).await;
    let live_cfg = test_config(live_url, tmp.path().join("spool"));
    let live_client = IntelClient::new(&live_cfg, test_secrets()).unwrap();

    for (path, env) in spool.peek_oldest(10).unwrap() {
        if let SpoolEnvelope::Heartbeat(hb) = env {
            live_client.send_heartbeat(&hb).await.unwrap();
            spool.remove(&path).unwrap();
        }
    }

    assert_eq!(spool.depth(), 0);
    assert_eq!(recorded.lock().unwrap().len(), 1);
}
