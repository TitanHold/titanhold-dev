#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use chrono::{TimeZone, Utc};
use proptest::prelude::*;
use titanhold_intel_proto::{
    format_ops_host_summary, sanitize_attributes, scrub_secret_tokens, validate_node_id,
    AccessTokenFile, AgentHeartbeatRequest, AgentPairRequest, AgentPairResult, AgentStatus,
    AntigravityStatus, ClaimNextTaskRequest, CloudflareTunnelStatus, HarnessCredentials,
    HarnessType, HeartbeatPayload, HostOsFamily, HypervisorKind, ModelFamily, NodeIdentity,
    ProtoError, ReportTaskProgressRequest, ServiceHealth, SystemMetrics, TaskReportStatus,
    MAX_HOST_SUMMARY_CHARS, PROTOCOL_VERSION,
};

fn lower_alnum_char() -> impl Strategy<Value = char> {
    prop_oneof![prop::char::range('a', 'z'), prop::char::range('0', '9'),]
}

fn interior_node_char() -> impl Strategy<Value = char> {
    prop_oneof![
        prop::char::range('a', 'z'),
        prop::char::range('0', '9'),
        Just('.'),
        Just('_'),
        Just('-'),
    ]
}

fn valid_node_id_strategy() -> impl Strategy<Value = String> {
    (
        lower_alnum_char(),
        prop::collection::vec(interior_node_char(), 0..=61),
        lower_alnum_char(),
    )
        .prop_filter_map("no consecutive dots", |(first, mid, last)| {
            let mut s = String::with_capacity(2 + mid.len());
            s.push(first);
            for ch in mid {
                s.push(ch);
            }
            s.push(last);
            if s.contains("..") {
                None
            } else {
                Some(s)
            }
        })
}

fn hypervisor_strategy() -> impl Strategy<Value = HypervisorKind> {
    prop_oneof![
        Just(HypervisorKind::HyperV),
        Just(HypervisorKind::Kvm),
        Just(HypervisorKind::AppleVz),
        Just(HypervisorKind::Qemu),
        Just(HypervisorKind::Unknown),
    ]
}

fn host_os_strategy() -> impl Strategy<Value = HostOsFamily> {
    prop_oneof![
        Just(HostOsFamily::Windows),
        Just(HostOsFamily::Linux),
        Just(HostOsFamily::MacOs),
        Just(HostOsFamily::Unknown),
    ]
}

fn service_health_strategy() -> impl Strategy<Value = ServiceHealth> {
    prop_oneof![
        Just(ServiceHealth::Active),
        Just(ServiceHealth::Inactive),
        Just(ServiceHealth::Failed),
        Just(ServiceHealth::NotInstalled),
        Just(ServiceHealth::Unknown),
    ]
}

fn harness_type_strategy() -> impl Strategy<Value = HarnessType> {
    prop_oneof![
        Just(HarnessType::Agy),
        Just(HarnessType::AntigravitySdk),
        Just(HarnessType::GeminiCli),
        Just(HarnessType::GeminiApi),
        Just(HarnessType::Claude),
        Just(HarnessType::Opencode),
        Just(HarnessType::Hermes),
        Just(HarnessType::Cli),
    ]
}

fn model_family_strategy() -> impl Strategy<Value = ModelFamily> {
    prop_oneof![
        Just(ModelFamily::Google),
        Just(ModelFamily::Anthropic),
        Just(ModelFamily::Openai),
        Just(ModelFamily::OpenWeights),
        Just(ModelFamily::Other),
    ]
}

proptest! {
    #[test]
    fn valid_generated_node_ids_always_pass(id in valid_node_id_strategy()) {
        prop_assert_eq!(validate_node_id(&id), Ok(()));
    }

    #[test]
    fn invalid_length_node_ids_fail_with_length_error(
        short in prop::collection::vec(lower_alnum_char(), 0..=1),
        long_tail in prop::collection::vec(lower_alnum_char(), 64..=96),
    ) {
        let short_id: String = short.into_iter().collect();
        let long_id: String = long_tail.into_iter().collect();
        prop_assert_eq!(validate_node_id(&short_id), Err(ProtoError::InvalidNodeIdLength));
        prop_assert_eq!(validate_node_id(&long_id), Err(ProtoError::InvalidNodeIdLength));
    }

    #[test]
    fn dotdot_inside_valid_boundaries_fails_with_sequence_error(
        first in lower_alnum_char(),
        prefix in prop::collection::vec(lower_alnum_char(), 0..=20),
        suffix in prop::collection::vec(lower_alnum_char(), 0..=20),
        last in lower_alnum_char(),
    ) {
        let mut id = String::new();
        id.push(first);
        id.extend(prefix);
        id.push_str("..");
        id.extend(suffix);
        id.push(last);
        prop_assert_eq!(validate_node_id(&id), Err(ProtoError::InvalidNodeIdSequence));
    }

    #[test]
    fn scrub_secret_tokens_is_idempotent_and_redacts_embedded_secrets(
        prefix_kind in prop_oneof![
            Just(("eyJ", 7usize)),
            Just(("cf_", 3usize)),
            Just(("sk-", 3usize)),
            Just(("thp_", 4usize)),
            Just(("thk_", 4usize)),
        ],
        body in "[A-Za-z0-9_-]{8,24}",
        before in "[^A-Za-z0-9_.-]{0,8}",
        after in "[^A-Za-z0-9_.-]{0,8}",
    ) {
        let (tok_prefix, _min_rest) = prefix_kind;
        let secret = format!("{tok_prefix}{body}");
        let line = format!("{before}{secret}{after}");
        let scrubbed_once = scrub_secret_tokens(&line);
        let scrubbed_twice = scrub_secret_tokens(&scrubbed_once);

        prop_assert_eq!(&scrubbed_once, &scrubbed_twice);
        prop_assert!(!scrubbed_once.contains(&secret));
        prop_assert!(scrubbed_once.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_attributes_is_idempotent_and_counts_actual_redactions(
        entries in prop::collection::btree_map("[a-z0-9_]{1,20}", ".{0,40}", 0..16),
        secret_suffix in "[A-Za-z0-9_-]{8,16}",
    ) {
        let mut attrs: BTreeMap<String, String> = entries;
        attrs.insert("api_token".to_string(), format!("val_{secret_suffix}"));
        attrs.insert("note".to_string(), format!("bearer thk_{secret_suffix}"));

        let first_count = sanitize_attributes(&mut attrs);
        prop_assert!(first_count >= 2);
        prop_assert_eq!(attrs.get("api_token").map(String::as_str), Some("[REDACTED]"));
        prop_assert_eq!(attrs.get("note").map(String::as_str), Some("[REDACTED]"));

        let snapshot = attrs.clone();
        let second_count = sanitize_attributes(&mut attrs);
        prop_assert_eq!(second_count, 0);
        prop_assert_eq!(attrs, snapshot);
    }

    #[test]
    fn host_summary_never_exceeds_140_chars(
        node_id in ".{0,200}",
        hypervisor in hypervisor_strategy(),
        host_os in host_os_strategy(),
        tpm2_present in any::<bool>(),
        secure_boot_enabled in prop::option::of(any::<bool>()),
        load_avg_1m in prop::option::of(prop::num::f64::ANY),
        mem_total_bytes in any::<u64>(),
        mem_available_bytes in any::<u64>(),
        service_state in service_health_strategy(),
        ha_connections in prop::option::of(any::<u32>()),
        daemon_state in service_health_strategy(),
    ) {
        let snap = HeartbeatPayload {
            schema_version: PROTOCOL_VERSION.to_string(),
            seq: 1,
            sent_at: Utc.timestamp_opt(1_767_139_200, 0).single().unwrap(),
            agent_version: "0.1.0-alpha.1".to_string(),
            identity: NodeIdentity {
                node_id,
                hostname: "host".to_string(),
                environment: "dev".to_string(),
                hypervisor,
                host_os,
                arch: "x86_64".to_string(),
                tpm2_present,
                secure_boot_enabled,
            },
            system: SystemMetrics {
                uptime_secs: Some(42),
                load_avg_1m,
                load_avg_5m: None,
                load_avg_15m: None,
                mem_total_bytes,
                mem_available_bytes,
                root_disk_total_bytes: None,
                root_disk_avail_bytes: None,
                workspace_disk_avail_bytes: None,
            },
            cloudflare: CloudflareTunnelStatus {
                service_state,
                metrics_reachable: true,
                ha_connections,
                ssh_ca_configured: true,
            },
            antigravity: AntigravityStatus {
                agy_installed: true,
                agy_version: None,
                remote_control_daemon_state: daemon_state,
                remote_control_instance_name: None,
                sdk_venv_ready: true,
                git_sha256_capable: true,
                active_agy_processes: 0,
            },
            spool_depth: 0,
        };

        let summary = format_ops_host_summary(&snap);
        prop_assert!(summary.chars().count() <= MAX_HOST_SUMMARY_CHARS);
    }

    #[test]
    fn credential_structs_redact_secrets_in_debug_and_roundtrip_json(
        agent_id in valid_node_id_strategy(),
        secret in "[A-Za-z0-9_-]{12,32}",
        harness_type in harness_type_strategy(),
        model_family in model_family_strategy(),
    ) {
        let token_file = AccessTokenFile {
            client_id: format!("cid_{secret}"),
            client_secret: format!("csec_{secret}"),
        };
        let token_dbg = format!("{token_file:?}");
        prop_assert!(!token_dbg.contains(&secret));
        let token_rt: AccessTokenFile =
            serde_json::from_str(&serde_json::to_string(&token_file).unwrap()).unwrap();
        prop_assert_eq!(token_file, token_rt);

        let creds = HarnessCredentials {
            agent_id: agent_id.clone(),
            agent_key: format!("thk_{secret}"),
            harness_type,
            model_family,
        };
        let creds_dbg = format!("{creds:?}");
        prop_assert!(!creds_dbg.contains(&secret));
        let creds_rt: HarnessCredentials =
            serde_json::from_str(&serde_json::to_string(&creds).unwrap()).unwrap();
        prop_assert_eq!(creds, creds_rt);

        let pair_req = AgentPairRequest::new(format!("thp_{secret}"), None, vec![]);
        let pair_req_dbg = format!("{pair_req:?}");
        prop_assert!(!pair_req_dbg.contains(&secret));

        let pair_res = AgentPairResult {
            agent_id: agent_id.clone(),
            agent_key: format!("thk_{secret}"),
            key_prefix: "thk_redacted".to_string(),
            harness_type,
            model_family,
            capabilities: vec!["rust".to_string()],
            paired_at_iso: "2026-12-31T00:00:00Z".to_string(),
        };
        let pair_res_dbg = format!("{pair_res:?}");
        prop_assert!(!pair_res_dbg.contains(&secret));

        let hb_req = AgentHeartbeatRequest::new(
            agent_id.clone(),
            format!("thk_{secret}"),
            Some(AgentStatus::Online),
            Some(95),
            None,
            None,
        );
        let hb_req_dbg = format!("{hb_req:?}");
        prop_assert!(!hb_req_dbg.contains(&secret));

        let claim_req = ClaimNextTaskRequest::new(agent_id.clone(), format!("thk_{secret}"), true);
        let claim_req_dbg = format!("{claim_req:?}");
        prop_assert!(!claim_req_dbg.contains(&secret));

        let report_req = ReportTaskProgressRequest::new(
            "task-1".to_string(),
            agent_id,
            format!("thk_{secret}"),
            TaskReportStatus::Done,
            Some(100),
            "done".to_string(),
            None,
            None,
            vec![],
        );
        let report_req_dbg = format!("{report_req:?}");
        prop_assert!(!report_req_dbg.contains(&secret));
    }
}
