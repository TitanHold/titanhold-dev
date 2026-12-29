---
name: titanhold-intel-sync
description: >-
  Validates, updates, and verifies alignment between TitanHold-Dev and the live
  TitanHold-Intel operations hub (https://ops.titanhold.ca), including
  POST /api/actions, BuilderWatchdogDO leases, POST /mcp stdio bridging,
  JSON Schemas, and loopback integration tests.
---

# TitanHold-Intel (`ops.titanhold.ca`) Sync

Follow these steps whenever modifying the `TitanHold-Intel` client, `mcp-stdio` bridge, or protocol types.

## Source of Truth Files

- Rust types & `format_ops_host_summary`: [lib.rs](../../../crates/titanhold-intel-proto/src/lib.rs)
- JSON Schemas: [heartbeat.v1.schema.json](../../../schemas/heartbeat.v1.schema.json), [task-report.v1.schema.json](../../../schemas/task-report.v1.schema.json)
- Contract docs: [titanhold-intel-contract.md](../../../docs/titanhold-intel-contract.md)
- MCP Stdio bridge: [mcp_stdio.rs](../../../crates/titanhold-devd/src/mcp_stdio.rs)
- Loopback integration test: [intel_loopback.rs](../../../crates/titanhold-devd/tests/intel_loopback.rs)

## Steps

1. Preserve `#![forbid(unsafe_code)]`, `AGENT_ID_RE` validation (`^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]$`, no `..`), `sanitize_attributes` (`thp_`/`thk_` redaction), and secret-free disk spooling.
2. Never send an `Origin` header to `/mcp` or `/api/actions`, and keep `reqwest::redirect::Policy::none()` enabled.
3. Respect live governance boundaries:
   - Restricted internal repositories remain workstation-pinned and metadata-only (`target_agent != "any"`, never cloud API runners).
   - Independent verification must always remain cross-family / cross-agent (`exclude_agent`).
4. Run full verification:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo run -p titanhold-devd -- oneshot --config schemas/node-config.example.toml --stdout-only | jq -e '.host_summary | length <= 140'
   ```
5. Do not redeploy live `titanhold-intel` Workers or modify Cloudflare Access policies without explicit owner approval; when working on Workers, use `cf` CLI and `cloudflare.config.ts`.
