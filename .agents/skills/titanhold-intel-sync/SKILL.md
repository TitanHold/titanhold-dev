---
name: titanhold-intel-sync
description: >-
  Validates, updates, and verifies the titanhold-intel.dev-node.v1 wire protocol,
  JSON Schemas, titanhold-devd client headers, and loopback integration tests.
  Use when integrating TitanHold-Dev with TitanHold-Intel Worker APIs or evolving
  heartbeat, event, or directive schemas.
---

# TitanHold-Intel Protocol Sync

Follow these steps whenever modifying the `TitanHold-Intel` API contract or `titanhold-devd`.

## Source of Truth Files

- Rust types & redaction: [lib.rs](../../../crates/titanhold-intel-proto/src/lib.rs)
- JSON Schemas: [heartbeat.v1.schema.json](../../../schemas/heartbeat.v1.schema.json), [event.v1.schema.json](../../../schemas/event.v1.schema.json)
- Contract docs: [titanhold-intel-contract.md](../../../docs/titanhold-intel-contract.md)
- Loopback integration test: [intel_loopback.rs](../../../crates/titanhold-devd/tests/intel_loopback.rs)

## Steps

1. Keep `#![forbid(unsafe_code)]`, `node_id` path validation (`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`), and `sanitize_attributes` intact on any new event fields.
2. Update Rust types and Draft 2020-12 JSON Schemas together.
3. Preserve redirect rejection (`reqwest::redirect::Policy::none()`) and `CF-Access-Client-Id` / `CF-Access-Client-Secret` / `X-TitanHold-Content-SHA256` / `X-TitanHold-Signature` header invariants.
4. Run full verification:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo run -p titanhold-devd -- oneshot --config schemas/node-config.example.toml --stdout-only | jq -e '.schema_version == "titanhold-intel.dev-node.v1"'
   ```
5. When deploying or inspecting the `TitanHold-Intel` Worker itself, use `cf` CLI and `cloudflare.config.ts` with `observability.enabled` and `observability.traces.enabled` set to `true`.
