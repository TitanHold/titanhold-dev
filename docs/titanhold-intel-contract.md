# TitanHold-Intel Integration Contract (Live `https://ops.titanhold.ca`)

This document describes the live production API of **`titanhold-intel`** (Cloudflare Worker at **`https://ops.titanhold.ca`**, D1 database `DOCS_DB`, Durable Object `BuilderWatchdogDO`, and Access app `titanhold-intel-protected`) and how `titanhold-devd` integrates with it.

Machine-readable JSON Schemas:
- [`schemas/heartbeat.v1.schema.json`](../schemas/heartbeat.v1.schema.json) (`agent_heartbeat`)
- [`schemas/task-report.v1.schema.json`](../schemas/task-report.v1.schema.json) (`report_task_progress`)

## 1. Authentication & Cloudflare Access

Every request targets `https://ops.titanhold.ca` with a **Cloudflare Access Service Token** authorized by a `Service Auth` policy (never follow `302` redirects to `*.cloudflareaccess.com`):

```http
CF-Access-Client-Id: <CLIENT_ID>
CF-Access-Client-Secret: <CLIENT_SECRET>
X-TitanHold-Protocol: titanhold-intel.ops-hub.v1
X-TitanHold-Content-SHA256: <lowercase-hex-sha256-of-raw-body>
X-TitanHold-Signature: hmac-sha256=<lowercase-hex-hmac-sha256-of-raw-body>   # optional
User-Agent: titanhold-devd/0.1.0-alpha.1
Content-Type: application/json
```

> **Important:** Never send a browser `Origin` header (`ops.titanhold.ca/mcp` rejects any `Origin` header with HTTP `403`, and `/api/actions` rejects cross-origin `Origin` headers with `403`).

## 2. Live `POST /api/actions` Multiplexer

All harness pairing, heartbeat, and task coordination calls go to `POST https://ops.titanhold.ca/api/actions`:

| `action` | Purpose | Key Fields |
| :--- | :--- | :--- |
| `agent_pair` | Redeem a 15-minute single-use `thp_*` pairing code once | `pairing_code`, `host_summary`, `capabilities` -> returns `paired.agentKey` (`thk_*`) once |
| `agent_heartbeat` | Record live node status & posture in `paired_agents` | `agent_id`, `agent_key`, `status`, `quota_pct`, `host_summary` (`<= 140` chars), `current_task_id` |
| `claim_next_task` | Atomically claim (or peek with `claim: false`) next eligible task | `agent_id`, `agent_key`, `claim`, optional `lease_ttl_ms`, `task_kinds`, `privacy_tiers`, `allow_idle_patrol` |
| `report_task_progress` | Report progress, completion (`done`), `review_needed`, `blocked`, `released`, or `failed` | `task_id`, `agent_id`, `agent_key`, `status`, `progress_pct`, `summary`, `commit_sha64`, `pr_url`, `artifacts` |

Allowed `agent_id` / `node_id` format (`AGENT_ID_RE`): length `2..=63`, starts/ends with `[a-z0-9]`, interior `[a-z0-9._-]`, no `".."`.

Accepted `harness_type` values: `agy`, `antigravity-sdk`, `gemini-cli`, `gemini-api`, `claude`, `opencode`, `hermes`, `cli`.
Accepted `model_family` values: `google`, `anthropic`, `openai`, `open-weights`, `other`.

### Compact `host_summary` Format (`<= 140` chars)

`titanhold_intel_proto::format_ops_host_summary` formats guest posture concisely for `paired_agents.host_summary`:

```text
titanhold-hv-01 (hyper_v/windows; U24.04; tpm2=1 sb=1; load=0.15 mem=6.1/8.0G cf=4ha agy=active)
```

## 3. Optional `BuilderWatchdogDO` VM Lease Endpoints

When `watchdog_enabled = true`, `titanhold-devd run` tracks the VM lifetime against `BuilderWatchdogDO` (TTL clamped `900..=86400` seconds):

- `POST /watchdog/lease/acquire` — `{ lease_id, vm_name, project_id, zone, owner, ttl_ms }`
- `POST /watchdog/lease/heartbeat` — `{ lease_id, ttl_ms }`
- `POST /watchdog/lease/release` — `{ lease_id }` (invoked on clean `SIGINT`/`SIGTERM` shutdown)

## 4. Streamable HTTP MCP (`POST /mcp`) via `titanhold-devd mcp-stdio`

`ops.titanhold.ca/mcp` serves stateless Streamable HTTP MCP (JSON or `text/event-stream`). Register `titanhold-devd mcp-stdio` in `~/.gemini/config/mcp_config.json` with zero secrets:

```json
{
  "mcpServers": {
    "titanhold-intel": {
      "command": "/usr/local/bin/titanhold-devd",
      "args": ["mcp-stdio", "--config", "/etc/titanhold-dev/node.toml"]
    }
  }
}
```

The bridge automatically:
- Sends `Accept: application/json, text/event-stream` and omits `Origin`.
- Injects `agent_id`/`agent_key` from `0600 ~/.config/titanhold/harness-key.json` into `titanhold_agent_pair`, `titanhold_task_next`, and `titanhold_task_report` calls when `pairing_code` is absent.
- Saves `thk_*` atomically to `0600 harness-key.json` and replaces `agentKey` with `[SAVED_TO_0600_HARNESS_KEY_FILE]` on pairing responses.

## 5. Mandatory Governance Boundaries

- **Restricted Private Repositories:** CI `workflow_run` metadata, one-way workstation heartbeats, and workstation-pinned tasks ONLY (`target_agent != "any"`, never cloud API runners).
- **Cross-Family Verification:** Never review or verify work from your own `model_family` or `exclude_agent`.
