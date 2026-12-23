# TitanHold-Intel Integration Contract (`titanhold-intel.dev-node.v1`)

This document defines the HTTP API contract between `titanhold-devd` running inside each **TitanHold-Dev** VM and the **TitanHold-Intel** Cloudflare Worker backend.

Machine-readable JSON Schemas:
- [`schemas/heartbeat.v1.schema.json`](../schemas/heartbeat.v1.schema.json)
- [`schemas/event.v1.schema.json`](../schemas/event.v1.schema.json)

## 1. Authentication & Cloudflare Access

Every request from `titanhold-devd` goes to an Access-protected hostname using a **Cloudflare Access Service Token**:

```http
CF-Access-Client-Id: <CLIENT_ID>
CF-Access-Client-Secret: <CLIENT_SECRET>
X-TitanHold-Protocol: titanhold-intel.dev-node.v1
X-TitanHold-Content-SHA256: <lowercase-hex-sha256-of-raw-body>
X-TitanHold-Signature: hmac-sha256=<lowercase-hex-hmac-sha256-of-raw-body>   # optional
Content-Type: application/json
```

> **CRITICAL — Reusable `Service Auth` Policy:** Attach a reusable Cloudflare Access policy with action **`Service Auth`** (not `Allow`) that includes the node's Service Token. If Access instead responds with HTTP `302` redirecting to `*.cloudflareaccess.com`, `titanhold-devd` refuses to follow the redirect and logs `UnexpectedRedirect` so credentials are never leaked cross-origin.

## 2. Endpoints

### `POST /api/v1/dev-nodes/{node_id}/heartbeat`

- `node_id` matches `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`.
- Request body: `HeartbeatPayload` (`schemas/heartbeat.v1.schema.json`).
- Response body (`200 OK`):

```json
{
  "acknowledged": true,
  "server_time": "2026-12-23T04:00:00Z",
  "next_interval_secs": 60,
  "directives": [
    {
      "directive_id": "dir-20261223-001",
      "issued_at": "2026-12-23T04:00:00Z",
      "action": { "type": "verify_toolchain" }
    }
  ]
}
```

### `POST /api/v1/dev-nodes/{node_id}/events`

- Request body: `TelemetryEvent` (`schemas/event.v1.schema.json`).
- Response: `200 OK` or `202 Accepted`.

## 3. Allowlisted Control Directives

`titanhold-devd` only executes four statically compiled actions (no arbitrary shell execution):

| `action.type` | Behavior |
| :--- | :--- |
| `ping` | Returns `pong` event confirming end-to-end heartbeat + directive delivery. |
| `collect_diagnostics` | Samples hypervisor, TPM2, Secure Boot, `cloudflared`, and `agy` daemon state. |
| `verify_toolchain` | Verifies `git`, `rustc`, `python3`, `node`, `cf`, `cloudflared`, and `agy` versions. |
| `restart_agy_remote_control` | Runs `systemctl --user --machine=<agy_user>@.host restart antigravity-cli-daemon.service`. |

## 4. Reference Worker Configuration (`cf` CLI)

When implementing the `TitanHold-Intel` ingestion Worker in its own repository, use the **`cf` CLI** and typed `cloudflare.config.ts` (do **not** use Wrangler for new Workers projects):

```ts
// cloudflare.config.ts (reference for TitanHold-Intel Worker)
import { defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  name: "titanhold-intel-dev-nodes",
  compatibilityDate: "2026-12-23",
  compatibilityFlags: ["nodejs_compat"],
  entrypoint,
  observability: {
    enabled: true,
    traces: {
      enabled: true,
    },
  },
});
```

Server-side verification recommendations:
- Verify `X-TitanHold-Protocol === "titanhold-intel.dev-node.v1"`.
- Recompute SHA-256 and (when configured) verify `X-TitanHold-Signature` using constant-time Web Crypto `crypto.subtle.verify`.
- Validate `node_id` in the URL path equals `payload.identity.node_id` (or `payload.node_id`).
- Store per-node latest state in D1 or Durable Objects and stream historical events via Queues or K2/Basin if retention analytics are needed.
- Store HMAC keys as Worker secrets (via `npx wrangler secret put` or `cf deploy --secrets-file`), never in source config.
