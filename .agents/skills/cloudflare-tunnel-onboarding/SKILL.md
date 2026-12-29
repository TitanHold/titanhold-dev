---
name: cloudflare-tunnel-onboarding
description: >-
  Onboards a TitanHold-Dev guest VM to Cloudflare Tunnel, Cloudflare Access
  Service Tokens, and live TitanHold-Intel (ops.titanhold.ca) with zero inbound
  LAN ports and optional SSH CA trust. Use when enrolling a VM, writing 0600
  credential files, pairing via thp_* codes, or debugging 302 Access redirects.
---

# Cloudflare Tunnel & `ops.titanhold.ca` Onboarding

Use the `cf` CLI (not Wrangler) when inspecting Cloudflare resources; do **not** modify live `titanhold-intel` Worker or Access settings without explicit owner approval.

## Prerequisites

- A remotely managed, token-based Cloudflare Tunnel (`TUNNEL_TOKEN`).
- A Cloudflare Access Service Token (`CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`) covered by a `Service Auth` policy on `titanhold-intel-protected` (`https://ops.titanhold.ca`).
- A 15-minute single-use pairing code (`thp_*`) generated in `https://ops.titanhold.ca/` (**Harnesses & Tasks -> Pair an AI Harness**).
- Optional: Cloudflare SSH CA public key for Zero Trust Infrastructure Access short-lived SSH certificates.

## Steps

1. **Enroll without CLI-argv secrets** using [enroll-node.sh](../../../guest/scripts/enroll-node.sh):
   ```bash
   sudo /opt/titanhold-dev/guest/scripts/enroll-node.sh \
     --node-id <node-id> \
     --intel-url https://ops.titanhold.ca \
     --host-os <windows|linux|mac_os> \
     --environment dev \
     --git-name "<Name>" \
     --git-email "<email>" \
     --ssh-ca-file /path/to/cloudflare_ssh_ca.pub
   ```
   This writes `0640 /etc/titanhold-dev/node.toml`, `0600 /etc/titanhold-dev/secrets.env`, `0600 ~/.config/titanhold/access-token-mcp.json` (via env-fed `jq`, never `--arg`), optional `0600 ~/.config/titanhold/cf.env` (when `CLOUDFLARE_API_TOKEN` is supplied via env), non-secret global `git` defaults, and zero-secret `0600 ~/.gemini/config/mcp_config.json`.
2. **Pair, authenticate `gh`/`cf`, and start `titanhold-devd`** as `titanhold`:
   ```bash
   titanhold-devd pair --config /etc/titanhold-dev/node.toml
   sudo systemctl start titanhold-devd.service
   gh auth login --git-protocol https && gh auth setup-git
   cf auth login --no-browser && cf auth whoami   # or source ~/.config/titanhold/cf.env
   ```
3. **Verify health**:
   ```bash
   systemctl status titanhold-cloudflared.service titanhold-devd.service
   curl -fsS http://127.0.0.1:20241/metrics | grep cloudflared_tunnel_ha_connections
   titanhold-devd doctor --config /etc/titanhold-dev/node.toml
   ```
4. **Optional workspace mirror** (after `gh` and `cf` auth):
   ```bash
   /opt/titanhold-dev/guest/scripts/sync-workspace.sh --dry-run
   /opt/titanhold-dev/guest/scripts/sync-workspace.sh
   ```
   Exports accessible GitHub repos to `~/github/` (supporting `--exclude-repo <owner/repo>` or `TITANHOLD_SYNC_EXCLUDE_REPOS` to skip restricted repositories) and Cloudflare configs, Workers code, Pages, D1, KV, and R2 to `~/cloudflare/` without exporting Worker secret values or Tunnel tokens.
5. **Optional autonomous ops task worker** (installed disabled by default; enable only after `agy`, `gh`, and `cf` sign-in are verified):
   ```bash
   /opt/titanhold-dev/guest/scripts/run-ops-task.sh --peek-only
   sudo systemctl enable --now titanhold-task-worker.timer
   ```
   Tune behavior without secrets via `/etc/titanhold-dev/task-worker.env` (`TASK_WORKER_MODE`, `TASK_WORKER_TIMEOUT`, `TASK_WORKER_MIN_QUOTA_PCT`, `TASK_WORKER_ALLOW_IDLE_PATROL`).
6. **Troubleshooting `302` redirects**: If `titanhold-devd` logs `UnexpectedRedirect` (`302` to `*.cloudflareaccess.com`), the Access policy is missing a `Service Auth` rule matching the Service Token.
