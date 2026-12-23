---
name: cloudflare-tunnel-onboarding
description: >-
  Onboards a TitanHold-Dev guest VM to Cloudflare Tunnel and Cloudflare Access
  Service Tokens with zero inbound LAN ports and optional SSH CA trust.
  Use when generating tunnel/service-token credentials, running enroll-node.sh,
  or debugging 302 Access redirects or cloudflared metrics.
---

# Cloudflare Tunnel & Access Onboarding

Use the `cf` CLI (not Wrangler) when inspecting or managing Cloudflare resources for TitanHold-Dev.

## Prerequisites

- A remotely managed, token-based Cloudflare Tunnel created for the node (`TUNNEL_TOKEN`).
- A Cloudflare Access Service Token (`CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`) bound via a **reusable `Service Auth` policy** (not an `Allow` policy) on the `TitanHold-Intel` ingestion application.
- Optional: Cloudflare SSH CA public key if using Zero Trust Infrastructure Access short-lived SSH certificates.

## Steps

1. **Never pass secrets on CLI argv or commit them.** Supply `TUNNEL_TOKEN`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, and optional `TITANHOLD_INTEL_HMAC_KEY` via environment or interactive silent prompts to [enroll-node.sh](../../../guest/scripts/enroll-node.sh):
   ```bash
   sudo /opt/titanhold-dev/guest/scripts/enroll-node.sh \
     --node-id <node-id> \
     --intel-url https://<intel-host> \
     --host-os <windows|linux|mac_os> \
     --environment dev \
     --ssh-ca-file /path/to/cloudflare_ssh_ca.pub
   ```
2. **Verify permissions**:
   - `/etc/titanhold-dev/node.toml` is `0640` (`root:titanhold`) and contains no secrets.
   - `/etc/titanhold-dev/secrets.env` is `0600` (`root:root`).
3. **Verify tunnel and metrics**:
   ```bash
   systemctl status titanhold-cloudflared.service
   curl -fsS http://127.0.0.1:20241/metrics | grep cloudflared_tunnel_ha_connections
   ```
4. **Verify Access policy behavior**: If `titanhold-devd` logs `UnexpectedRedirect` (`302` to `*.cloudflareaccess.com`), the Access policy is missing a `Service Auth` rule matching the Service Token.
