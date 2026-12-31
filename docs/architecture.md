# TitanHold-Dev Architecture & Trust Boundaries

## 1. Design Goals

TitanHold-Dev provides reproducible, ephemeral-friendly **Ubuntu 24.04 LTS** headless developer VMs with identical Antigravity, Rust, Python, Node.js, Git (2.41+ SHA-256), and Cloudflare tooling across Windows, Linux, and macOS hosts — integrated directly with an **Ops Hub** control plane (example default `https://ops.example.com`).

## 2. Trust Boundaries

| Boundary | Control |
| :--- | :--- |
| **Host <-> Guest** | No default host home mounts (`mounts: []` on Lima; no Enhanced Session drive mapping required on Hyper-V). SSH agent forwarding disabled (`AllowAgentForwarding no`, `ssh.forwardAgent: false`). |
| **OpenSSH Transport & Auth** | `bootstrap-ubuntu2404.sh` probes `sshd -Q kex` to prioritize `mlkem768x25519-sha256` (OpenSSH 9.9+), `sntrup761x25519-sha512` (`@openssh.com` on 9.6p1), `ecdh-sha2-nistp521`, and `ecdh-sha2-nistp384` (dropping standalone `curve25519-sha256` and `ecdh-sha2-nistp256`), enforces an ECDSA P-521 host key (`ssh-keygen -t ecdsa -b 521`), and prefers `ecdsa-sha2-nistp521` / `ecdsa-sha2-nistp384` in `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, and `CASignatureAlgorithms` while preserving `*-cert-v01@openssh.com` and CA signature algorithms for `/etc/ssh/cloudflare_ssh_ca.pub`. |
| **LAN <-> Guest** | `ufw` defaults to `deny incoming`, `allow outgoing`. Zero inbound ports required for operation. |
| **Guest <-> Cloudflare Edge** | Outbound `cloudflared` tunnel using `TUNNEL_TOKEN` from `0600` `EnvironmentFile` (never visible in `/proc/<pid>/cmdline`). |
| **Guest <-> Ops Hub (`ops.example.com`)** | HTTPS only (loopback HTTP allowed exclusively in local tests with `allow_insecure_loopback = true`). Requests carry `CF-Access-Client-Id`, `CF-Access-Client-Secret`, `X-TitanHold-Content-SHA256`, optional `X-TitanHold-Signature`, and NO `Origin` header. Redirects are rejected (`Policy::none()`). |
| **LLM Context <-> Credentials** | `titanhold-devd mcp-stdio` keeps `CF-Access-*` and `thk_*` keys strictly inside `0600` files; newly issued `thk_*` keys from `titanhold_agent_pair` are saved atomically (`0600`) and scrubbed from stdout JSON-RPC responses before reaching LLM context. |
| **In-Guest `agy` Sandbox** | Scoped AppArmor 4.0 profile (`/etc/apparmor.d/titanhold-agy`, `flags=(unconfined) { userns, }`) grants unprivileged user namespaces exclusively to root-owned `/usr/local/bin/agy` (`0755 root:root`) so `agy` `'auto'` mode sandboxing works while keeping Ubuntu 24.04's global `kernel.apparmor_restrict_unprivileged_userns = 1` hardening enabled. |
| **Restricted Repo Isolation** | Monitoring-only CI metadata, one-way workstation heartbeats, and workstation-pinned local tasks (`target_agent != "any"`, never cloud API runners) for restricted private repositories. Zero PAT code reads, diffs, docs indexing, or R2 code archives. |

## 3. Boot Integrity Posture

- **Hyper-V Gen 2 (Priority 1):** UEFI firmware, Secure Boot enabled with `MicrosoftUEFICertificateAuthority`, vTPM 2.0 enabled via local key protector, pre-first-boot checkpoint created automatically.
- **KVM / libvirt (Priority 2):** OVMF UEFI firmware and `swtpm` emulated TPM 2.0 (`tpm-crb`).
- **macOS `Virtualization.framework` (Priority 3):** Lima `vmType: "vz"` isolation with clean Ubuntu 24.04 cloud images.

`titanhold-devd` samples `tpm2_present` (`/dev/tpmrm0` or `/dev/tpm0`), EFI `SecureBoot-*`, load average, memory, `cloudflared` HA connections, and `antigravity-cli-daemon` state and compacts them into the `<= 140`-char `host_summary` sent on every `agent_heartbeat`.

## 4. Secret Handling

| Secret | Storage | Consumer |
| :--- | :--- | :--- |
| `TUNNEL_TOKEN` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`) | `titanhold-cloudflared.service` (`EnvironmentFile`) |
| `CF_ACCESS_CLIENT_ID` / `SECRET` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`) & `~/.config/titanhold/access-token-mcp.json` (`0600 titanhold`) | `titanhold-devd` (`run`, `pair`, `task`, `mcp-stdio`) |
| `thk_*` (`agent_key`) | `~/.config/titanhold/harness-key.json` (`0600 titanhold`) | `titanhold-devd` (`run`, `oneshot`, `task`, `mcp-stdio`) |
| `TITANHOLD_INTEL_HMAC_KEY` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`, optional) | `titanhold-devd` (`X-TitanHold-Signature`) |
| `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` | `~/.config/titanhold/cf.env` (`0600 titanhold`, optional) | Operator `cf` CLI (sourced on demand so interactive OAuth is not shadowed) |

`enroll-node.sh` passes secrets to `jq` exclusively via environment variables (`env.JQ_CID` / `env.JQ_CSEC`), never via `--arg` on CLI argv, and supports non-secret `--git-name`/`--git-email` flags with zero stored GitHub PATs (use interactive `gh auth login --git-protocol https && gh auth setup-git`). `node.toml` enforces `#[serde(deny_unknown_fields)]` so accidental secret keys fail validation.

## 5. Offline Resilience (Secret-Free Spool)

When outbound connectivity or the Ops Hub (`ops.example.com`) is unavailable, `titanhold-devd` writes `SpooledHeartbeat` / `SpooledTaskReport` entries into `/var/lib/titanhold-dev/spool` (dir `0700`, files `0600`). **No `agent_key` (`thk_*`) is ever written to disk in spool files**; `agent_id` and `agent_key` are re-attached from `0600 harness-key.json` only in memory when draining queued entries oldest-first upon reconnection.
