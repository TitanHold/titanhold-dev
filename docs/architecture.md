# TitanHold-Dev Architecture & Trust Boundaries

## 1. Design Goals

TitanHold-Dev provides reproducible, ephemeral-friendly **Ubuntu 24.04 LTS** headless developer VMs with identical Antigravity, Rust, Python, Node.js, Git (2.41+ SHA-256), and Cloudflare tooling across Windows, Linux, and macOS hosts.

## 2. Trust Boundaries

| Boundary | Control |
| :--- | :--- |
| **Host <-> Guest** | No default host home mounts (`mounts: []` on Lima; no Enhanced Session drive mapping required on Hyper-V). SSH agent forwarding disabled (`AllowAgentForwarding no`, `ssh.forwardAgent: false`). |
| **LAN <-> Guest** | `ufw` defaults to `deny incoming`, `allow outgoing`. Zero inbound ports required for operation. |
| **Guest <-> Cloudflare Edge** | Outbound `cloudflared` tunnel using `TUNNEL_TOKEN` from `0600` `EnvironmentFile` (never visible in `/proc/<pid>/cmdline`). |
| **Guest <-> TitanHold-Intel** | HTTPS only (loopback HTTP allowed exclusively in local tests with `allow_insecure_loopback = true`). Requests carry `CF-Access-Client-Id`, `CF-Access-Client-Secret`, `X-TitanHold-Content-SHA256`, and optional `X-TitanHold-Signature` (`hmac-sha256=<hex>`). Redirects are rejected (`Policy::none()`) so credentials cannot leak cross-origin. |
| **TitanHold-Intel -> Guest** | Pull-only allowlisted directives (`ping`, `collect_diagnostics`, `restart_agy_remote_control`, `verify_toolchain`). No arbitrary shell execution is exposed by the protocol. |

## 3. Boot Integrity Posture

- **Hyper-V Gen 2 (Priority 1):** UEFI firmware, Secure Boot enabled with `MicrosoftUEFICertificateAuthority`, vTPM 2.0 enabled via local key protector, pre-first-boot checkpoint created automatically.
- **KVM / libvirt (Priority 2):** OVMF UEFI firmware and `swtpm` emulated TPM 2.0 (`tpm-crb`).
- **macOS `Virtualization.framework` (Priority 3):** Lima `vmType: "vz"` isolation with clean Ubuntu 24.04 cloud images.

`titanhold-devd` reports `tpm2_present` (`/dev/tpmrm0` or `/dev/tpm0`) and EFI `SecureBoot-*` status on every heartbeat so `TitanHold-Intel` can monitor fleet posture drift.

## 4. Secret Handling

| Secret | Storage | Consumer |
| :--- | :--- | :--- |
| `TUNNEL_TOKEN` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`) | `titanhold-cloudflared.service` (`EnvironmentFile`) |
| `CF_ACCESS_CLIENT_ID` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`) | `titanhold-devd.service` (`EnvironmentFile`) |
| `CF_ACCESS_CLIENT_SECRET` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`) | `titanhold-devd.service` (`EnvironmentFile`) |
| `TITANHOLD_INTEL_HMAC_KEY` | `/etc/titanhold-dev/secrets.env` (`0600 root:root`, optional) | `titanhold-devd.service` (`EnvironmentFile`) |

Note on `DynamicUser=yes` with `EnvironmentFile`: systemd reads `EnvironmentFile` as PID 1 (`root`) before dropping privileges for `titanhold-cloudflared.service`, so `cloudflared` receives `TUNNEL_TOKEN` in its environment without requiring read permissions on `/etc/titanhold-dev/secrets.env`.

`node.toml` uses `#[serde(deny_unknown_fields)]` so accidentally placing secret keys inside it causes validation failure.

## 5. Telemetry Data Minimization

Heartbeats and events intentionally exclude:
- Prompts, chat transcripts, or source code diffs
- Environment variable values or secret files
- SSH private keys or Antigravity OAuth tokens

Before any `TelemetryEvent` is emitted or spooled, `titanhold_intel_proto::sanitize_attributes` redacts keys matching sensitive substrings (`token`, `secret`, `password`, `api_key`, `authorization`, `cookie`, `private_key`, `credential`) and values matching common credential prefixes (`eyJ`, `cf_`, `sk-`).

## 6. Offline Resilience

When outbound connectivity or `TitanHold-Intel` is temporarily unavailable, `titanhold-devd` writes envelopes into a bounded FIFO disk spool (`/var/lib/titanhold-dev/spool`, mode `0700`, files `0600`). Oldest entries are evicted once `max_spool_entries` is exceeded, and up to 16 queued entries are drained oldest-first before each heartbeat attempt upon recovery.
