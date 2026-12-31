# Hypervisor Feature & Parity Matrix

| Capability | Hyper-V Gen 2 (P1 — Windows) | KVM / libvirt (P2 — Linux) | Apple `vz` / Lima (P3 — macOS) |
| :--- | :--- | :--- | :--- |
| **Host OS** | Windows 10/11 Pro/Ent, Server 2022/2025 | Linux with KVM (`x86_64` / `arm64`) | macOS 13+ (Apple Silicon & Intel) |
| **Guest OS** | Ubuntu 24.04 LTS Server (`amd64`) | Ubuntu 24.04 LTS Server (`amd64`/`arm64`) | Ubuntu 24.04 LTS Server (`arm64`/`amd64`) |
| **Firmware** | UEFI Gen 2 | OVMF UEFI | Apple `vz` EFI |
| **Secure Boot** | On (`MicrosoftUEFICertificateAuthority`) | Configurable via OVMF `VARS` | Not applicable in Lima `vz` |
| **vTPM 2.0** | Enabled (`Enable-VMTPM`, local key protector) | Emulated (`swtpm`, `tpm-crb`) | Not exposed by default |
| **Disk Format & CoW** | Differencing VHDX (or `-IndependentDisk`) | `qcow2` backing overlay | Sparse raw disk managed by Lima |
| **Cloud-Init Transport** | Native `IMAPI2FS` `cidata.iso` on SCSI DVD | `cloud-localds` / `xorriso` / `genisoimage` ISO | Lima embedded cloud-init |
| **Host-Guest Telemetry** | Hyper-V KVP (`hv_kvp_daemon`, no SSH needed) | `qemu-guest-agent` (optional) | `limactl list` / SSH loopback |
| **Default Host File Shares** | None | None | None (`mounts: []`) |
| **Default SSH Agent Forwarding** | Disabled | Disabled | Disabled (`ssh.forwardAgent: false`) |
| **Snapshot / Checkpoint** | `TitanHold-PreFirstBoot` + `Checkpoint-TitanHoldDevVM` | `virsh snapshot-create-as` | Disk clone / Lima stop-copy |
| **Dry-Run Support** | `-WhatIf` | `--dry-run` | `--dry-run` |
| **Detected `hypervisor` Enum** | `hyper_v` | `kvm` | `apple_vz` |

## Cross-Hypervisor Parity Guarantees

All three targets converge on the same guest contract:
1. Same user (`titanhold`) with `loginctl enable-linger titanhold`
2. Same `/etc/titanhold-dev/node.toml` (`0640`) and `/etc/titanhold-dev/secrets.env` (`0600`)
3. Same hardened systemd units (`titanhold-cloudflared.service`, `titanhold-devd.service`, `agy-remote-control-ensure.service`)
4. Same hardened OpenSSH posture (`KexAlgorithms` priority `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `ecdh-sha2-nistp521`, `ecdh-sha2-nistp384`; operator keys `ssh-keygen -t ecdsa -b 521` / `id_ecdsa.pub`)
5. Same Antigravity CLI, Remote Control daemon, Python SDK venv (`/opt/titanhold-dev/venv`), Rust stable, Node.js 22 LTS + `cf` CLI, and Git 2.41+ SHA-256 toolchain
