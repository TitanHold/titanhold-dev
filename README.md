# TitanHold-Dev

> **Status: Alpha Groundwork — Under Active Development.**
> Interfaces, wire schemas, Packer templates, and host deployment scripts may change while `TitanHold-Intel` integration is finalized.

**TitanHold-Dev** is a hardened Ubuntu 24.04 LTS headless **Google Antigravity** development appliance deployable across local hypervisors — **Windows Hyper-V Generation 2 (Priority 1)**, **Linux KVM/libvirt (Priority 2)**, and **macOS Apple Virtualization.framework (Priority 3)** — managed and monitored through outbound-only **Cloudflare Tunnel + Cloudflare Access Service Tokens** and integrated with **TitanHold-Intel**.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Local Host (Windows Hyper-V Gen 2 P1 | Linux KVM P2 | macOS vz P3)"]
        subgraph Guest["TitanHold-Dev Guest VM (Ubuntu 24.04 LTS)"]
            AGY["agy CLI + Remote Control daemon"]
            SSH["Hardened OpenSSH (optional CF SSH CA)"]
            SDK["Antigravity Python SDK venv"]
            DEVD["titanhold-devd (Rust, forbid unsafe)"]
            CFD["cloudflared (TUNNEL_TOKEN env)"]
            SPOOL["Bounded FIFO Disk Spool"]
            DEVD --> SPOOL
            DEVD -->|"localhost:20241/metrics"| CFD
        end
    end

    subgraph CF["Cloudflare Edge"]
        TUN["Cloudflare Tunnel"]
        ACC["Cloudflare Access (Service Auth)"]
        INTEL["TitanHold-Intel Worker API"]
    end

    AGY -->|"Outbound Remote Control"| AGYCLOUD["antigravity.google.com"]
    CFD -->|"Outbound TLS/QUIC"| TUN
    DEVD -->|"HTTPS + Service Token + SHA-256/HMAC"| ACC
    ACC --> INTEL
    TUN --> SSH
```

## Key Security Defaults

- **Zero inbound LAN ports**: `ufw` defaults to `deny incoming` / `allow outgoing`. All management enters via Cloudflare Tunnel or Antigravity Remote Control.
- **No secrets in argv or config**: `TUNNEL_TOKEN`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, and optional `TITANHOLD_INTEL_HMAC_KEY` live exclusively in `0600` `/etc/titanhold-dev/secrets.env` loaded via systemd `EnvironmentFile`.
- **Redirect-safe Access client**: `titanhold-devd` disables HTTP redirects (`Policy::none()`) so Service Token headers are never leaked across origins if an Access policy misconfigures an interactive login redirect.
- **Pure safe Rust**: Both [`titanhold-intel-proto`](crates/titanhold-intel-proto/src/lib.rs) and [`titanhold-devd`](crates/titanhold-devd/src/lib.rs) enforce `#![forbid(unsafe_code)]` with pinned `Cargo.lock`.
- **No host home mounts or SSH agent forwarding**: Host isolation defaults are enforced across Hyper-V, KVM, and macOS Lima (`mounts: []`, `ssh.forwardAgent: false`).

## Quickstarts

### 1. Windows Hyper-V Generation 2 (Priority 1)

See [hypervisors/hyperv/README.md](hypervisors/hyperv/README.md) for full details.

```powershell
.\hypervisors\hyperv\Deploy-TitanHoldDev.ps1 `
    -NodeId titanhold-hv-01 `
    -BaseVhdxPath C:\Images\titanhold-dev-golden.vhdx `
    -SwitchName "Default Switch" `
    -SshPublicKeyPath "$HOME\.ssh\id_ed25519.pub" `
    -IntelBaseUrl "https://intel.titanhold.example" `
    -CpuCount 4 -MemoryGB 8 -Start
```

### 2. Linux KVM / libvirt (Priority 2)

See [hypervisors/kvm/README.md](hypervisors/kvm/README.md).

```bash
./hypervisors/kvm/deploy-kvm.sh \
  --node-id titanhold-kvm-01 \
  --base-image /var/lib/libvirt/images/titanhold-dev-golden.qcow2 \
  --ssh-pubkey ~/.ssh/id_ed25519.pub \
  --intel-url https://intel.titanhold.example \
  --dry-run
```

### 3. macOS Apple Virtualization.framework (Priority 3)

See [hypervisors/macos/README.md](hypervisors/macos/README.md).

```bash
./hypervisors/macos/deploy-macos.sh --node-id titanhold-mac-01 --dry-run
```

## Antigravity Remote Control & SSH Workflow

After running `guest/scripts/enroll-node.sh` inside the guest:

1. **CLI Remote Control daemon** (always-on headless sessions via `antigravity.google.com` and mobile):
   ```bash
   sudo -iu titanhold
   agy
   agy remote-control start --name "<node-id>"
   agy remote-control status
   ```
2. **Antigravity App over SSH**: Connect over your Cloudflare Tunnel / Zero Trust SSH CA route to open remote workspaces directly in Antigravity App.
3. **Antigravity Python SDK**: Pre-installed in `/opt/titanhold-dev/venv` (`google-antigravity`).

## Repository Layout

- `crates/titanhold-intel-proto/` — Shared wire protocol, `node_id` validator, and attribute redactor.
- `crates/titanhold-devd/` — In-VM telemetry collector, bounded FIFO spool, Access client, and directive runner.
- `schemas/` — JSON Schema Draft 2020-12 definitions and `node-config.example.toml`.
- `guest/` — Ubuntu 24.04 bootstrap/enrollment scripts, cloud-init templates, systemd units, and Packer HCL2 template.
- `hypervisors/` — Hyper-V Gen 2 PowerShell module (P1), KVM script (P2), and macOS Lima `vz` config (P3).
- `docs/` — [Architecture](docs/architecture.md), [Hypervisor Matrix](docs/hypervisor-matrix.md), and [TitanHold-Intel Contract](docs/titanhold-intel-contract.md).
- `.agents/skills/` — Workspace Antigravity runbook skills.

## Local Build & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p titanhold-devd -- validate-config --config schemas/node-config.example.toml
cargo run -p titanhold-devd -- oneshot --config schemas/node-config.example.toml --stdout-only
cargo run -p titanhold-devd -- doctor --json
```
