# TitanHold-Dev

**TitanHold-Dev** is a hardened Ubuntu 24.04 LTS headless **Google Antigravity** development appliance deployable across local hypervisors — **Windows Hyper-V Generation 2 (Priority 1)**, **Linux KVM/libvirt (Priority 2)**, and **macOS Apple Virtualization.framework (Priority 3)** — managed and monitored over outbound-only **Cloudflare Tunnel + Cloudflare Access Service Tokens** and integrated directly with a **TitanHold Ops Hub** control plane (defaults to `https://ops.example.com`; configurable via `intel_base_url` in `node.toml`, `-IntelBaseUrl` on Hyper-V, or `--intel-url` on Linux/macOS for self-hosted deployments).

## Architecture

```mermaid
flowchart LR
    subgraph Host["Local Host (Windows Hyper-V Gen 2 P1 | Linux KVM P2 | macOS vz P3)"]
        subgraph Guest["TitanHold-Dev Guest VM (Ubuntu 24.04 LTS)"]
            AGY["agy CLI + Remote Control daemon"]
            MCPCFG["~/.gemini/config/mcp_config.json (zero secrets)"]
            SSH["Hardened OpenSSH (optional CF SSH CA)"]
            SDK["Antigravity Python SDK venv"]
            DEVD["titanhold-devd (Rust, forbid unsafe)"]
            CFD["cloudflared (TUNNEL_TOKEN env)"]
            SPOOL["Secret-Free FIFO Disk Spool"]
            KEY["0600 ~/.config/titanhold/harness-key.json"]
            MCPCFG -->|"stdio"| DEVD
            DEVD --> SPOOL
            DEVD --> KEY
            DEVD -->|"localhost:20241/metrics"| CFD
        end
    end

    subgraph CF["Cloudflare Edge (Ops Hub)"]
        TUN["Cloudflare Tunnel"]
        ACC["Cloudflare Access (Service Auth Policy)"]
        INTEL["Ops Hub Worker (ops.example.com)"]
        WD["Watchdog Lease Service (/watchdog/lease/*)"]
        D1["D1 State Store (paired_agents, agent_tasks)"]
        INTEL --> WD
        INTEL --> D1
    end

    AGY -->|"Outbound Remote Control"| AGYCLOUD["antigravity.google.com"]
    CFD -->|"Outbound TLS/QUIC"| TUN
    DEVD -->|"POST /api/actions, /watchdog/lease/*, /mcp"| ACC
    ACC --> INTEL
    TUN --> SSH
```

## Key Security Defaults

- **Zero inbound LAN ports**: `ufw` defaults to `deny incoming` / `allow outgoing`. All management enters via Cloudflare Tunnel or Antigravity Remote Control.
- **No secrets in argv, config, or spool**: `TUNNEL_TOKEN`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`, and `thk_*` agent keys reside strictly in `0600` files (`/etc/titanhold-dev/secrets.env`, `~/.config/titanhold/access-token-mcp.json`, `~/.config/titanhold/harness-key.json`). Spool files never contain `thk_*` keys.
- **Zero-secret Stdio MCP bridge (`titanhold-devd mcp-stdio`)**: Proxies Antigravity's stdio MCP calls to `POST https://ops.example.com/mcp` (JSON & SSE), injects `agent_id`/`agent_key` from `0600 harness-key.json`, omits `Origin`, and scrubs newly minted `thk_*` keys from pairing responses before returning them to LLM context.
- **Redirect-safe Access client**: `titanhold-devd` disables HTTP redirects (`Policy::none()`) so Service Token headers never leak across origins on a misconfigured `302` login redirect.
- **Pure safe Rust**: Both [`titanhold-intel-proto`](crates/titanhold-intel-proto/src/lib.rs) and [`titanhold-devd`](crates/titanhold-devd/src/lib.rs) enforce `#![forbid(unsafe_code)]` with pinned `Cargo.lock`.
- **Host isolation & PQC OpenSSH**: No host home mounts (`mounts: []` on Lima) or SSH agent forwarding (`AllowAgentForwarding no`, `ssh.forwardAgent: false`). Guest OpenSSH prioritizes `mlkem768x25519-sha256` (OpenSSH 9.9+), `sntrup761x25519-sha512`, `ecdh-sha2-nistp521`, and `ecdh-sha2-nistp384` key exchange, ECDSA P-521/P-384 operator and host keys (`ssh-keygen -t ecdsa -b 521`, `~/.ssh/id_ecdsa.pub`), and Cloudflare SSH CA certificate verification.

## Quickstarts

### 1. Windows Hyper-V Generation 2 (Priority 1)

See [hypervisors/hyperv/README.md](hypervisors/hyperv/README.md).

```powershell
.\hypervisors\hyperv\Deploy-TitanHoldDev.ps1 `
    -NodeId titanhold-hv-01 `
    -BaseVhdxPath C:\Images\titanhold-dev-golden.vhdx `
    -SwitchName "Default Switch" `
    -SshPublicKeyPath "$HOME\.ssh\id_ecdsa.pub" `
    -IntelBaseUrl "https://ops.example.com" `
    -CpuCount 4 -MemoryGB 8 -Start
```

### 2. Linux KVM / libvirt (Priority 2)

See [hypervisors/kvm/README.md](hypervisors/kvm/README.md).

```bash
./hypervisors/kvm/deploy-kvm.sh \
  --node-id titanhold-kvm-01 \
  --base-image /var/lib/libvirt/images/titanhold-dev-golden.qcow2 \
  --ssh-pubkey ~/.ssh/id_ecdsa.pub \
  --intel-url https://ops.example.com \
  --dry-run
```

### 3. macOS Apple Virtualization.framework (Priority 3)

See [hypervisors/macos/README.md](hypervisors/macos/README.md).

```bash
./hypervisors/macos/deploy-macos.sh --node-id titanhold-mac-01 --dry-run
```

## Pairing & Activation (`ops.example.com`)

Inside the guest VM after running `guest/scripts/enroll-node.sh`:

1. Generate a 15-minute single-use `thp_*` pairing code in `https://ops.example.com/` (**Harnesses & Tasks -> Pair an AI Harness**).
2. Pair and start the heartbeat daemon:
   ```bash
   sudo -iu titanhold
   titanhold-devd pair --config /etc/titanhold-dev/node.toml
   sudo systemctl start titanhold-devd.service
   ```
3. Activate persistent Antigravity Remote Control:
   ```bash
   agy
   agy remote-control start --name "<node-id>"
   agy remote-control status
   titanhold-devd doctor --config /etc/titanhold-dev/node.toml
   ```

## Repository Layout

- `crates/titanhold-intel-proto/` — Shared `ops.example.com` wire protocol, `AGENT_ID_RE` validator, redactor, and `format_ops_host_summary`.
- `crates/titanhold-devd/` — In-VM daemon (`run`, `oneshot`, `pair`, `task next|report`, `mcp-stdio`, `doctor`, `validate-config`).
- `schemas/` — Draft 2020-12 JSON Schemas ([heartbeat.v1.schema.json](schemas/heartbeat.v1.schema.json), [task-report.v1.schema.json](schemas/task-report.v1.schema.json)) and [node-config.example.toml](schemas/node-config.example.toml).
- `guest/` — Ubuntu 24.04 bootstrap/enrollment/sync/task-worker/ACP-supervision scripts (`bootstrap-ubuntu2404.sh`, `enroll-node.sh`, `sync-workspace.sh`, `run-ops-task.sh`, `configure-remote-control-supervisor.sh`), optional remote-control supervisor policy (`guest/supervisor/`), cloud-init templates, systemd units (including opt-in `titanhold-task-worker.timer` and `antigravity-cli-daemon.service.d/10-supervisor.conf`), and Packer HCL2 template.
- `hypervisors/` — Hyper-V Gen 2 PowerShell module (P1), KVM script (P2), and macOS Lima `vz` config (P3).
- `docs/` — [Architecture](docs/architecture.md), [Hypervisor Matrix](docs/hypervisor-matrix.md), and [Ops Hub Contract](docs/ops-hub-contract.md).
- `.agents/skills/` — Workspace Antigravity runbook skills.

## Local Build & Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo nextest run --workspace --locked
cargo deny --locked check advisories bans licenses sources
cargo vet check --locked
cargo run --locked -p titanhold-devd -- validate-config --config schemas/node-config.example.toml
cargo run --locked -p titanhold-devd -- oneshot --config schemas/node-config.example.toml --stdout-only | jq -e '.host_summary | length <= 140'
cargo run --locked -p titanhold-devd -- doctor --json
```
