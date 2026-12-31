# Hyper-V Generation 2 Deployment Guide (Priority 1)

Windows **Hyper-V Generation 2** is the Tier-0 deployment target for **TitanHold-Dev**. Every VM is created with:

- **UEFI firmware** + **Secure Boot** (`MicrosoftUEFICertificateAuthority` template for Ubuntu signed shim)
- **vTPM 2.0** backed by a local key protector (`Enable-VMTPM`)
- **Differencing VHDX** overlay (or full copy with `-IndependentDisk`)
- **Native `cidata.iso`** built in pure PowerShell via `IMAPI2FS.MsftFileSystemImage` + `ComIStreamWriter` (no `oscdimg` or `mkisofs` required)
- **Hyper-V Integration Services** (`Key-Value Pair Exchange`, `Heartbeat`, `Time Synchronization`, `Shutdown`, `Guest Service Interface`)
- **Pre-first-boot checkpoint** (`TitanHold-PreFirstBoot`)

## Prerequisites

- Windows 10/11 Pro/Enterprise or Windows Server 2022/2025 with Hyper-V enabled
- Elevated PowerShell (`Run as Administrator`) for mutating commands
- An SSH public key (`ECDSA P-521` recommended: `ssh-keygen -t ecdsa -b 521`)
- A base Ubuntu 24.04 LTS Server VHDX:
  - **Recommended:** Build the golden VHDX with `guest/packer/titanhold-dev.pkr.hcl` (`-only=titanhold-dev.hyperv-iso.gen2`)
  - **Alternative:** Download the official Ubuntu 24.04 cloud image (`.img`) and convert to fixed/dynamic `.vhdx` via `qemu-img convert -O vhdx`

## Virtual Switch Options

| Switch | Trade-off |
| :--- | :--- |
| `Default Switch` | Zero setup NAT switch with outbound internet access; IP may change after host reboot (acceptable since `cloudflared` and `agy remote-control` are outbound-only). |
| Internal Switch + NAT | Deterministic subnet and host-only debugging. |
| External Switch | Direct LAN bridging; keep guest `ufw` at `default deny incoming`. |

## Quickstart

Preview safely with `-WhatIf`:

```powershell
.\hypervisors\hyperv\Deploy-TitanHoldDev.ps1 `
    -NodeId titanhold-hv-01 `
    -BaseVhdxPath C:\Images\titanhold-dev-golden.vhdx `
    -SwitchName "Default Switch" `
    -SshPublicKeyPath "$HOME\.ssh\id_ecdsa.pub" `
    -IntelBaseUrl "https://ops.example.com" `
    -CpuCount 4 `
    -MemoryGB 8 `
    -WhatIf
```

Deploy and start:

```powershell
.\hypervisors\hyperv\Deploy-TitanHoldDev.ps1 `
    -NodeId titanhold-hv-01 `
    -BaseVhdxPath C:\Images\titanhold-dev-golden.vhdx `
    -ExpectedSha256 "<SHA256_OF_GOLDEN_VHDX>" `
    -SwitchName "Default Switch" `
    -SshPublicKeyPath "$HOME\.ssh\id_ecdsa.pub" `
    -IntelBaseUrl "https://ops.example.com" `
    -CpuCount 4 `
    -MemoryGB 8 `
    -Start
```

## Inspect Status via Hyper-V KVP (No Inbound SSH Needed)

```powershell
Import-Module .\hypervisors\hyperv\TitanHold.HyperV.psd1
Get-TitanHoldDevVMStatus -NodeId titanhold-hv-01
```

## First-Boot Enrollment & Pairing (`ops.example.com`)

Connect via Hyper-V VMConnect (or temporary LAN SSH if enabled) and run:

```bash
sudo /opt/titanhold-dev/guest/scripts/enroll-node.sh \
  --node-id titanhold-hv-01 \
  --intel-url https://ops.example.com \
  --host-os windows \
  --environment dev
```

Generate a 15-minute `thp_*` pairing code in `https://ops.example.com/` (**Harnesses & Tasks -> Pair an AI Harness**), then pair and start the daemon as `titanhold`:

```bash
sudo -iu titanhold
titanhold-devd pair --config /etc/titanhold-dev/node.toml
sudo systemctl start titanhold-devd.service
agy
agy remote-control start --name titanhold-hv-01
agy remote-control status
titanhold-devd doctor --config /etc/titanhold-dev/node.toml
```

## Troubleshooting

- **Secure Boot violation on boot:** Verify the VM uses `-SecureBootTemplate 'MicrosoftUEFICertificateAuthority'` (not `MicrosoftWindows`).
- **vTPM fails to enable:** Confirm host credential/guardian state allows `Set-VMKeyProtector -NewLocalKeyProtector`.
- **Insufficient RAM on `Start-VM` (`0x800705AA`):** Pass `-DynamicMemory` (or adjust `Set-VMMemory -DynamicMemoryEnabled $true -StartupBytes 2GB -MinimumBytes 2GB -MaximumBytes 8GB`) if host free RAM is tight.
- **Converted cloud image stuck at ~3.5 GiB:** Pre-resize the base image (e.g., `qemu-img resize noble.img 128G`) before converting to dynamic VHDX, or pass `-IndependentDisk`.
- **Empty KVP IPv4/FQDN on first boot:** Ensure Ubuntu's `hv_kvp_daemon` (`linux-cloud-tools-$(uname -r)`) is installed and running inside the guest. If installed post-boot, `hv-kvp-daemon.service` may report a `BindsTo=` device dependency failure until the next reboot. Before KVP is up, match the VM's MAC strictly against `Get-NetNeighbor -InterfaceAlias "vEthernet ($SwitchName)"` (other `vEthernet` switches such as Multipass can hold duplicate `Permanent` ARP entries for the same Hyper-V MAC pool).
- **Initial enrollment access:** `guest/cloud-init/user-data.yaml.tmpl` sets `lock_passwd: true`. When bootstrapping a raw cloud image on host-internal `Default Switch`, prefer scoping temporary SSH to the local Hyper-V subnet via `TITANHOLD_ALLOW_LAN_SSH=subnet` (or manually `sudo ufw allow from <subnet> to any port 22 proto tcp`, e.g., `172.27.80.0/20`) rather than opening `22/tcp` globally. Once `enroll-node.sh`, `titanhold-devd pair`, `gh`/`cf` login, and Antigravity Remote Control are verified, remove the rule with `sudo ufw status numbered && sudo ufw delete <num>`.
- **Local GitHub & Cloudflare workspace mirror:** After authenticating `gh` and `cf`, run `/opt/titanhold-dev/guest/scripts/sync-workspace.sh --dry-run` (then without `--dry-run`) to mirror accessible GitHub repos into `~/github/<owner>/<repo>` and Cloudflare configs, Workers source, D1, KV, and R2 into `~/cloudflare/` with a manifest at `~/LOCAL_MIRROR_MANIFEST.md`. (Pass `--exclude-repo <owner/repo>` or set `TITANHOLD_SYNC_EXCLUDE_REPOS` to skip restricted private repositories on shared/cloud-mirrored VMs.)
