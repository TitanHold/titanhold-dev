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
- An SSH public key (`ed25519` recommended)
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
    -SshPublicKeyPath "$HOME\.ssh\id_ed25519.pub" `
    -IntelBaseUrl "https://ops.titanhold.ca" `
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
    -SshPublicKeyPath "$HOME\.ssh\id_ed25519.pub" `
    -IntelBaseUrl "https://ops.titanhold.ca" `
    -CpuCount 4 `
    -MemoryGB 8 `
    -Start
```

## Inspect Status via Hyper-V KVP (No Inbound SSH Needed)

```powershell
Import-Module .\hypervisors\hyperv\TitanHold.HyperV.psd1
Get-TitanHoldDevVMStatus -NodeId titanhold-hv-01
```

## First-Boot Enrollment & Pairing (`ops.titanhold.ca`)

Connect via Hyper-V VMConnect (or temporary LAN SSH if enabled) and run:

```bash
sudo /opt/titanhold-dev/guest/scripts/enroll-node.sh \
  --node-id titanhold-hv-01 \
  --intel-url https://ops.titanhold.ca \
  --host-os windows \
  --environment dev
```

Generate a 15-minute `thp_*` pairing code in `https://ops.titanhold.ca/` (**Harnesses & Tasks -> Pair an AI Harness**), then pair and start the daemon as `titanhold`:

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
- **Empty KVP IPv4/FQDN:** Ensure Ubuntu's `hv_kvp_daemon` (`linux-cloud-tools-$(uname -r)`) is installed and running inside the guest.
