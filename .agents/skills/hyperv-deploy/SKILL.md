---
name: hyperv-deploy
description: >-
  Deploys, inspects, checkpoints, or removes hardened Windows Hyper-V Generation 2
  TitanHold-Dev VMs using TitanHold.HyperV.psm1 and Deploy-TitanHoldDev.ps1.
  Use when provisioning a new Windows Hyper-V dev node, checking KVP status,
  or troubleshooting Secure Boot / vTPM 2.0 on Hyper-V.
---

# Hyper-V Gen 2 Deployment Runbook

Use this workflow when deploying or managing **TitanHold-Dev** nodes on Windows Hyper-V (Priority 1).

## Steps

1. **Validate inputs first** using `-WhatIf` on [Deploy-TitanHoldDev.ps1](../../../hypervisors/hyperv/Deploy-TitanHoldDev.ps1):
   ```powershell
   .\hypervisors\hyperv\Deploy-TitanHoldDev.ps1 `
       -NodeId <node-id> `
       -BaseVhdxPath <path-to-vhdx> `
       -SwitchName "Default Switch" `
       -SshPublicKeyPath "$HOME\.ssh\id_ed25519.pub" `
       -IntelBaseUrl "https://<intel-host>" `
       -WhatIf
   ```
2. **Verify golden VHDX integrity** by passing `-ExpectedSha256` whenever a published digest is available.
3. **Deploy from an elevated PowerShell session** (omitting `-WhatIf`, optionally adding `-Start`). Confirm the module configures:
   - Generation 2 UEFI firmware
   - Secure Boot **On** with template `MicrosoftUEFICertificateAuthority`
   - vTPM 2.0 enabled (`Enable-VMTPM`)
   - Baseline checkpoint `TitanHold-PreFirstBoot`
4. **Inspect VM health without inbound SSH** via KVP exchange:
   ```powershell
   Import-Module .\hypervisors\hyperv\TitanHold.HyperV.psd1
   Get-TitanHoldDevVMStatus -NodeId <node-id>
   ```
5. **Enroll the guest** inside VMConnect using `/opt/titanhold-dev/guest/scripts/enroll-node.sh --host-os windows`.

## Troubleshooting

- Secure Boot failures: verify `SecureBootTemplate` equals `MicrosoftUEFICertificateAuthority`.
- Missing `GuestIPv4` / `GuestFqdn`: verify `hv_kvp_daemon` is active inside Ubuntu.
- Temporary host-to-guest SSH blocked by `ufw`: use `TITANHOLD_ALLOW_LAN_SSH=subnet` during bootstrap or add a subnet-scoped rule (`sudo ufw allow from <local-cidr> to any port 22 proto tcp`) and delete it once Cloudflare Tunnel + Remote Control are verified.
