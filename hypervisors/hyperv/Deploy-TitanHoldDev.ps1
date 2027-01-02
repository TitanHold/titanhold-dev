<#
.SYNOPSIS
    Deploys a TitanHold-Dev hardened Ubuntu 24.04 VM on Windows Hyper-V Generation 2.

.EXAMPLE
    .\Deploy-TitanHoldDev.ps1 `
        -NodeId titanhold-hv-01 `
        -BaseVhdxPath C:\Images\titanhold-dev-golden.vhdx `
        -SwitchName "Default Switch" `
        -SshPublicKeyPath "$HOME\.ssh\id_ecdsa.pub" `
        -IntelBaseUrl "https://ops.example.com" `
        -CpuCount 4 -MemoryGB 8 -Start
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$NodeId,

    [Parameter(Mandatory)]
    [string]$BaseVhdxPath,

    [string]$ExpectedSha256,

    [string]$SwitchName = 'Default Switch',

    [Parameter(Mandatory)]
    [string]$SshPublicKeyPath,

    [Parameter(Mandatory)]
    [string]$IntelBaseUrl,

    [string]$Environment = 'dev',

    [string]$VmRootDir = 'C:\ProgramData\TitanHold-Dev\VMs',

    [int]$CpuCount = 4,

    [int]$MemoryGB = 8,

    [switch]$DynamicMemory,

    [int]$DiskGB = 64,

    [switch]$IndependentDisk,

    [switch]$EnableNestedVirtualization,

    [switch]$Start
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'TitanHold.HyperV.psd1') -Force

if ($PSCmdlet.ShouldProcess($NodeId, 'Deploy TitanHold-Dev Hyper-V Gen 2 VM')) {
    New-TitanHoldDevVM `
        -NodeId $NodeId `
        -BaseVhdxPath $BaseVhdxPath `
        -ExpectedSha256 $ExpectedSha256 `
        -SwitchName $SwitchName `
        -SshPublicKeyPath $SshPublicKeyPath `
        -IntelBaseUrl $IntelBaseUrl `
        -Environment $Environment `
        -VmRootDir $VmRootDir `
        -CpuCount $CpuCount `
        -MemoryGB $MemoryGB `
        -DynamicMemory:$DynamicMemory `
        -DiskGB $DiskGB `
        -IndependentDisk:$IndependentDisk `
        -EnableNestedVirtualization:$EnableNestedVirtualization `
        -Start:$Start `
        -WhatIf:$WhatIfPreference
}
