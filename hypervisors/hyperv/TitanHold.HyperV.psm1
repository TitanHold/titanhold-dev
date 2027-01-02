Set-StrictMode -Version Latest

function Assert-TitanHoldAdmin {
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This operation requires an elevated (Administrator) PowerShell session to manage Hyper-V.'
    }
}

function Test-TitanHoldNodeId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId
    )

    if ($NodeId -notmatch '^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$') {
        throw "Invalid NodeId '$NodeId'. Expected 2..63 lowercase ASCII chars matching ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$."
    }
}

function Test-TitanHoldHttpsUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$IntelBaseUrl
    )

    if ($IntelBaseUrl -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/.*)?$' -or
        $IntelBaseUrl -match '[\s\x00-\x1F\x7F"''\\]') {
        throw "IntelBaseUrl must be a valid https:// URL without whitespace, control chars, quotes, backslashes, or embedded credentials (got '$IntelBaseUrl')."
    }
}

function Initialize-ComIStreamWriterType {
    [CmdletBinding()]
    param()

    if ('TitanHold.HyperV.ComIStreamWriter' -as [type]) {
        return
    }

    $source = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace TitanHold.HyperV
{
    public static class ComIStreamWriter
    {
        public static void WriteToFile(object comStream, string outputPath)
        {
            IStream stream = (IStream)comStream;
            byte[] buffer = new byte[65536];
            IntPtr bytesReadPtr = Marshal.AllocHGlobal(sizeof(int));
            try
            {
                using (FileStream fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    while (true)
                    {
                        Marshal.WriteInt32(bytesReadPtr, 0);
                        stream.Read(buffer, buffer.Length, bytesReadPtr);
                        int bytesRead = Marshal.ReadInt32(bytesReadPtr);
                        if (bytesRead <= 0)
                        {
                            break;
                        }
                        fs.Write(buffer, 0, bytesRead);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(bytesReadPtr);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp | Out-Null
}

function New-TitanHoldSeedIso {
    <#
    .SYNOPSIS
        Renders NoCloud cloud-init templates and creates a cidata.iso using native Windows IMAPI2FS.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId,

        [Parameter(Mandatory)]
        [string]$SshAuthorizedKey,

        [Parameter(Mandatory)]
        [string]$IntelBaseUrl,

        [string]$Environment = 'dev',

        [string]$HostOs = 'windows',

        [string]$TemplateDir = (Join-Path $PSScriptRoot '..\..\guest\cloud-init'),

        [Parameter(Mandatory)]
        [string]$OutputIsoPath
    )

    Test-TitanHoldNodeId -NodeId $NodeId
    Test-TitanHoldHttpsUrl -IntelBaseUrl $IntelBaseUrl
    if ($Environment -notmatch '^[a-z0-9_-]{1,32}$') {
        throw "Invalid Environment '$Environment'. Expected ^[a-z0-9_-]{1,32}$."
    }
    if ($HostOs -notin @('windows', 'linux', 'mac_os')) {
        throw "Invalid HostOs '$HostOs'. Expected one of: windows, linux, mac_os."
    }
    $cleanSshKey = $SshAuthorizedKey.Trim()
    if (-not $cleanSshKey -or $cleanSshKey -match '[\r\n\x00-\x1F\x7F]') {
        throw 'SshAuthorizedKey must be a non-empty single-line SSH public key without control characters.'
    }

    $resolvedTemplateDir = (Resolve-Path -Path $TemplateDir).Path
    $replacements = @{
        '__NODE_ID__'            = $NodeId
        '__SSH_AUTHORIZED_KEY__' = $cleanSshKey
        '__HOST_OS__'            = $HostOs
        '__INTEL_BASE_URL__'     = $IntelBaseUrl.TrimEnd('/')
        '__ENVIRONMENT__'        = $Environment
    }

    if (-not $PSCmdlet.ShouldProcess($OutputIsoPath, "Render cloud-init templates and generate cidata ISO for '$NodeId'")) {
        return $OutputIsoPath
    }

    $stagingDir = Join-Path ([IO.Path]::GetTempPath()) ("titanhold-cidata-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

    try {
        foreach ($pair in @(
            @{ Template = 'user-data.yaml.tmpl'; Target = 'user-data' },
            @{ Template = 'meta-data.yaml.tmpl'; Target = 'meta-data' },
            @{ Template = 'network-config.yaml.tmpl'; Target = 'network-config' }
        )) {
            $src = Join-Path $resolvedTemplateDir $pair.Template
            if (-not (Test-Path -Path $src)) {
                throw "Missing cloud-init template: $src"
            }
            $content = [IO.File]::ReadAllText($src, [Text.UTF8Encoding]::new($false))
            foreach ($key in $replacements.Keys) {
                $content = $content.Replace($key, $replacements[$key])
            }
            $dst = Join-Path $stagingDir $pair.Target
            [IO.File]::WriteAllText($dst, $content.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
        }

        $parentDir = Split-Path -Path $OutputIsoPath -Parent
        if ($parentDir -and -not (Test-Path -Path $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }

        Initialize-ComIStreamWriterType
        $fsi = New-Object -ComObject 'IMAPI2FS.MsftFileSystemImage'
        $resultImage = $null
        try {
            # ISO9660 (1) + Joliet (2) = 3; cloud-init NoCloud matches volume label 'cidata'.
            $fsi.FileSystemsToCreate = 3
            $fsi.VolumeName = 'cidata'
            $fsi.FreeMediaBlocks = 0
            $fsi.Root.AddTree($stagingDir, $false)
            $resultImage = $fsi.CreateResultImage()
            [TitanHold.HyperV.ComIStreamWriter]::WriteToFile($resultImage.ImageStream, $OutputIsoPath)
        }
        finally {
            if ($null -ne $resultImage) {
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($resultImage)
            }
            if ($null -ne $fsi) {
                [void][Runtime.InteropServices.Marshal]::ReleaseComObject($fsi)
            }
        }
    }
    finally {
        if (Test-Path -Path $stagingDir) {
            Remove-Item -Path $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    return $OutputIsoPath
}

function New-TitanHoldDevVM {
    <#
    .SYNOPSIS
        Provisions a hardened Hyper-V Generation 2 TitanHold-Dev Ubuntu 24.04 VM.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId,

        [Parameter(Mandatory)]
        [string]$BaseVhdxPath,

        [string]$ExpectedSha256,

        [Parameter(Mandatory)]
        [string]$SwitchName,

        [Parameter(Mandatory)]
        [string]$SshPublicKeyPath,

        [Parameter(Mandatory)]
        [string]$IntelBaseUrl,

        [string]$Environment = 'dev',

        [string]$VmRootDir = 'C:\ProgramData\TitanHold-Dev\VMs',

        [ValidateRange(1, 256)]
        [int]$CpuCount = 4,

        [ValidateRange(1, 4096)]
        [int]$MemoryGB = 8,

        [switch]$DynamicMemory,

        [ValidateRange(8, 65536)]
        [int]$DiskGB = 64,

        [switch]$IndependentDisk,

        [switch]$EnableNestedVirtualization,

        [switch]$Start
    )

    Test-TitanHoldNodeId -NodeId $NodeId
    Test-TitanHoldHttpsUrl -IntelBaseUrl $IntelBaseUrl
    if ($Environment -notmatch '^[a-z0-9_-]{1,32}$') {
        throw "Invalid Environment '$Environment'. Expected ^[a-z0-9_-]{1,32}$."
    }
    if ($ExpectedSha256 -and $ExpectedSha256.Trim() -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'ExpectedSha256 must be a 64-character hexadecimal SHA-256 digest.'
    }
    if (-not (Test-Path -Path $BaseVhdxPath)) {
        throw "Base VHDX not found: $BaseVhdxPath"
    }
    if (-not (Test-Path -Path $SshPublicKeyPath)) {
        throw "SSH public key file not found: $SshPublicKeyPath"
    }

    $sshKey = ([IO.File]::ReadAllText($SshPublicKeyPath, [Text.UTF8Encoding]::new($false))).Trim()
    if (-not $sshKey -or $sshKey -match '[\r\n\x00-\x1F\x7F]') {
        throw "SSH public key file must contain a single non-empty key line without control characters: $SshPublicKeyPath"
    }

    $vmDir = Join-Path $VmRootDir $NodeId
    $vmVhdxPath = Join-Path $vmDir "$NodeId.vhdx"
    $seedIsoPath = Join-Path $vmDir "$NodeId-cidata.iso"
    $memoryBytes = [int64]$MemoryGB * 1GB
    $diskBytes = [int64]$DiskGB * 1GB

    if (-not $PSCmdlet.ShouldProcess($NodeId, "Create Hyper-V Gen 2 VM (CPU=$CpuCount, RAM=${MemoryGB}GB, Switch='$SwitchName', Disk=$vmVhdxPath)")) {
        return
    }

    Assert-TitanHoldAdmin

    if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
        throw "Hyper-V Virtual Switch '$SwitchName' does not exist."
    }

    if ($ExpectedSha256) {
        $actualHash = (Get-FileHash -Path $BaseVhdxPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedNorm = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($actualHash -ne $expectedNorm) {
            throw "Base VHDX SHA-256 mismatch! Expected $expectedNorm, got $actualHash."
        }
    }

    if (Get-VM -Name $NodeId -ErrorAction SilentlyContinue) {
        throw "A Hyper-V VM named '$NodeId' already exists."
    }

    New-Item -ItemType Directory -Path $vmDir -Force | Out-Null

    if ($IndependentDisk) {
        Copy-Item -Path $BaseVhdxPath -Destination $vmVhdxPath -Force
        $vhdxInfo = Get-VHD -Path $vmVhdxPath
        if ($diskBytes -gt $vhdxInfo.Size) {
            Resize-VHD -Path $vmVhdxPath -SizeBytes $diskBytes
        }
    }
    else {
        $baseInfo = Get-VHD -Path $BaseVhdxPath
        if ($diskBytes -gt $baseInfo.Size) {
            Write-Warning ("Differencing VHDX inherits base virtual size ({0:N1} GiB), smaller than requested -DiskGB {1}. Pre-resize the base VHDX or pass -IndependentDisk." -f ($baseInfo.Size / 1GB), $DiskGB)
        }
        New-VHD -Path $vmVhdxPath -ParentPath $BaseVhdxPath -Differencing | Out-Null
    }

    New-TitanHoldSeedIso `
        -NodeId $NodeId `
        -SshAuthorizedKey $sshKey `
        -IntelBaseUrl $IntelBaseUrl `
        -Environment $Environment `
        -HostOs 'windows' `
        -OutputIsoPath $seedIsoPath | Out-Null

    New-VM `
        -Name $NodeId `
        -Generation 2 `
        -MemoryStartupBytes $memoryBytes `
        -VHDPath $vmVhdxPath `
        -SwitchName $SwitchName `
        -Path $vmDir | Out-Null

    Set-VMProcessor `
        -VMName $NodeId `
        -Count $CpuCount `
        -ExposeVirtualizationExtensions:$EnableNestedVirtualization.IsPresent

    if ($DynamicMemory) {
        $minBytes = [Math]::Max(2GB, [int64]($memoryBytes / 2))
        Set-VMMemory -VMName $NodeId -DynamicMemoryEnabled $true -StartupBytes $memoryBytes -MinimumBytes $minBytes -MaximumBytes $memoryBytes
    }
    else {
        Set-VMMemory -VMName $NodeId -DynamicMemoryEnabled $false -StartupBytes $memoryBytes
    }

    # UEFI Secure Boot with Microsoft UEFI Certificate Authority (required for Ubuntu signed shim).
    Set-VMFirmware -VMName $NodeId -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'

    # vTPM 2.0 backed by a local key protector.
    Set-VMKeyProtector -VMName $NodeId -NewLocalKeyProtector
    Enable-VMTPM -VMName $NodeId

    # Enable Hyper-V Integration Services for KVP telemetry and clean shutdown.
    foreach ($svcName in @(
        'Guest Service Interface'
        'Heartbeat'
        'Key-Value Pair Exchange'
        'Time Synchronization'
        'Shutdown'
    )) {
        Enable-VMIntegrationService -VMName $NodeId -Name $svcName -ErrorAction SilentlyContinue
    }

    Add-VMDvdDrive -VMName $NodeId -Path $seedIsoPath | Out-Null
    $osDrive = Get-VMHardDiskDrive -VMName $NodeId | Select-Object -First 1
    Set-VMFirmware -VMName $NodeId -FirstBootDevice $osDrive

    Checkpoint-VM -Name $NodeId -SnapshotName 'TitanHold-PreFirstBoot' | Out-Null

    if ($Start) {
        Start-VM -Name $NodeId
    }

    Get-TitanHoldDevVMStatus -NodeId $NodeId
}

function Get-TitanHoldDevVMStatus {
    <#
    .SYNOPSIS
        Inspects Hyper-V VM posture, resource state, and guest KVP exchange metadata without inbound SSH.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId
    )

    Test-TitanHoldNodeId -NodeId $NodeId
    Assert-TitanHoldAdmin

    $vm = Get-VM -Name $NodeId -ErrorAction Stop
    $fw = Get-VMFirmware -VMName $NodeId
    $tpm = Get-VMSecurity -VMName $NodeId

    $kvp = @{}
    try {
        $vmCim = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName 'Msvm_ComputerSystem' -Filter "ElementName='$NodeId'"
        if ($vmCim) {
            $kvpComp = Get-CimAssociatedInstance -InputObject $vmCim -ResultClassName 'Msvm_KvpExchangeComponent'
            if ($kvpComp -and $kvpComp.GuestIntrinsicExchangeItems) {
                foreach ($xmlItem in $kvpComp.GuestIntrinsicExchangeItems) {
                    $doc = [xml]$xmlItem
                    $nameNode = $doc.SelectSingleNode("//PROPERTY[@NAME='Name']/VALUE")
                    $dataNode = $doc.SelectSingleNode("//PROPERTY[@NAME='Data']/VALUE")
                    if ($nameNode -and $dataNode) {
                        $kvp[$nameNode.InnerText] = $dataNode.InnerText
                    }
                }
            }
        }
    }
    catch {
        $kvp['_kvp_error'] = $_.Exception.Message
    }

    [PSCustomObject]@{
        NodeId             = $vm.Name
        State              = $vm.State.ToString()
        Generation         = $vm.Generation
        CpuUsagePercent    = $vm.CPUUsage
        MemoryAssignedMB   = [Math]::Round($vm.MemoryAssigned / 1MB, 1)
        SecureBootEnabled  = $fw.SecureBoot.ToString()
        SecureBootTemplate = $fw.SecureBootTemplate
        TpmEnabled         = [bool]$tpm.TpmEnabled
        GuestFqdn          = $kvp['FullyQualifiedDomainName']
        GuestIPv4          = $kvp['NetworkAddressIPv4']
        GuestOsVersion     = $kvp['OSVersion']
    }
}

function Checkpoint-TitanHoldDevVM {
    <#
    .SYNOPSIS
        Creates a named Hyper-V checkpoint for a TitanHold-Dev VM.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId,

        [string]$SnapshotName = ("TitanHold-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    )

    Test-TitanHoldNodeId -NodeId $NodeId
    if (-not $PSCmdlet.ShouldProcess($NodeId, "Create Hyper-V checkpoint '$SnapshotName'")) {
        return
    }
    Assert-TitanHoldAdmin
    Checkpoint-VM -Name $NodeId -SnapshotName $SnapshotName
}

function Remove-TitanHoldDevVM {
    <#
    .SYNOPSIS
        Stops and removes a TitanHold-Dev VM and optionally deletes its VHDX and seed ISO artifacts.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)]
        [string]$NodeId,

        [string]$VmRootDir = 'C:\ProgramData\TitanHold-Dev\VMs',

        [switch]$DeleteFiles
    )

    Test-TitanHoldNodeId -NodeId $NodeId
    if (-not $PSCmdlet.ShouldProcess($NodeId, "Remove Hyper-V VM (DeleteFiles=$($DeleteFiles.IsPresent))")) {
        return
    }

    Assert-TitanHoldAdmin
    $vm = Get-VM -Name $NodeId -ErrorAction Stop
    if ($vm.State -ne 'Off') {
        Stop-VM -Name $NodeId -Force -TurnOff
    }
    Remove-VM -Name $NodeId -Force

    if ($DeleteFiles) {
        $vmDir = Join-Path $VmRootDir $NodeId
        if (Test-Path -Path $vmDir) {
            Remove-Item -Path $vmDir -Recurse -Force
        }
    }
}

Export-ModuleMember -Function @(
    'New-TitanHoldSeedIso'
    'New-TitanHoldDevVM'
    'Get-TitanHoldDevVMStatus'
    'Checkpoint-TitanHoldDevVM'
    'Remove-TitanHoldDevVM'
)
