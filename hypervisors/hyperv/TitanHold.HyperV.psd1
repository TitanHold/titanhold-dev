@{
    RootModule        = 'TitanHold.HyperV.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = 'd6e8f29c-2b1a-4c8d-9f4e-7a1c0b3e5d21'
    Author            = 'TitanHold'
    CompanyName       = 'TitanHold'
    Description       = 'Hyper-V Generation 2 lifecycle module for TitanHold-Dev hardened Ubuntu 24.04 Antigravity VMs.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'New-TitanHoldSeedIso'
        'New-TitanHoldDevVM'
        'Get-TitanHoldDevVMStatus'
        'Checkpoint-TitanHoldDevVM'
        'Remove-TitanHoldDevVM'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
