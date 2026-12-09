@{
    RootModule        = 'Beacon.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '5b0c2d7e-8f3a-4c51-9a3e-2f6d1b7c4e90'
    Author            = 'Michael Hoang'
    Description       = 'Admin toolkit for the Beacon service desk: bulk onboarding, AD hygiene, approvals and endpoint inventory.'
    PowerShellVersion = '7.2'
    FunctionsToExport = @(
        'Connect-Beacon', 'Get-BeaconTicket', 'New-BeaconIncident', 'Invoke-BeaconOnboarding', 'Get-BeaconAdHealth',
        'Get-BeaconApproval', 'Approve-BeaconRequest', 'Get-BeaconDevice', 'Get-EndpointInventory', 'Send-BeaconInventory'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
