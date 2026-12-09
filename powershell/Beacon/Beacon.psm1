#Requires -Version 7.2
<#
    Beacon admin toolkit. Talks to the Beacon REST API; every directory change still runs through Beacon's
    workflows (approvals, audit trail, least-privilege service account) rather than straight to AD.
#>
Set-StrictMode -Version Latest

$script:Beacon = @{ Uri = $null; ApiKey = $null }

function Connect-Beacon {
    <#
    .SYNOPSIS  Point the module at a Beacon server.
    .EXAMPLE   Connect-Beacon -Uri http://localhost:8000 -ApiKey $env:BEACON_API_KEY
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][uri] $Uri,
        [string] $ApiKey
    )
    $script:Beacon.Uri = $Uri.AbsoluteUri.TrimEnd('/')
    $script:Beacon.ApiKey = $ApiKey
    $health = Invoke-BeaconApi -Path '/healthz'
    [pscustomobject]@{ Uri = $script:Beacon.Uri; Status = $health.status; DirectoryReachable = $health.directory }
}

function Invoke-BeaconApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [ValidateSet('GET', 'POST', 'PATCH')][string] $Method = 'GET',
        [object] $Body
    )
    if (-not $script:Beacon.Uri) { throw 'Not connected. Run Connect-Beacon first.' }
    $params = @{ Uri = "$($script:Beacon.Uri)$Path"; Method = $Method; ErrorAction = 'Stop' }
    if ($script:Beacon.ApiKey) { $params.Headers = @{ 'X-Api-Key' = $script:Beacon.ApiKey } }
    if ($PSBoundParameters.ContainsKey('Body')) {
        $params.Body = $Body | ConvertTo-Json -Depth 6 -Compress
        $params.ContentType = 'application/json'
    }
    try {
        $result = Invoke-RestMethod @params
        $result  # assigning first makes PowerShell enumerate JSON arrays onto the pipeline
    }
    catch {
        $detail = $_.ErrorDetails.Message
        if ($detail) { try { $detail = ($detail | ConvertFrom-Json).detail } catch { } }
        throw "Beacon API $Method $Path failed: $($detail ?? $_.Exception.Message)"
    }
}

function Get-BeaconTicket {
    [CmdletBinding()]
    param(
        [ValidateSet('open', 'resolved', 'closed', 'all')][string] $State = 'open',
        [ValidateSet('incident', 'request', 'task')][string] $Kind,
        [string] $Requester
    )
    $q = "state=$State"
    if ($Kind) { $q += "&kind=$Kind" }
    if ($Requester) { $q += "&requester=$([uri]::EscapeDataString($Requester))" }
    Invoke-BeaconApi -Path "/api/tickets?$q" | ForEach-Object {
        [pscustomobject]@{
            Number = $_.number; Priority = "P$($_.priority)"; Title = $_.title; State = $_.state
            Group = $_.assignment_group; Assignee = $_.assignee; Requester = $_.requester
            SlaBreached = [bool]$_.sla.breached; Created = [DateTimeOffset]::FromUnixTimeSeconds([long]$_.created_at).LocalDateTime
        }
    }
}

function New-BeaconIncident {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Title,
        [Parameter(Mandatory)][string] $Requester,
        [string] $Description = '',
        [ValidateRange(1, 3)][int] $Impact,
        [ValidateRange(1, 3)][int] $Urgency
    )
    $body = @{ title = $Title; requester = $Requester; description = $Description; channel = 'api' }
    if ($Impact) { $body.impact = $Impact }
    if ($Urgency) { $body.urgency = $Urgency }
    if ($PSCmdlet.ShouldProcess($Requester, "Open incident '$Title'")) {
        $t = Invoke-BeaconApi -Path '/api/tickets' -Method POST -Body $body
        [pscustomobject]@{ Number = $t.number; Priority = "P$($t.priority)"; Category = $t.category; Group = $t.assignment_group }
    }
}

function Invoke-BeaconOnboarding {
    <#
    .SYNOPSIS  Bulk onboarding from a CSV (FirstName, LastName, Department, Title, Manager, StartDate[, NeedsLaptop]).
    .DESCRIPTION
        Validates every row first and refuses the whole file if any row is bad, then submits one
        onboarding request per person. Each request still goes through manager approval in Beacon.
    .EXAMPLE   Invoke-BeaconOnboarding -Path .\new-hires.csv -RequestedBy bcastillo -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateScript({ Test-Path $_ -PathType Leaf })][string] $Path,
        [Parameter(Mandatory)][string] $RequestedBy
    )
    $meta = Invoke-BeaconApi -Path '/api/meta'
    $rows = @(Import-Csv -Path $Path)
    if ($rows.Count -eq 0) { throw "$Path has no rows" }
    $required = 'FirstName', 'LastName', 'Department', 'Title', 'Manager', 'StartDate'
    $problems = [System.Collections.Generic.List[string]]::new()
    $line = 1
    foreach ($r in $rows) {
        $line++
        foreach ($col in $required) {
            if (-not ($r.PSObject.Properties.Name -contains $col) -or [string]::IsNullOrWhiteSpace($r.$col)) {
                $problems.Add("line ${line}: missing $col")
            }
        }
        if ($r.Department -and $r.Department -notin $meta.departments) {
            $problems.Add("line ${line}: unknown department '$($r.Department)' (expected one of: $($meta.departments -join ', '))")
        }
        [datetime]$parsed = [datetime]::MinValue
        if ($r.StartDate -and -not [datetime]::TryParse($r.StartDate, [ref]$parsed)) {
            $problems.Add("line ${line}: StartDate '$($r.StartDate)' is not a date")
        }
    }
    if ($problems.Count) { throw "CSV rejected, nothing was submitted:`n  " + ($problems -join "`n  ") }

    foreach ($r in $rows) {
        $name = "$($r.FirstName) $($r.LastName)"
        $inputs = @{
            first_name = $r.FirstName.Trim(); last_name = $r.LastName.Trim(); department = $r.Department; title = $r.Title
            manager = $r.Manager; start_date = ([datetime]$r.StartDate).ToString('yyyy-MM-dd')
            needs_laptop = -not ($r.PSObject.Properties.Name -contains 'NeedsLaptop' -and $r.NeedsLaptop -match '^(no|false|0)$')
        }
        if ($PSCmdlet.ShouldProcess($name, "Submit onboarding ($($r.Department), manager $($r.Manager))")) {
            $res = Invoke-BeaconApi -Path '/api/catalog/onboard' -Method POST -Body @{ requester = $RequestedBy; inputs = $inputs }
            [pscustomobject]@{ Name = $name; Department = $r.Department; Ticket = $res.ticket; Run = $res.run; Status = 'Submitted' }
        }
    }
}

function Get-BeaconAdHealth {
    [CmdletBinding()]
    param([ValidateSet('high', 'medium', 'low')][string[]] $Severity = @('high', 'medium', 'low'))
    (Invoke-BeaconApi -Path '/api/directory/health').findings |
        Where-Object severity -in $Severity |
        ForEach-Object { [pscustomobject]@{ Severity = $_.severity; Check = $_.check; User = $_.user; Detail = $_.detail } }
}

function Get-BeaconApproval {
    [CmdletBinding()]
    param([string] $Approver)
    $path = '/api/approvals' + ($(if ($Approver) { "?approver=$Approver" } else { '' }))
    Invoke-BeaconApi -Path $path | ForEach-Object {
        [pscustomobject]@{ Id = $_.id; Ticket = $_.ticket; Approver = $_.approver; Summary = $_.summary; Workflow = $_.workflow }
    }
}

function Approve-BeaconRequest {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][int] $Id,
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string] $Approver,
        [switch] $Reject,
        [string] $Comment
    )
    process {
        $verb = if ($Reject) { 'Reject' } else { 'Approve' }
        if ($PSCmdlet.ShouldProcess("approval $Id", "$verb as $Approver")) {
            Invoke-BeaconApi -Path "/api/approvals/$Id" -Method POST -Body @{ approver = $Approver; approve = -not $Reject; comment = $Comment }
        }
    }
}

function Get-BeaconDevice {
    [CmdletBinding()]
    param([switch] $NonCompliant)
    Invoke-BeaconApi -Path '/api/assets' |
        Where-Object { -not $NonCompliant -or -not $_.compliant } |
        ForEach-Object { [pscustomobject]@{ Hostname = $_.hostname; AssignedTo = $_.assigned_to; OS = "$($_.os) $($_.os_version)"; Compliant = $_.compliant; Issues = $_.issues -join '; ' } }
}

function Get-EndpointInventory {
    <#
    .SYNOPSIS  Collect hardware, OS and security posture from this machine (Windows, Linux or macOS).
    #>
    [CmdletBinding()]
    param([string] $AssignedTo)
    $inv = [ordered]@{ hostname = [Environment]::MachineName; assigned_to = $AssignedTo }
    if ($IsWindows) {
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $bios = Get-CimInstance Win32_BIOS
        $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
        $inv.model = "$($cs.Manufacturer) $($cs.Model)".Trim()
        $inv.serial = $bios.SerialNumber
        $inv.os = $os.Caption -replace '^Microsoft ', ''
        $inv.os_version = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).DisplayVersion
        $inv.cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
        $inv.ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        $inv.disk_total_gb = [math]::Round($disk.Size / 1GB, 1)
        $inv.disk_free_gb = [math]::Round($disk.FreeSpace / 1GB, 1)
        $inv.uptime_days = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
        try { $inv.encrypted = (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -eq 'On' } catch { $inv.encrypted = $null }
        try { $inv.antivirus = [bool](Get-MpComputerStatus -ErrorAction Stop).AntivirusEnabled } catch { $inv.antivirus = $null }
    }
    else {
        $osr = @{}
        if (Test-Path /etc/os-release) {
            Get-Content /etc/os-release | ForEach-Object { if ($_ -match '^(\w+)="?([^"]*)"?$') { $osr[$Matches[1]] = $Matches[2] } }
        }
        $inv.os = $osr.NAME ?? (uname -s)
        $inv.os_version = $osr.VERSION_ID ?? (uname -r)
        if (Test-Path /proc/meminfo) {
            $kb = [double]((Select-String -Path /proc/meminfo -Pattern '^MemTotal:\s+(\d+)').Matches[0].Groups[1].Value)
            $inv.ram_gb = [math]::Round($kb / 1MB, 1)
            $inv.cpu = ((Select-String -Path /proc/cpuinfo -Pattern '^model name\s*:\s*(.+)$' | Select-Object -First 1).Matches[0].Groups[1].Value).Trim()
            $inv.uptime_days = [math]::Round([double]((Get-Content /proc/uptime) -split ' ')[0] / 86400, 1)
        }
        $root = [System.IO.DriveInfo]::new('/')
        $inv.disk_total_gb = [math]::Round($root.TotalSize / 1GB, 1)
        $inv.disk_free_gb = [math]::Round($root.AvailableFreeSpace / 1GB, 1)
        if (Test-Path /sys/class/dmi/id/product_name) { $inv.model = (Get-Content /sys/class/dmi/id/product_name -ErrorAction SilentlyContinue | Select-Object -First 1) }
    }
    [pscustomobject]$inv
}

function Send-BeaconInventory {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $AssignedTo, [Parameter(ValueFromPipeline)][object] $Inventory)
    process {
        $inv = $Inventory ?? (Get-EndpointInventory -AssignedTo $AssignedTo)
        $body = @{}
        $inv.PSObject.Properties | Where-Object { $null -ne $_.Value } | ForEach-Object { $body[$_.Name] = $_.Value }
        if ($PSCmdlet.ShouldProcess($inv.hostname, 'Report inventory to Beacon')) {
            $r = Invoke-BeaconApi -Path '/api/assets' -Method POST -Body $body
            [pscustomobject]@{ Hostname = $r.hostname; Compliant = $r.compliant; Issues = $r.issues -join '; ' }
        }
    }
}

Export-ModuleMember -Function Connect-Beacon, Get-BeaconTicket, New-BeaconIncident, Invoke-BeaconOnboarding, Get-BeaconAdHealth,
    Get-BeaconApproval, Approve-BeaconRequest, Get-BeaconDevice, Get-EndpointInventory, Send-BeaconInventory
