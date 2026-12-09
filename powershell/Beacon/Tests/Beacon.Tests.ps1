#Requires -Modules Pester
# Unit tests mock the REST calls. The "Live" block runs only when BEACON_URL points at a running Beacon
# (CI starts one backed by a real Samba AD domain controller).

BeforeAll {
    $root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $root 'Beacon.psd1') -Force
    $examples = Join-Path (Split-Path -Parent $root) 'examples'
}

Describe 'Invoke-BeaconApi' {
    It 'refuses to run before Connect-Beacon' {
        InModuleScope Beacon {
            $script:Beacon.Uri = $null
            { Invoke-BeaconApi -Path '/api/meta' } | Should -Throw '*Connect-Beacon*'
        }
    }
}

Describe 'Invoke-BeaconOnboarding (mocked API)' {
    BeforeEach {
        InModuleScope Beacon { $script:Beacon.Uri = 'http://beacon.test'; $script:Beacon.ApiKey = 'k' }
        Mock -ModuleName Beacon Invoke-RestMethod {
            if ($Uri -like '*/api/meta') {
                return [pscustomobject]@{ departments = @('Engineering', 'Field Operations', 'Finance', 'IT', 'Human Resources') }
            }
            return [pscustomobject]@{ ticket = 'REQ0009999'; run = 42 }
        }
    }

    It 'rejects the whole file when any row is invalid and submits nothing' {
        { Invoke-BeaconOnboarding -Path (Join-Path $examples 'bad-hires.csv') -RequestedBy hr } | Should -Throw '*missing LastName*'
        Should -Invoke -ModuleName Beacon Invoke-RestMethod -Times 0 -ParameterFilter { $Method -eq 'POST' }
    }

    It 'reports every problem at once' {
        $err = { Invoke-BeaconOnboarding -Path (Join-Path $examples 'bad-hires.csv') -RequestedBy hr } | Should -Throw -PassThru
        $err.Exception.Message | Should -BeLike '*unknown department*Marketing*'
        $err.Exception.Message | Should -BeLike "*'next tuesday' is not a date*"
    }

    It 'submits nothing with -WhatIf' {
        Invoke-BeaconOnboarding -Path (Join-Path $examples 'new-hires.csv') -RequestedBy hr -WhatIf
        Should -Invoke -ModuleName Beacon Invoke-RestMethod -Times 0 -ParameterFilter { $Method -eq 'POST' }
    }

    It 'submits one onboarding request per row with normalised fields and the API key' {
        $out = Invoke-BeaconOnboarding -Path (Join-Path $examples 'new-hires.csv') -RequestedBy hr
        $out.Count | Should -Be 3
        $out[0].Ticket | Should -Be 'REQ0009999'
        Should -Invoke -ModuleName Beacon Invoke-RestMethod -Times 3 -Exactly -ParameterFilter {
            $Method -eq 'POST' -and $Uri -eq 'http://beacon.test/api/catalog/onboard' -and $Headers['X-Api-Key'] -eq 'k'
        }
        Should -Invoke -ModuleName Beacon Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Body -and ($b = $Body | ConvertFrom-Json) -and
            $b.inputs.last_name -eq 'Delgado' -and $b.inputs.needs_laptop -eq $false -and $b.inputs.start_date -eq '2027-01-25'
        }
    }
}

Describe 'Get-EndpointInventory' {
    It 'collects the fields Beacon expects on this OS' {
        $inv = Get-EndpointInventory -AssignedTo someone
        $inv.hostname | Should -Not -BeNullOrEmpty
        $inv.os | Should -Not -BeNullOrEmpty
        $inv.disk_total_gb | Should -BeGreaterThan 0
        $inv.disk_free_gb | Should -BeLessOrEqual $inv.disk_total_gb
        $inv.assigned_to | Should -Be 'someone'
    }
}

Describe 'Live against a running Beacon' -Skip:(-not $env:BEACON_URL) {
    BeforeAll { Connect-Beacon -Uri $env:BEACON_URL -ApiKey $env:BEACON_API_KEY | Out-Null }

    It 'reaches the directory' {
        (Connect-Beacon -Uri $env:BEACON_URL -ApiKey $env:BEACON_API_KEY).DirectoryReachable | Should -BeTrue
    }

    It 'reports this machine and gets a compliance verdict back' {
        $r = Send-BeaconInventory -AssignedTo nhaddad
        $r.Hostname | Should -Be ([Environment]::MachineName)
        (Get-BeaconDevice | Where-Object Hostname -eq $r.Hostname) | Should -Not -BeNullOrEmpty
    }

    It 'bulk-onboards a CSV into approval-gated requests' {
        $out = Invoke-BeaconOnboarding -Path (Join-Path $examples 'new-hires.csv') -RequestedBy bcastillo
        $out.Count | Should -Be 3
        # the workflow engine runs in the background; give it a moment to reach the approval step
        $deadline = (Get-Date).AddSeconds(20)
        do {
            $pending = @(Get-BeaconApproval | Where-Object Ticket -in $out.Ticket)
            if ($pending.Count -ge 3) { break }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $deadline)
        $pending.Count | Should -Be 3
        ($pending | Where-Object Approver -eq 'dpatel').Ticket | Should -Be ($out | Where-Object Name -eq 'Rosa Delgado').Ticket
    }

    It 'returns AD hygiene findings' {
        Get-BeaconAdHealth | Should -Not -BeNullOrEmpty
    }
}
