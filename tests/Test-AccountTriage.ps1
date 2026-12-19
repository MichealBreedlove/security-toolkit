#Requires -Version 7.2
# Standalone tests. No Pester installation, AD module or administrator rights required.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$analyzer = "$PSScriptRoot/../scripts/Get-AccountTriage.ps1"
$fixture = "$PSScriptRoot/../examples/ad-lockout"
$source = Get-Content -LiteralPath "$fixture/case.json" -Raw
$script:checks = 0

function Confirm-Value($Actual, $Expected, [string] $Description) {
    if ($Actual -cne $Expected) {
        throw "$Description. Expected [$Expected], received [$Actual]."
    }
    $script:checks++
}

function Get-Sample {
    return (ConvertFrom-Json -InputObject $source)
}

function Get-Report($Sample) {
    $inputText = ConvertTo-Json -InputObject $Sample -Depth 6
    $result = & $analyzer -Format Json -CaseJson $inputText
    return ($result | ConvertFrom-Json)
}

function Confirm-Rejected($Sample, [string] $Message) {
    $errorText = ''
    try { $null = Get-Report $Sample }
    catch { $errorText = $_.Exception.Message }
    Confirm-Value ($errorText -like "*$Message*") $true "Reject $Message"
}

$report = Get-Report (Get-Sample)
Confirm-Value $report.Route 'Escalate to identity support' 'Escalation'
Confirm-Value $report.LockoutAfterUnlock $true 'Recorded unlock before later lockout'
Confirm-Value $report.LockoutCaller 'DESK-12' 'Latest caller'
Confirm-Value ($report.Timeline.Key -join ',') 'R02,R03,R04,R05,R07,R08' 'Sort and scope'
Confirm-Value $report.FailedSignIns 2 'Failed sign-in count'
Confirm-Value $report.Excluded 2 'Wrong domain and early event'
Confirm-Value $report.Simulation $true 'Labeled simulated data'

$expected = (Get-Content -LiteralPath "$fixture/handoff.md") -join [Environment]::NewLine
$rendered = (& $analyzer) -join [Environment]::NewLine
Confirm-Value $rendered.TrimEnd() $expected.TrimEnd() 'Published Markdown matches script'

$data = Get-Sample
$data.Directory[0].Enabled = $false
Confirm-Value (Get-Report $data).Route 'Access owner review' 'Disabled account takes priority'

$data = Get-Sample
$data.Directory[0].LockedOut = $false
Confirm-Value (Get-Report $data).Route 'Verify the snapshot' 'Contradictory directory and audit evidence'
$data.Events = @()
Confirm-Value (Get-Report $data).Route 'Service desk follow-up' 'Unlocked account with no events'
$data.Directory[0].LockedOut = $true
Confirm-Value (Get-Report $data).Route 'Collect missing evidence' 'Locked account without event coverage'

$data = Get-Sample
$data.Events = @($data.Events[0])
Confirm-Value (Get-Report $data).Route 'Escalate to identity support' 'Unconfirmed caller alone'
$data.Events[0].Device = 'LAPTOP-07'
Confirm-Value (Get-Report $data).Route 'Service desk verification' 'Same caller, no intervening unlock'
$data.Events[0].Device = $null
Confirm-Value (Get-Report $data).Route 'Collect missing evidence' 'Unknown caller'

$data = Get-Sample
$data.Events[0].Device = 'LAPTOP-07'
Confirm-Value (Get-Report $data).Route 'Escalate to identity support' 'Repeat lockout alone'
$data.Events[4].TimeUtc = $data.Events[0].TimeUtc
Confirm-Value (Get-Report $data).Route 'Verify the snapshot' 'Ambiguous simultaneous lock and unlock'

$data = Get-Sample
$data.Target = 'demo\CASEY'
$data.Events[1].TimeUtc = '2026-11-18T09:00:00Z'
$data.Events[0].TimeUtc = '2026-11-18T09:30:00Z'
Confirm-Value (Get-Report $data).Timeline.Count 7 'Inclusive boundaries and case-insensitive account'
$data.Events[0].TimeUtc = '2026-11-18T09:30:01Z'
Confirm-Value (Get-Report $data).Timeline.Count 6 'Future event ignored'

$data = Get-Sample
$data.Directory += $data.Directory[0]
Confirm-Rejected $data 'one matching directory record'
$data.Directory = @()
Confirm-Rejected $data 'one matching directory record'
$data = Get-Sample
$data.Directory[0].Enabled = 'false'
Confirm-Rejected $data 'Boolean'
$data = Get-Sample
$data.Events += $data.Events[0]
Confirm-Rejected $data 'Duplicate event key'
$data = Get-Sample
$data.Events[0].Id = 4740.5
Confirm-Rejected $data 'integers'
$data.Events[0].Id = 9999
Confirm-Rejected $data 'Unsupported event'
$data = Get-Sample
$data.Events[0].TimeUtc = 'missing'
Confirm-Rejected $data 'UTC timestamp'

"Passed $script:checks checks for the offline support case."
