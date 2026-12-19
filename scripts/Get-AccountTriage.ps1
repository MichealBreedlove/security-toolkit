#Requires -Version 7.2
<#
.SYNOPSIS
Prepare a read-only support handoff from a fictional ticket and normalized audit records.
.EXAMPLE
pwsh -NoProfile -File ./scripts/Get-AccountTriage.ps1
.EXAMPLE
./scripts/Get-AccountTriage.ps1 -Format Json
#>
[CmdletBinding()]
param(
    [string] $CaseJson,
    [ValidateSet('Markdown', 'Json')]
    [string] $Format = 'Markdown'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Label($Value, [string] $Field, [switch] $Account) {
    $pattern = if ($Account) { '^[A-Za-z0-9.-]+\\[A-Za-z0-9._-]+$' } else { '^[A-Za-z0-9.-]+$' }
    if ($Value -isnot [string] -or $Value.Length -gt 80 -or $Value -notmatch $pattern) {
        throw "Invalid $Field in normalized input."
    }
}

function Get-UtcTime($Value) {
    # ConvertFrom-Json normally converts ISO strings ending in Z to UTC DateTime.
    if ($Value -isnot [datetime] -or $Value.Kind -ne [DateTimeKind]::Utc) {
        throw 'Use an ISO 8601 UTC timestamp ending in Z.'
    }
    return $Value
}

if (-not $PSBoundParameters.ContainsKey('CaseJson')) {
    $CaseJson = Get-Content -LiteralPath "$PSScriptRoot/../examples/ad-lockout/case.json" -Raw
}
$sample = ConvertFrom-Json -InputObject $CaseJson
Assert-Label $sample.Ticket 'ticket'
Assert-Label $sample.Target 'target' -Account
Assert-Label $sample.ReportedDevice 'reported device'
$end = Get-UtcTime $sample.SnapshotUtc
$start = $end.AddMinutes(-30)
if ($sample.Directory -isnot [array] -or $sample.Events -isnot [array]) {
    throw 'Directory and Events must be arrays.'
}

# Match the domain as well as the username. Never guess between identities.
$accounts = @($sample.Directory | Where-Object { $_.Account -eq $sample.Target })
if ($accounts.Count -ne 1) {
    throw 'Expected one matching directory record. Verify identity before proceeding.'
}
$user = $accounts[0]
if ($user.Enabled -isnot [bool] -or $user.LockedOut -isnot [bool]) {
    throw 'Enabled and LockedOut must be Boolean values.'
}

$labels = @{4624 = 'Successful sign-in'; 4625 = 'Failed sign-in'; 4740 = 'Lockout'; 4767 = 'Unlock'}
$seen = @{}
$rows = foreach ($event in $sample.Events) {
    Assert-Label $event.Key 'event key'
    Assert-Label $event.Target 'event target' -Account
    if ($seen.ContainsKey($event.Key)) { throw 'Duplicate event key. Review the export.' }
    $seen[$event.Key] = $true
    $when = Get-UtcTime $event.TimeUtc
    if ($event.Target -ne $sample.Target -or $when -lt $start -or $when -gt $end) { continue }
    if ($event.Id -isnot [long] -and $event.Id -isnot [int]) { throw 'Event IDs must be integers.' }
    $id = [int] $event.Id
    if (-not $labels.ContainsKey($id)) { throw "Unsupported event ID $id." }
    if ($null -ne $event.Device) { Assert-Label $event.Device 'device' }
    [pscustomobject] @{
        Key = $event.Key
        TimeUtc = $when
        Id = $id
        Observation = $labels[$id]
        Device = $event.Device
    }
}
$timeline = @($rows | Sort-Object TimeUtc, Key)
$failures = @($timeline | Where-Object Id -eq 4625)
$stateEvents = @($timeline | Where-Object { $_.Id -in 4740, 4767 })
$lastState = $stateEvents | Select-Object -Last 1
$lastUnlock = $stateEvents | Where-Object Id -eq 4767 | Select-Object -Last 1
$repeat = $false
$conflict = $false
$caller = $null
if ($lastState) {
    # Equal timestamps cannot establish the order of opposite state changes.
    $opposite = @($stateEvents | Where-Object {
        $_.TimeUtc -eq $lastState.TimeUtc -and $_.Id -ne $lastState.Id
    })
    $conflict = ($opposite.Count -gt 0) -or (($lastState.Id -eq 4740) -ne $user.LockedOut)
    if (-not $conflict -and $lastState.Id -eq 4740) {
        $caller = $lastState.Device
        $repeat = $null -ne $lastUnlock -and $lastState.TimeUtc -gt $lastUnlock.TimeUtc
    }
}

# Routing recommendations only. The directory snapshot sets the observed state.
if (-not $user.Enabled) {
    $route = 'Access owner review'
    $why = 'The directory snapshot marks the account disabled.'
    $next = 'Check the reason and authorization with the access owner. Keep the account disabled.'
}
elseif ($conflict) {
    $route = 'Verify the snapshot'
    $why = 'The recorded state changes and snapshot do not establish a consistent sequence.'
    $next = 'Request a fresh snapshot and check event coverage and timestamps before making a change.'
}
elseif (-not $user.LockedOut) {
    $route = 'Service desk follow-up'
    $why = 'The account is enabled and unlocked in the snapshot.'
    $next = 'Confirm access with the requester and record the exact remaining error before closing.'
}
elseif (-not $caller) {
    $route = 'Collect missing evidence'
    $why = 'The account is locked but the lockout caller is unavailable.'
    $next = 'Verify identity and request the matching lockout record with device context.'
}
elseif ($caller -ne $sample.ReportedDevice -or $repeat) {
    $route = 'Escalate to identity support'
    $why = if ($repeat) {
        "The account locked at $($lastState.TimeUtc.ToString('HH:mm:ss')) UTC after an unlock at $($lastUnlock.TimeUtc.ToString('HH:mm:ss')) UTC."
    } else {
        'The lockout caller differs from the reported device.'
    }
    if ($caller -ne $sample.ReportedDevice) {
        $why += " The caller was $caller. The requester reported $($sample.ReportedDevice)."
    }
    $next = "Verify identity and confirm whether the requester recognizes $caller. Check for saved sign-ins with the device owner before another unlock. Refer unrecognized activity to security."
}
else {
    $route = 'Service desk verification'
    $why = 'The lockout caller matches the reported device.'
    $next = 'Verify the requester through the approved channel and follow the account recovery policy.'
}

$report = [ordered] @{
    Simulation = $true
    Ticket = $sample.Ticket
    Target = $sample.Target
    ReportedDevice = $sample.ReportedDevice
    StartUtc = $start
    SnapshotUtc = $end
    Enabled = $user.Enabled
    LockedOut = $user.LockedOut
    FailedSignIns = $failures.Count
    LockoutAfterUnlock = $repeat
    LockoutCaller = $caller
    Excluded = $sample.Events.Count - $timeline.Count
    Timeline = $timeline
    Route = $route
    Reason = $why
    NextStep = $next
}

if ($Format -eq 'Json') {
    $report | ConvertTo-Json -Depth 4
    return
}

"# $($report.Ticket) | $route"
''
'**Offline Active Directory simulation** | Fictional support ticket'
''
"$why $next"
''
'## Evidence'
''
"- The requester reported **$($report.ReportedDevice)** for account **$($report.Target)**."
$enabledState = if ($user.Enabled) { 'enabled' } else { 'disabled' }
$lockState = if ($user.LockedOut) { 'locked' } else { 'unlocked' }
"- The snapshot at $($end.ToString('yyyy-MM-dd HH:mm:ss')) UTC shows the account was **$enabledState and $lockState**."
"- Reviewed $($timeline.Count) events from $($start.ToString('HH:mm:ss')) through $($end.ToString('HH:mm:ss')) UTC. Excluded $($report.Excluded) outside the account or time window."
"- The selected events include $($report.FailedSignIns) failed sign-ins."
''
if ($timeline.Count) {
    '| Record | UTC | Event | Observation | Device |'
    '| --- | --- | --- | --- | --- |'
    foreach ($row in $timeline) {
        $device = $row.Device ?? 'Unavailable'
        "| $($row.Key) | $($row.TimeUtc.ToString('HH:mm:ss')) | $($row.Id) | $($row.Observation) | $device |"
    }
}
else {
    'No matching events in this sample.'
}
''
'## Handoff limits'
''
'Device names alone cannot identify a person or establish the cause. This report made no directory changes.'
