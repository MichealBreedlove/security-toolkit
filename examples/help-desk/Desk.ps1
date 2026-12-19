#Requires -Version 7.2
# Local simulation. The CSVs never contain live directory or tenant data.
[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [ValidateSet('List','Inspect','Start','Handoff','Close','Escalate','History')]
    [string]$Action = 'List',
    [Parameter(Position=1)]
    [ValidatePattern('^HD-[0-9]{3}$')]
    [string]$Id,
    [ValidateSet('Before','After')]
    [string]$Snapshot = 'Before',
    [ValidatePattern('^[a-zA-Z0-9_-]{1,48}$')]
    [string]$Queue = 'practice',
    [ValidateLength(1,300)]
    [string]$Note,
    [switch]$Confirmed
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-Snapshot($Ticket, $Phase) {
    # An absent row is missing evidence. It does not establish that access is absent.
    $rows = @(Import-Csv -LiteralPath "$PSScriptRoot/evidence.csv" | Where-Object {
        $_.Snapshot -eq $Phase -and $_.Account -eq $Ticket.Account -and
        $_.Source -eq $Ticket.Source -and $_.Item -eq $Ticket.Item
    })
    if ($rows.Count -ne 1) { throw "Expected exactly one $Phase observation for $($Ticket.Id)." }
    $row = $rows[0]
    if ($row.Actual -notin 'Present','Absent') { throw 'Invalid observed state.' }
    if ($row.ObservedUtc -cnotmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { throw 'UTC timestamp required.' }
    $null = [DateTimeOffset]::Parse($row.ObservedUtc, [cultureinfo]::InvariantCulture)
    $row
}

$tickets = @(Import-Csv -LiteralPath "$PSScriptRoot/tickets.csv")
$ids = @($tickets.Id | Sort-Object -Unique)
if ($ids.Count -ne $tickets.Count) { throw 'Duplicate ticket ID.' }
$folder = Join-Path $PSScriptRoot '.state'
$journal = Join-Path $folder "queue-$Queue.jsonl"
$events = @()
if (Test-Path -LiteralPath $journal) {
    # Intake times are stored as epoch seconds for comparisons across JSON parser versions.
    $events = @(Get-Content -LiteralPath $journal | ForEach-Object { ConvertFrom-Json -InputObject $_ })
}

if ($Action -eq 'List') {
    foreach ($ticket in $tickets) {
        $history = @($events | Where-Object Id -eq $ticket.Id)
        [pscustomobject]@{
            Id = $ticket.Id
            State = if ($history.Count) { $history[-1].State } else { 'Open' }
            Account = $ticket.Account
            Issue = $ticket.Issue
        }
    }
    return
}
if (-not $Id -or $Id -notin $ids) { throw "Unknown or missing ticket ID '$Id'." }
$ticket = $tickets | Where-Object Id -eq $Id
if ($ticket.Required -notin 'Present','Absent') { throw 'Invalid required state.' }
$history = @($events | Where-Object Id -eq $Id)
$state = if ($history.Count) { $history[-1].State } else { 'Open' }
if ($Action -eq 'History') { return $history }

if ($Action -eq 'Inspect') {
    $row = Read-Snapshot $ticket $Snapshot
    [pscustomobject]@{
        Id = $ticket.Id
        State = $state
        Issue = $ticket.Issue
        Account = $ticket.Account
        Source = $ticket.Source
        Item = $ticket.Item
        Required = $ticket.Required
        Approval = $ticket.Approval
        ObservedUtc = $row.ObservedUtc
        Actual = $row.Actual
        Check = $row.Check
        Finding = if ($ticket.Approval -ne 'Approved') { 'Escalate for approval' }
            elseif ($row.Actual -ne $ticket.Required) { 'Mismatch' }
            else { 'Matches request' }
    }
    return
}

$steps = @{
    Start = @{ From = @('Open'); To = 'Investigating' }
    Handoff = @{ From = @('Investigating'); To = 'AwaitingCheck' }
    Close = @{ From = @('AwaitingCheck'); To = 'Closed' }
    Escalate = @{ From = @('Investigating','AwaitingCheck'); To = 'Escalated' }
}
$step = $steps[$Action]
if ($state -notin $step.From) { throw "Cannot $Action from $state." }
if ([string]::IsNullOrWhiteSpace($Note)) { throw 'Add a short ticket note.' }
if ($Action -in 'Handoff','Close' -and $ticket.Approval -ne 'Approved') {
    throw 'Approval missing. Escalate for review.'
}

# Record what was known at intake and recheck against that baseline on closure.
$identity = "$($ticket.Account)|$($ticket.Source)|$($ticket.Item)|$($ticket.Required)"
if ($history.Count -and $history[0].Identity -ne $identity) { throw 'Ticket target changed.' }
$row = $null
if ($Action -eq 'Start') { $row = Read-Snapshot $ticket 'Before' }
if ($Action -eq 'Close') {
    $row = Read-Snapshot $ticket 'After'
    $after = [DateTimeOffset]::Parse($row.ObservedUtc, [cultureinfo]::InvariantCulture)
    if ($after.ToUnixTimeSeconds() -le $history[0].ObservedEpoch) { throw 'Stale follow-up evidence.' }
    if ($row.Actual -ne $ticket.Required) { throw 'Requested change still unverified.' }
    if ([string]::IsNullOrWhiteSpace($row.Check) -or -not $Confirmed) {
        throw 'Inspect the follow-up check and supply -Confirmed only after review.'
    }
}
$event = [pscustomobject]@{
    Id = $ticket.Id
    RecordedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    Action = $Action
    State = $step.To
    Identity = $identity
    ObservedEpoch = if ($row) { ([DateTimeOffset]$row.ObservedUtc).ToUnixTimeSeconds() }
    Actual = if ($row) { $row.Actual }
    Check = if ($row) { $row.Check }
    Note = $Note.Trim()
}
$null = [IO.Directory]::CreateDirectory($folder)
$event | ConvertTo-Json -Compress | Add-Content -LiteralPath $journal -Encoding utf8
$event
