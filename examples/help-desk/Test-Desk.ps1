#Requires -Version 7.2
# Each test run gets a fresh copy of the fictional records, never a real queue.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$run = Join-Path $PSScriptRoot ('.state/test-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($run)
$desk = Join-Path $run 'Desk.ps1'
$csv = Join-Path $run 'evidence.csv'
$tickets = Join-Path $run 'tickets.csv'
$checks = 0

function Assert-That($Condition, $Message) {
    if (-not $Condition) { throw "Failed check: $Message" }
    $script:checks++
}
function Assert-Rejected([scriptblock]$Command, [string]$Pattern) {
    try { $null = & $Command }
    catch {
        Assert-That ($_.Exception.Message -like $Pattern) "Expected $Pattern, got $_"
        return
    }
    throw "Command unexpectedly succeeded. Expected $Pattern"
}

try {
    foreach ($name in 'Desk.ps1','tickets.csv','evidence.csv') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $run
    }
    $before = Get-Content -LiteralPath $csv -Raw
    $baseline = Get-Content -LiteralPath $tickets -Raw
    Assert-That (@(& $desk List).Count -eq 3) 'all three tickets'
    Assert-That ((& $desk Inspect HD-101).Finding -eq 'Mismatch') 'missing AD membership'
    Assert-That ((& $desk Inspect HD-102).Actual -eq 'Present') 'stale license'
    Assert-That ((& $desk Inspect HD-103).Finding -eq 'Escalate for approval') 'no approval'
    Assert-That (-not (Test-Path -LiteralPath "$run/.state")) 'read-only inspection'
    Assert-Rejected { & $desk Inspect HD-999 } 'Unknown*'
    Assert-Rejected { & $desk Start HD-101 -Note '   ' } 'Add a short*'
    Assert-Rejected { & $desk Close HD-101 -Confirmed -Note 'Too soon' } 'Cannot Close*'
    Assert-Rejected { & $desk List -Queue '../other' } '*Queue*'

    $null = & $desk Start HD-101 -Note 'Report access denied'
    Assert-Rejected { & $desk Start HD-101 -Note 'Duplicate' } 'Cannot Start*'
    $null = & $desk Handoff HD-101 -Note 'Sent to fictional group owner'
    Assert-Rejected { & $desk Close HD-101 -Note 'No confirmation' } 'Inspect the follow-up*'
    $finish = { & $desk Close HD-101 -Note 'Verified sample report access' -Confirmed }

    # Change just the follow-up observation in the test copy.
    $row = (Get-Content -LiteralPath $csv | Where-Object { $_ -like 'After,*field01,*' })
    $badCases = @(
        @{ Replacement = $row.Replace('field01','field77'); Expect = 'Expected exactly one*' }
        @{ Replacement = $row.Replace('14:10','14:00'); Expect = 'Stale*' }
        @{ Replacement = $row.Replace('14:10','13:59'); Expect = 'Stale*' }
        @{ Replacement = $row.Replace('Present','Absent'); Expect = 'Requested change*' }
        @{ Replacement = $row.Replace('Present','Unknown'); Expect = 'Invalid observed*' }
        @{ Replacement = $row.Replace('14:10:00Z','14:10:00'); Expect = 'UTC timestamp*' }
        @{ Replacement = $row.Substring(0,$row.LastIndexOf(',') + 1); Expect = 'Inspect the follow-up*' }
        @{ Replacement = $row + [Environment]::NewLine + $row; Expect = 'Expected exactly one*' }
    )
    foreach ($bad in $badCases) {
        Set-Content -LiteralPath $csv -Value $before.Replace($row,$bad.Replacement) -NoNewline
        Assert-Rejected $finish $bad.Expect
    }
    Set-Content -LiteralPath $csv -Value $before -NoNewline
    Set-Content -LiteralPath $tickets -Value $baseline.Replace('Harvest-Reports','Payroll') -NoNewline
    Assert-Rejected $finish 'Ticket target changed*'
    Set-Content -LiteralPath $tickets -Value $baseline -NoNewline
    Assert-That (@(& $desk History HD-101).Count -eq 2) 'failed actions append nothing'
    Assert-That ((& $finish).State -eq 'Closed') 'verified report access'
    Assert-Rejected $finish 'Cannot Close*'
    Assert-That ((& $desk Inspect HD-101 -Queue second).State -eq 'Open') 'isolated queues'
    Assert-That ((& $desk Inspect HD-102).State -eq 'Open') 'isolated ticket state'

    $null = & $desk Start HD-102 -Note 'Old license recorded'
    $null = & $desk Handoff HD-102 -Note 'Requested license owner review'
    $closed = & $desk Close HD-102 -Confirmed -Note 'License owner confirmed removal'
    Assert-That ($closed.State -eq 'Closed' -and $closed.Actual -eq 'Absent') 'verified license removal'
    $null = & $desk Start HD-103 -Note 'No approval yet'
    Assert-Rejected { & $desk Handoff HD-103 -Note 'Request access' } 'Approval missing*'
    $null = & $desk Escalate HD-103 -Note 'Manager approval required'
    Assert-That ((& $desk Inspect HD-103).State -eq 'Escalated') 'escalation recorded'
    Assert-That ((@(& $desk History HD-101).State -join ',') -eq 'Investigating,AwaitingCheck,Closed') 'event order'
    Write-Output "$checks checks passed. Simulated results: 2 closed, 1 escalated."
}
finally {
    foreach ($path in $csv,$tickets,$desk,"$run/.state/queue-practice.jsonl") {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    foreach ($folder in "$run/.state",$run) {
        if (Test-Path -LiteralPath $folder) { [IO.Directory]::Delete($folder, $false) }
    }
}
