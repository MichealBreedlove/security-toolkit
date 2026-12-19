# Why did access fail again after an unlock?

**HD-1042 · Offline Active Directory support simulation · PowerShell 7**

A fictional employee reports that they signed in on **LAPTOP-07** after the help desk unlocked their account, then lost access again. Should the next analyst repeat the unlock?

**My decision is to escalate to identity support first.** An unlock at 09:20 UTC and a successful sign-in on the laptop at 09:21 precede a new lockout at 09:26:38. The later lockout identifies **DESK-12** as the caller. I would confirm who uses that device before another recovery attempt.

[Generated handoff](handoff.md) · [Synthetic input](case.json) · [PowerShell script](../../scripts/Get-AccountTriage.ps1) · [Automated tests](../../tests/Test-AccountTriage.ps1)

## What I would tell the requester

> Your account locked again after you signed in. Before we try another unlock, I need to confirm which devices you use so the same issue doesn’t interrupt you again. I’ll verify your identity through our normal support process. Please don’t send a password or verification code.

## Evidence behind the decision

| UTC | Record | Observation | Follow-up |
| --- | --- | --- | --- |
| 09:12:00–09:12:03 | R02, R03 | A failed sign-in and lockout name LAPTOP-07. | Compare with the original report. |
| 09:20:00–09:21:00 | R04, R05 | An unlock precedes a successful sign-in on LAPTOP-07. | Confirm whether the requester recognizes that session. |
| 09:26:35–09:26:38 | R07, R08 | A failed sign-in and lockout name DESK-12. | Verify its assignment and use with the device owner. |
| 09:30:00 | Directory snapshot | The account is enabled and locked. | Keep the ticket open and document the next owner. |

An older sign-in saved on a second device could explain the sequence. Unexpected activity could also explain it. The events alone cannot distinguish the two. If the requester recognizes the device, I would ask its owner to check for applications still using saved sign-ins, then follow the approved recovery procedure. If the activity is unfamiliar, I would retain the references and involve security.

To close the ticket, I would confirm access with the requester and recheck the account for a repeat lockout. **Resolution remains pending in this exercise.** No one was contacted or unlocked.

## Reproduce the result

From the repository root, use PowerShell 7.2 or newer. The script reads one fictional JSON file and writes to standard output. It needs no directory module, network, elevated access or credentials.

```powershell
pwsh -NoProfile -File ./scripts/Get-AccountTriage.ps1
pwsh -NoProfile -File ./scripts/Get-AccountTriage.ps1 -Format Json
pwsh -NoProfile -File ./tests/Test-AccountTriage.ps1
```

The tests compare the Markdown output with the [published ticket](handoff.md). They also cover a disabled account, an unverified device, a matching device, incomplete evidence, contradictory timestamps, duplicate records, invalid input and the exact time boundaries.

### Try a different decision

In a PowerShell session, change the fictional account state **in memory**. This leaves the checked-in sample untouched.

```powershell
$sample = Get-Content -LiteralPath ./examples/ad-lockout/case.json -Raw | ConvertFrom-Json
$sample.Directory[0].Enabled = $false
$json = ConvertTo-Json -InputObject $sample -Depth 6
./scripts/Get-AccountTriage.ps1 -CaseJson $json
```

The recommendation changes to **Access owner review**. A disabled account requires an authorization check before routine recovery.

## Scope and limitations

- The fixture contains eight out-of-order records. The script matches domain and username together and keeps six records in the 30 minutes ending at the snapshot, inclusive. R01 occurred one second before the window. R06 has the same username in another domain.
- These are normalized fictional records. The IDs follow Microsoft’s descriptions of [successful sign-in (4624)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [failed sign-in (4625)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625), [lockout (4740)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740) and [unlock (4767)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4767). Device represents workstation or caller context when supplied. Record keys are local to this example.
- The events are a selection. Two visible failed sign-ins do not establish a domain policy threshold. A successful sign-in does not establish that the requester regained access to every application.
- The routing rules are examples for support training. The script does not parse raw EVTX files, poll a domain controller, decide who is authorized or change account state.
