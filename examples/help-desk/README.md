# When is it safe to close an access ticket?

A kitchen team member cannot open a report. A planner still has a license from a previous assignment. A trainee wants editing privileges. This offline PowerShell exercise gives each request its own account, target and approval decision.

**Simulation only.** All records are fictional. No directory connection, Microsoft 365 tenant, admin privileges, credentials or PowerShell modules beyond those included with PowerShell are needed. The script changes local ticket state only. The before and after observations are prepared samples.

[Read the three ticket histories](CASES.md) to see the evidence behind two closures and one escalation.

## Run the desk

Open PowerShell 7.2 or later at the repository root.

```powershell
Set-Location ./examples/help-desk
./Desk.ps1 List
./Desk.ps1 Inspect HD-101
./Test-Desk.ps1
```

Tests use fresh, isolated copies of the fixtures. The expected result is 29 checks passed, two simulated closures and one escalation.

| Ticket | Evidence to compare | Decision |
| --- | --- | --- |
| HD-101 | Approved membership in Harvest-Reports is absent. A later observation shows membership and a successful report check. | Close after confirming the user can reopen a sample report. |
| HD-102 | A team transfer left a Visio license assigned. The approved target is absence. | Confirm removal with a new assignment read. An empty export proves nothing. |
| HD-103 | A trainee requests Menu-Editors. Approval is pending. | Escalate to the group owner. Leave privileges unchanged. |

## Worked case · HD-101

The 14:00 UTC sample shows a missing group membership. Check the request against the exact account and group. A change request goes to the group owner only after approval. In this exercise the handoff writes a journal entry and sends no message.

```powershell
./Desk.ps1 Start HD-101 -Note 'Report access denied. Approved membership is missing.'
./Desk.ps1 Handoff HD-101 -Note 'Group owner to restore Harvest-Reports, then ask the user to reopen a report.'
./Desk.ps1 Inspect HD-101 -Snapshot After
```

At 14:10 UTC the matching record shows the requested membership. Its check says the user reopened a sample report. Read that evidence before supplying the confirmation switch.

```powershell
./Desk.ps1 Close HD-101 -Confirmed -Note 'Reviewed fresh membership and the successful user check.'
./Desk.ps1 History HD-101 | Format-Table State, Actual, Note -Wrap
```

| State | Observed membership | What changed |
| --- | --- | --- |
| Investigating | Absent | The ticket now has a recorded baseline. |
| AwaitingCheck | No new observation | The group owner has a specific action and success criterion. |
| Closed | Present | The new observation and user check support closure. |

The exercise models direct membership and one functional check. It cannot establish every source of effective access. A note or confirmation alone cannot close a ticket. Missing approval, a changed target, duplicate or absent rows, a stale timestamp or a mismatched result blocks closure. Confirmation is the operator's attestation that they reviewed the free-text check.

## Escalate instead

```powershell
./Desk.ps1 Start HD-103 -Note 'Requested group is absent. No authorization on file.'
./Desk.ps1 Escalate HD-103 -Note 'Ask the owner to approve or deny edit access. No change made.'
./Desk.ps1 List
```

**Open → Investigating → AwaitingCheck → Closed** is the normal path. An investigating ticket or one awaiting a check can instead move to **Escalated**. Closed and escalated tickets leave this desk's scope. To replay, pass a new queue name to every command, for example `./Desk.ps1 Start HD-101 -Queue round2 -Note 'Reviewing access'`. The default queue is `practice`.

## Files and limits

- [tickets.csv](tickets.csv) records the requested outcome and approval. [evidence.csv](evidence.csv) supplies the two observations per ticket. Match by account, source and item. Times are UTC.
- [Desk.ps1](Desk.ps1) appends a local event for each successful transition. Each journal lives in the ignored `.state/` directory. Use one local operator at a time. Files are editable, with no tamper protection or synchronization.
- [Test-Desk.ps1](Test-Desk.ps1) checks both outcomes, malformed evidence, unauthorized transitions, event order and queue isolation. Keep real employee data, access records and secrets out of this exercise.

## Extend the exercise in a separate training environment

These are suggested lab exercises. The supplied results come solely from the sample CSVs.

1. **Windows domain.** In an isolated test network, use disposable server and client VMs, one synthetic account, a test group and a share containing a single dummy report. Take a baseline snapshot. Record direct membership and a test open. With the lab owner's approval, have the administrator correct the membership, refresh the test user's session and try the same report. Compare the membership and functional outcomes. If they differ, escalate with both observations. Revert the VMs after the exercise.
2. **Microsoft 365.** Use a separate, authorized training tenant and a synthetic user. Check available test licenses first. Record the assignment source and intended outcome. Have the tenant administrator handle any approved change using existing test entitlements. Recheck after processing. Distinguish a direct assignment from one inherited from a group. Restore the baseline and avoid modifying shared groups or purchasing services.
3. **Evidence.** Keep raw exports private. Translate only fictional or redacted observations into a fresh local copy of the schema. Record the actual observation times, expected state and result. Keep the sample run separate from any real lab validation.
