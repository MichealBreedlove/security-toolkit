# Three access tickets, three different decisions

**Offline support exercise.** A fresh PowerShell run of [Desk.ps1](Desk.ps1) recorded eight transitions across three fictional tickets. Two closed after verification. One went to the group owner for approval. The operator logged handoffs locally. No message was sent and no Active Directory domain or Microsoft 365 tenant was connected.

Times below are the fictional observations on October 5, 2026, in UTC. The [requests](tickets.csv) define the intended outcomes and the [evidence](evidence.csv) supplies the checks. The times do not measure the operator's response speed.

## HD-101 · A returning user cannot open a harvest report

| Journal state | Ticket note |
| --- | --- |
| Investigating | At 14:00, `field01` could not open a report. Direct membership in `Harvest-Reports` was approved but absent. |
| AwaitingCheck | Asked the group owner to restore the approved membership and have the user reopen a sample report. |
| Closed | At 14:10, the same account and group showed membership present. The user check also showed a successful report open. |

**Decision.** Close after both checks. If the group record had changed but the report still failed, the access problem would remain open.

## HD-102 · A license remains after a team transfer

| Journal state | Ticket note |
| --- | --- |
| Investigating | At 14:01, `planner02` still held `Visio-Plan-1`. The approved request called for removal. |
| AwaitingCheck | Asked the license owner to remove the assignment and read the license record again. |
| Closed | At 14:12, the new observation explicitly reported the assignment absent for the same account and license. The license owner's check matched the request. |

**Decision.** Close the assignment request. A missing row would have been inconclusive. The exercise establishes nothing about billing or any other license.

## HD-103 · A trainee asks for menu editing access

| Journal state | Ticket note |
| --- | --- |
| Investigating | At 14:02, `trainee03` lacked `Menu-Editors` membership and had no documented approval. |
| Escalated | Requested a documented decision from the group owner and left access unchanged. A second observation at 14:15 still showed review pending. |

**Decision.** The attempted handoff failed with `Approval missing. Escalate for review.` It added no journal entry. The next owner must record approval or denial before any further action. This ticket remains unresolved.

## Check the run

[Run the exercise](README.md) in a fresh queue. Use `./Desk.ps1 History HD-101` to inspect the first case and substitute each remaining ID in turn. The three histories should contain three, three and two entries respectively. Use `./Desk.ps1 List` to confirm the two closed cases and one escalation.
