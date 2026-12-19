# HD-1042 | Escalate to identity support

**Offline Active Directory simulation** | Fictional support ticket

The account locked at 09:26:38 UTC after an unlock at 09:20:00 UTC. The caller was DESK-12. The requester reported LAPTOP-07. Verify identity and confirm whether the requester recognizes DESK-12. Check for saved sign-ins with the device owner before another unlock. Refer unrecognized activity to security.

## Evidence

- The requester reported **LAPTOP-07** for account **DEMO\casey**.
- The snapshot at 2026-11-18 09:30:00 UTC shows the account was **enabled and locked**.
- Reviewed 6 events from 09:00:00 through 09:30:00 UTC. Excluded 2 outside the account or time window.
- The selected events include 2 failed sign-ins.

| Record | UTC | Event | Observation | Device |
| --- | --- | --- | --- | --- |
| R02 | 09:12:00 | 4625 | Failed sign-in | LAPTOP-07 |
| R03 | 09:12:03 | 4740 | Lockout | LAPTOP-07 |
| R04 | 09:20:00 | 4767 | Unlock | Unavailable |
| R05 | 09:21:00 | 4624 | Successful sign-in | LAPTOP-07 |
| R07 | 09:26:35 | 4625 | Failed sign-in | DESK-12 |
| R08 | 09:26:38 | 4740 | Lockout | DESK-12 |

## Handoff limits

Device names alone cannot identify a person or establish the cause. This report made no directory changes.
