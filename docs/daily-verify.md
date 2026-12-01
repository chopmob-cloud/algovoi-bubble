# Daily archive verification (d1e)

Owner decision: **`verify_all` runs daily**, separately from sealing. `nightly.py` stays a manual/triggered
operation that seals, emits, signs and verifies the bubble it just made; the daily check is the standing
proof that everything already in the archive still verifies.

## What is scheduled

| | |
|---|---|
| Task | `SATS verify_all daily` (Windows Task Scheduler) |
| When | daily 03:10, interactive session only |
| Runs | `bin\verify-daily.cmd` → `sats\verify_all.py C:\Users\admin\local\dot239\archive --pub keys\key.pub.pem` |
| Logs | `archive\_verify\verify-<stamp>.log`, one line per run in `archive\_verify\history.log` |
| Retention | last 90 run logs |
| Exit codes | 0 every bubble PASS · 1 at least one FAIL · 2 no bubbles found |

`/SC ONLOGON` was refused (`Access is denied` — it needs elevation), so the missed-run catch-up is a
shortcut in the user's Startup folder (`SATS verify_all.lnk`) instead: if the machine is off at 03:10,
the check runs at the next logon. Task Scheduler would otherwise skip it silently.

## Proof it runs, and proof it can fail

- `schtasks /Run` → `history.log`: `2026-12-01_105447 rc=0` and
  `archive\2026-12-01: PASS`. Next run `02/12/2026 03:10`.
- Tampered copy (`sats_core.py` + `# tampered`): `verify_all.py ../cache/failtest` →
  `FAIL artifact hash mismatch: sats_core.py; artifact hash mismatch at index 1`, exit **1**.
- Empty root: exit **2**.

The daily check is not a smoke test — it walks every bubble, re-hashes every artifact, re-resolves every
transcript inside the bubble, recomputes the ledger chain and checks the operator signature. A tampered
or truncated archive produces a non-zero exit and a named reason.

## What this does not cover

- It verifies; it does not repair or re-seal. A FAIL is a finding for a human, not a trigger.
- It runs with the operator **public** key only. The private key is never needed on the verify path.
- It only sees what is in `archive/` on this workstation. A bubble that never reached the archive is
  invisible to it.
