# E6 — resource limits and hostile paths

A verifier that reads whatever it is handed is a denial-of-service target. `sats_limits.py` makes the
rules about the *string* and about *sizes*, enforced before anything reaches the filesystem.

## Caps

| constant | value | where it bites |
|---|---|---|
| `MAX_PATH_LEN` | 260 chars | `check_path` |
| `MAX_DEPTH` | 32 segments | `check_path` |
| `MAX_SEGMENT_BYTES` | 255 UTF-8 bytes | `check_path` |
| `MAX_ARTEFACT_BYTES` | 64 MiB | `_read_file_bytes` via `stat`, before the open; bubble assembly |
| `MAX_BLOCKS` | 10 000 | `verify` mid-parse; bubble assembly |
| `MAX_LEDGER_BYTES` | 256 MiB | `verify` before parsing; total bubble size |

## Path rules

Relative, `/`-separated, and: no empty / `.` / `..` segment, no control character, no backslash, no
leading `/` or `~`, no `:`, ≤ 32 segments, each 1..255 UTF-8 bytes, no trailing space or dot, and no
reserved device-name stem. Non-`str` raises `LimitError` (never `TypeError`) so callers catch one type.

Device stems are resolved the way Windows resolves them: strip trailing spaces and dots from the
segment, take the part before the first dot, strip trailing spaces again. **Measured on this host**:
`CON .txt`, `NUL .` and `CON.` all resolve to the device — `open()` succeeds, `os.remove()` is denied
with `WinError 5`, and nothing appears on disk. A laxer rule (split on the dot first) lets
`CON .txt` through, which is why the rule is written this precisely.

## Wiring

| site | guard |
|---|---|
| `sats_seal._read_file_bytes` | `stat` then `check_artefact_size` — an oversized artefact is refused, never read |
| `sats_seal._resolve_path` | `check_path` on the stored string before it is joined to the root; the existing root-escape check stays as the second line |
| `sats_seal.verify` | ledger size before parsing; block count mid-parse, returning a verdict with a reason rather than raising |
| `seal_bubble` | block count while reading, per-artefact cap and a running total before any output is written |

## Evidence

- Gate `jobs/sats-limits/test_limits.py` — 19 tests, **10 000 generated hostile names in ten families**
  all refused and **500 legitimate names all accepted** (the positive control is what stops "raise on
  everything" from passing; it does fail that way, 6 errors).
- Discrimination proved before dispatch: no module → error; blocklist-only weakenings → 11 failures;
  refuse-everything → 6 errors; reference → OK in 0.04 s.
- **Differential test**: lane module vs orchestrator reference over **200 000 independent inputs**
  (different seed, different families, control characters, device names, unicode) — **0 divergences**,
  and identical decisions for every size-function edge case.

## What the differential test caught

Round 1 of the lane's module passed the gate as originally written and was still wrong: it split on the
first dot *before* stripping trailing whitespace, so `CON .txt` was accepted. The contract, not the lane,
was under-specified. The fix was to pin the stem rule in the contract text with the measured Windows
behaviour as the justification, add the cases to the gate, and send it back — the repair passed on the
next attempt, and the 200 000-input differential now agrees everywhere.
