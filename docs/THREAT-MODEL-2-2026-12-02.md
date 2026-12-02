# Threat model 2 — the release path, the lane, and what still has no defence

The first catalogue (`sats/threat_model.py`, 22 rows) models the sealed-pack estate: six adversaries,
five assets, every row naming its control, its module, its test and — the honest half — its residual.
It has a blind spot the estate grew into: **it never models shipping**. A sealed pack is worthless if
the tree that verifies it can be replaced on the way to the host, and the tree is now written by model
lanes and gated by a profile that a lane can rewrite.

This second pass adds ten rows (T23-T32), one asset (`release`), two adversaries (`S1_lane`,
`R1_release`), and a machine-checked list of gaps (`GAPS`) — threats with **no** control, each naming
the artefact that would close it.

## Trust boundaries added

| boundary | what crosses it | who can stand on the wrong side |
|---|---|---|
| archive → install target | member paths, member types, member count | whoever hands over the archive (`R1_release`) |
| installed tree → first run | the bytes a verifier hashed vs the bytes that execute | anyone with write access after verify |
| gate → ledger | the claim that a check ran, at that path, with that rc | anyone who can write evidence |
| lane → repository | the files a worker may write | the worker and its prompt (`S1_lane`) |
| suite → report | counts a suite measured vs counts a report states | a rewrite that keeps the summary line |

## Rows added (all controls exist and are tested today)

| id | stride | asset | adversary | threat | control |
|---|---|---|---|---|---|
| T23 | T | release | R1_release | installed tree differs from the verified archive | install re-hashes the extracted tree against the archive manifest |
| T24 | S | release | R1_release | unverified archive extracted before anyone checks it | `verify_archive` refuses before a member is written |
| T25 | D | release | R1_release | rollback to a release never recorded | rollback refuses without a real `PREVIOUS` |
| T26 | T | evidence | R1_release | report states counts the run never measured | a counts check that cannot parse is a failure; uncounted is null |
| T27 | S | evidence | R1_release | gate log from another build stands in | log carries cmd, cwd, start, end, rc; hash rides in the ledger block |
| T28 | R | evidence | C2_host | silent gate hashes like a clean run | missing or empty log refused at seal time |
| T29 | R | evidence | S1_lane | fast switch sneaks into the ship gate | `SATS_FAST` is opt-in; the default is the full run |
| T30 | T | evidence | ai | counted suite reports zero for a silent suite | counts are null, never zero |
| T31 | T | evidence | S1_lane | module that does not parse ships | every `.py` must `ast.parse` |
| T32 | E | release | R1_release | profile shrinks to the checks that pass | profile pinned by name, order and expected code |

Each row's residual is preserved in the module — the gate refuses "none", a label, a sentence under
five words, or boilerplate.

## Gaps — threats with no control (machine-checked)

| id | threat | why it is open | planned |
|---|---|---|---|
| G1 | archive member path escapes the target | `install` calls `zipfile.extractall` | `safe_extract.py` |
| G2 | duplicate member names, last write wins | `extractall` overwrites silently | `safe_extract.py` |
| G3 | symlink member redirects a write outside the tree | member types are never inspected | `safe_extract.py` |
| G4 | worker output rebinds standard-library functions | `dispatch` restores supplied files and rejects non-compiling code, but nothing refuses a module that reassigns `os.remove` at import | `test_dispatch.py` |

The gate (`test_threat_model.GapTests`) enforces the discipline: a `planned` path that exists on disk
is a **failure** — the row must graduate into `CATALOGUE` with a residual and a test. A gap cannot be
declared closed by editing prose.

## Phases

| phase | work | owner | done when |
|---|---|---|---|
| A | model: rows, adversaries, asset, gaps | orchestrator (judgement) | `test_threat_model` green, 24 tests |
| B | gates for the missing controls, red first | orchestrator | gate fails because the module is absent |
| C | `safe_extract.py` | lane 8020 | gate green, promoted |
| D | wire into `deploy_release.install`; G1-G3 graduate to `CATALOGUE` | orchestrator | install refuses an escaping archive, full suite green |
| E | next round: G4 dispatch guard; manifest entry with no hash accepted by `pack_verify`; adjacent control plane (HMAC transition, hash-chained ledger) modelled in its own repository, not this one | — | — |

## Not in scope

The Christine control plane (operator-key separation, hash-chained task ledger, M3 HITL policy) is a
different trust domain with its own repository and its own server-side gates. Its threats belong in
that tree's model, not this one; importing them here would suggest this catalogue covers them.
