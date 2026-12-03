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
| T33 | T | release | R1_release | archive member path escapes the install target | absolute and traversal members refused before a byte is written; all-or-nothing |
| T34 | S | release | R1_release | duplicate member names, last write wins | a repeated normalised name condemns the whole archive |
| T35 | T | release | R1_release | symlink member redirects a write outside the tree | link members refused on mode bits; a link inside an existing target refused at merge |
| T36 | T | evidence | S1_lane | a guard that rebinds the standard library disables itself | importing the module must leave `os.symlink`, `os.path.islink`, `os.remove`, `os.rename`, `os.replace` identical |
| T37 | T | evidence | S1_lane | a lane's module rebinds the stdlib at import, so every later check reads its version | the dispatcher parses a written module before accepting it and refuses a module-level write into an imported stdlib module |
| T38 | D | availability | C2_host | a peer names an unbounded number of suites and the server parses every one | `client_hello` and `_parse_client_hello` refuse more than `MAX_SUITES` (32) before generating keys or parsing further |
| T39 | T | evidence | C1_ciphertext | two blobs mean the same decision, so a signature covers one and not the other | one encoding: same fields give identical bytes, every pinned blob re-encodes to itself, 12 951 single-bit mutants keep no original fields |
| T40 | S | confidentiality | C1_ciphertext | a peer chooses a weaker suite than the one it meant to offer | selection is exact and both-sided, the suite vector rides in the transcript, and a stripped hello makes the original client reject the server's confirm |
| T41 | P | release | C2_host | a dependency is upgraded on the host and the suite still passes because it tests whatever is installed | `sats/requirements.lock` is audited: every third-party import pinned, every pin hashed, installed version equals the lock, non-zero exit otherwise |

Each row's residual is preserved in the module — the gate refuses "none", a label, a sentence under
five words, or boilerplate.

## Gaps — threats with no control (machine-checked)

| id | threat | why it is open | planned |
|---|---|---|---|
| G1 | archive member path escapes the target | `install` calls `zipfile.extractall` | `safe_extract.py` |
| G2 | duplicate member names, last write wins | `extractall` overwrites silently | `safe_extract.py` |
| G3 | symlink member redirects a write outside the tree | member types are never inspected | `safe_extract.py` |

G1–G3 graduated into `CATALOGUE` as T33–T35 when `safe_extract.py` landed; **G4 graduated into T37**
on 2026-12-02 when `sats/test_dispatch.py` arrived, with the control in `../dispatch.py`:

- `_reject_stdlib_rebinding` parses each written `.py` before the accept step runs and refuses a
  module-level write into an imported stdlib module — assignment, `AnnAssign`/`AugAssign` target, or
  `setattr(<module>, "name", …)`. The file is replaced by the previous attempt, or removed if there
  is none, and the pass is not accepted.
- It does not execute the module to find out. The failure it guards against is a module that compiles
  cleanly and makes every later check read the stdlib through its own version.
- Residual, stated in the row: the check is static and reads module-level statements only. A
  rebinding performed inside a function that another file calls at import is not seen.

The gate (`test_threat_model.GapTests`) enforces the discipline: a `planned` path that exists on disk
is a **failure** — the row must graduate into `CATALOGUE` with a residual and a test. A gap cannot be
declared closed by editing prose. That rule fired on this change and is why T37 exists.

## Phases

| phase | work | owner | done when |
|---|---|---|---|
| A | model: rows, adversaries, asset, gaps | orchestrator (judgement) | `test_threat_model` green, 24 tests |
| B | gates for the missing controls, red first | orchestrator | gate fails because the module is absent |
| C | `safe_extract.py` | lane 8020 | gate green, promoted |
| D | wire into `deploy_release.install`; G1-G3 graduate to `CATALOGUE` | orchestrator | install refuses an escaping archive, full suite green |
| E | next round: manifest entry with no hash accepted by `pack_verify`; adjacent control plane (HMAC transition, hash-chained ledger) modelled in its own repository, not this one | — | — |

## Not in scope

The Christine control plane (operator-key separation, hash-chained task ledger, M3 HITL policy) is a
different trust domain with its own repository and its own server-side gates. Its threats belong in
that tree's model, not this one; importing them here would suggest this catalogue covers them.
