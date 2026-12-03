# Outstanding gate findings: fixed and re-proven

Date: 2026-12-03 (UTC). Branch `fix/outstanding-gate-findings`.
Commits: `cdd0ed6` (docs gate + registry), `1f1a819` (lock closure).
Parent: `8035ae1`. Nothing pushed; the `delivery` remote is `no_push`.

Every number below is quoted from the run's own log, not from a summary.

## What was outstanding

| id | finding | status |
|----|---------|--------|
| V3 | `test_docs_references` asserted that every "elsewhere on this host" row names a path that exists. Those paths belong to the writing machine, so the gate failed 7 of 31 rows on the gate host and would fail on any fresh clone. | fixed |
| V4 | `sats/requirements.lock` pinned `cryptography` alone. `pip --require-hashes` refuses `cffi` and `pycparser`, so a fresh-venv install of the lock failed. | fixed |
| — | The registry parser matched `.py` rows only, so 22 cited non-`.py` files were invisible to the gate, including the two evidence files this branch registers. | fixed |
| — | The registry header tally was stale at the parent commit (claimed 108/404/31; live 132/274/27). | fixed |

## Fix shape

`V3` was split rather than deleted. A row's path is **local** when it is relative and
resolves inside the tree, and **foreign** when it is absolute or points outside it.
Local paths are always existence-checked. Foreign paths are checked for a recognised
disposition by default and for existence only under `SATS_VERIFY_FOREIGN=1` on the
owning host. Absoluteness uses `WIN_ABS` as well as `os.path.isabs`, because a Windows
drive path is not absolute to POSIX and the gate must classify identically on either host.

Every exemption ships with a fixture control: a foreign row with no disposition still
fails, and the opt-in still bites when the path is gone.

The parser widening exposed four pre-existing rows dispositioned "key material", so that
phrase was added to `LOCATIONS` rather than leaving them unclassified.

## Local proof

Module: `Ran 23 tests ... OK`, rc=0.
Opt-in on this host: `SATS_VERIFY_FOREIGN=1` fails
`test_a_row_that_names_a_path_names_one_that_exists`, as designed.

Mutation matrix, seven mutants, each removed alone:

| mutant | what it breaks | result |
|--------|----------------|--------|
| M1 | existence assert made fail-open | TEETH |
| M2 | local/foreign split inverted | TEETH |
| M3 | `WIN_ABS` removed | TEETH |
| M4 | undispositioned-foreign guard removed | TEETH |
| M5 | opt-in made unconditional | TEETH |
| M6 | parser re-narrowed to `.py` | TEETH |
| M7 | "key material" disposition removed | TEETH |

`MUTATION_MATRIX_PASS`, rc=0. Every restore byte-identical, `FINAL_SHA_MATCH: True`.

Header numerals recomputed from the live tree and compared to the prose:
`HEADER_MATCHES_LIVE: True` — 132 cited `.py` names, 274 basenames, 27 absent,
56 rows (34 `.py`, 22 other), dispositions 28 / 18 / 5 / 4 / 1, zero unclassified.

## Clean room (vlab-guac, container `bubble-vlab-clean`, python 3.12.16)

Root `/work-fixF`, staged from `git archive` of the working tree, 176 `.py` files,
zero CRLF in live sources. Harness `cleanroom.sh` with only `WORK=` changed.

Launched 23:34:02 UTC, `CLEANROOM_RC=0`:

```
PASS  compileall (sats + root)
PASS  pip check (offline install closure)
FINDING  lockfile --require-hashes in a FRESH venv rc=0
PASS  full suite, run 1
PASS  full suite, run 2 (their doc says twice)
PASS  worker_gate.py (their named-exclusion gate)
WORKER GATE  PASS  1040/1040 passed, 0 failed, 0 errored, 0 excluded
PASS  security_suite.py (their two red-team suites)
PASS  NC1 gate goes red when the V8 bound is removed
PASS  NC2 gate goes red when the epoch AAD binding is removed
PASS  sats_core.py restored byte-identical
PASS  bubble_life.py restored byte-identical
PASS  restored tree: contract + life tests green
failed stages: 0
CLEANROOM GREEN
```

`release_test rc=0` is reported as a FINDING by the harness because it expected the
pre-existing V3 failure; V3 is now fixed, so zero is the correct result.

## Security validate

Launched 23:37:14 UTC, `SECVALIDATE_RC=0`:

```
PASS  secret sweep (planted control fired)
files scanned: 272
secret hits: 2
CONTROL planted secret detected: True
controls: 6/6 honest cases succeeded
attacks: 32  blocked=32  landed=0  wrong-type/crash=0
SCORE attacks=32 blocked=32 landed=0 wrong_type=0 controls_ok=6/6
PASS  every attack blocked, every honest control succeeded
SCORE controls=4 teeth_proven=4 vacuous=0
PASS  every dropped guard let its attack land
failed stages: 0
SECURITY VALIDATE GREEN
```

The two secret hits are the PEM fixtures in `sats/test_custody.py:194` and
`sats/test_ops.py:55`, unchanged from the baseline.

## Independent review

Both reviewers saw the same bytes: post `66b9dd7a24241dd3`, mutant `a485fbb62034e7ad`,
diff 23,011 bytes.

| reviewer | real change | fail-open mutant |
|----------|-------------|------------------|
| Claude (sonnet) | clean | block, names the trivial `assertIsInstance` |
| Mistral | clean | block, names the same assert |

No split. Both mutants were blocked at the exact line the mutation replaced, so both
reviewers were shown able to fail before their clean verdicts were counted.

Earlier rounds on superseded bytes produced three findings, each tested against the
source before acting:

- Mistral: the docstring promised existence checks the code did not perform. **True**,
  fixed by the opt-in plus honest prose.
- Claude: the `.py`-only parser silently dropped the two new `.json` rows. **True**,
  measured (34 rows parsed, both JSON rows absent), fixed by widening.
- Mistral: the header tally was stale. **True**, but attribution corrected — the `.py`
  tally and "16 never built" were already wrong at the parent (live 132/274/27, 14 never
  built); this branch adds 2 to the elsewhere count.
- Claude: "5 on a worker" has no matching `LOCATIONS` prefix. **False as stated** — the
  rows read `on worker 8020 ... /opt/sats/...` and `/opt/` is in `LOCATIONS`, so they
  pass. The header label was reworded to match the row text anyway.
- Claude: single-hash `cffi`/`pycparser` pins are platform-specific and the comment
  claimed the wheels ship in `artefacts/`. **Partly true** — `git ls-files` carries no
  `.whl`; the harness stages them. The comment now states the Linux/x86_64/cp312 scope.

## Committed tree equals gated tree

sha256 of `git show HEAD:<path>` against the bytes the gate ran on:

| file | sha256 |
|------|--------|
| `sats/test_docs_references.py` | `66b9dd7a24241dd3fef01dd5018b57f1426393b86c26b5e4f234966f315d505a` |
| `docs/REFERENCED-FILES.md` | `6b7da3e6ef1b76aee997a351402f43d399d06dbd811e89ca06f0552678ed20d2` |
| `sats/requirements.lock` | `bd49e0b38de0095a96a6c7cbbd16dcbc81fbbdacbfd169895393534014934a53` |

All three match.

## Not proven here

- The full suite on this Windows host: two `test_supply` cases fail locally
  (`test_the_audit_exits_zero_on_this_tree`, `test_the_live_environment_satisfies_the_lock`)
  under Python 3.14.9 / cryptography 50.0.2. The container runs 3.12.16 / 50.0.1 and is
  1040/1040. Attribution to the interpreter/dependency mismatch is **unproven**; it would
  be settled by running the suite in a 3.14 venv with the locked versions.
- The timing flake was attributed earlier by repetition: 2/12 failures on pristine
  `a5b1d41`, 0/12 on the fix tree.
- No reboot of vlab-guac has been performed, so firewall, SSH socket activation and swap
  persistence across reboot remain unproven.
