# Delivery plan — plan / build / delegate testing / delegate deployment (.239, lanes 8020 and 8021)

Date: 2026-12-02. Owner directive: plan, build, and delegate **testing** and **deployment** across the
.239 model host and both worker lanes. The lanes write the harnesses; the execution and the judgement
stay here, because a lane's claim is not evidence.

## What "deployment" means here

The estate lives in a working tree. A deployable release is: a deterministic archive of a declared
manifest, an integrity check that survives the archive being altered, an install that can be undone.

Two harnesses are needed and neither exists:

| harness | lane | artefact | gate | why |
|---|---|---|---|---|
| release test runner | 8021 | `sats/release_test.py` | `test_release_test` | checks are run by hand from memory; each check's *expected* exit code is never written down, so "it exited 1" is indistinguishable from "it failed" |
| release deploy | 8020 | `sats/deploy_release.py` | `test_deploy_release` | there is no versioned release, no integrity check on install, and no rollback |

## Stage 1 — PLAN (this document)

Two contracts and two gates, written before either lane runs.

## Stage 2 — BUILD

The two harnesses above, built by the lanes against those gates, promoted through
`promotion.promote` — gate against the installed candidate, rollback on refusal. A gate that prints
nothing or runs no tests is a refusal.

Acceptance: two `PROMOTED` lines; `release_test` and `test_deploy_release` green in `sats/`.

## Stage 3 — TEST (delegated harness, executed here)

    python sats/release_test.py --root . --json work/release-test.json

Each check declares its own expected exit code. `pack_verify` on `archive/2026-12-01` **expects 1** —
it must keep finding the empty `logs/security.log` — so a check that expects 1 passes at 1 and a
check that expects 0 fails at 1. A run with no checks is INCONCLUSIVE, never PASS.

Acceptance: report written, verdict PASS, and a deliberate `--only nonexistent-check` exiting 2.

## Stage 4 — DEPLOY (delegated harness, executed here)

    python sats/deploy_release.py build   --root . --out releases --name dot239
    python sats/deploy_release.py verify  --archive releases/dot239-*.zip
    python sats/deploy_release.py install --archive <zip> --target <tmp>/deploy
    python sats/deploy_release.py install --archive <zip> --target <tmp>/deploy   # second release
    python sats/deploy_release.py rollback --target <tmp>/deploy

Acceptance, all observed:

1. building twice from the same tree yields the **same sha256** (deterministic archive);
2. a byte flipped inside an archive is refused on install, named, and nothing is installed;
3. install places `releases/<sha8>/` and repoints `CURRENT`; a second install keeps the first as
   `previous`;
4. `rollback` returns `CURRENT` to the previous release and verifies it;
5. `rollback` with no previous refuses instead of pretending.

## Boundaries

Writes stay inside `sats/`, `docs/`, `jobs/`, `work/`, `releases/` and a temp deploy root. Nothing is
sealed, no pack is rebuilt, retention and autonomy are untouched, and the operator key is not used.
