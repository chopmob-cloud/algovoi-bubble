# Referenced files

Every `.py` filename cited in `docs/*.md` must resolve in this bundle. Where it does not, the
reason is recorded here — by name, with where the file actually is. Silence is not an exception:
`test_docs_references.py` accepts a cited name only if a file of that name exists somewhere in the
bundle **or** this table carries a row for it, and it fails a row that nothing cites. The table also
records non-`.py` files the docs cite (json, txt, log, pem); those rows are parsed and classified by
the same gate.

    python -m unittest test_docs_references        # from sats/

Measured 2026-12-03 over this tree: **138** `.py` names cited in `docs/`, **292** basenames present
in the tree, **27** cited `.py` names absent from the tree. The table carries **56** rows — **34**
`.py` and **22** other files. Dispositions: **28 elsewhere on this host**, **18 never built**,
**5 on worker 8020/8021 under `/opt/`**, **4 key material never shipped**, **1 quoted from a report**.

`elsewhere on this host` rows name a path on the machine that wrote them. By default the gate
checks their disposition, not their existence, so the suite runs on any host. On the machine that
owns those paths, run with `SATS_VERIFY_FOREIGN=1` and the gate checks `os.path.exists` on them as
well, so the disposition cannot rot into prose there.

| file | where it lives | what it is |
|---|---|---|
| `christine_library_gate.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/christine_library_gate.py` | library gate from the arena tree; kept in the previous edition, not part of the bubble bundle |
| `level_inventory.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/level_inventory.py` | CTF level inventory tool; previous edition |
| `level_visual_audit.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/level_visual_audit.py` | CTF level screenshot audit; previous edition |
| `model_front.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/modelfront/model_front.py` | model-front service named in the serving contract; previous edition |
| `permanence.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/work/permanence/permanence.py` | permanence probe, lives in the previous edition's work directory |
| `push.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/work/g5/push.py` | gate-5 experiment script, previous edition |
| `quality.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/quality.py` | level quality scorer cited by the level-quality plan; previous edition |
| `seal_bubble_v1_263.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/cache/seal_bubble_v1_263.py` | the v1.263 seal whose behaviour the attribution note compares against; cache of the previous edition |
| `smoke_239.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/smoke_239.py` | .239 model smoke test cited by the playbook; previous edition |
| `task_state.py` | elsewhere on this host: `C:/Users/admin/local/memory/task_state.py` | the task-state CLI the playbook tells a worker to call |
| `verify.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/work/g5/verify.py` | gate-5 experiment script, previous edition |
| `verify_manifest.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/work/sats-h2b-20261201-182838/verify_manifest.py` | manifest verifier from the h2b attempt in the previous edition |
| `verify_publish.py` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/verify_publish.py` | publish verifier cited by the level roadmap; previous edition |
| `visual_audit.py` | elsewhere on this host: `C:/Users/admin/local/ctf-maze/tests/e2e/visual_audit.py` | CTF maze visual audit harness, lives in the maze project |
| `server.py` | quoted from a report | named in `serving-contract.md` as the standalone deliverable of a worker whose attempt failed; not a file of this estate |
| `bench_timing.py` | not built | planned by `sats-campaign-plan.md` T9 (timing side channel, 20 000 samples); no file of this name exists |
| `custody_demo.py` | not built | described in `bubbles.md` as running on the workers under `/opt/sats`; not in this bundle and not on this host |
| `drill.py` | not built | shorthand in `phase-f-plan.md` F3 for the recovery drill; the implemented module is `sats/recovery_drill.py` |
| `reseed.py` | not built | planned by `frontier-hardening.md` (re-seed, re-split, re-seal forward); no file of this name exists |
| `sats_redteam.py` | not built | planned by `ai-cryptanalysis-advisory.md` T13 (ten deterministic protocol attacks) |
| `sats_refparse.py` | not built | planned by `sats-campaign-plan.md` T3 (independent reference parser) |
| `sats_vectors.py` | not built | planned by `sats-campaign-plan.md` T2 (wire conformance vectors) |
| `test_attribution.py` | not built | the attribution manifest is implemented and tested as `sats/test_manifest_attribution.py`; this name is the plan's F2 label |
| `test_bounds.py` | not built | planned by `sats-campaign-plan.md` T5 (resource bounds) |
| `test_dispatch.py` | not built | planned control for gap **G4** in `sats/threat_model.py`: dispatch restores supplied files and rejects non-compiling code, but nothing yet refuses a module that rebinds standard-library functions at import |
| `test_downgrade.py` | not built | planned by `sats-campaign-plan.md` T8 (downgrade matrix) |
| `test_drill.py` | not built | the drill is implemented and tested as `sats/test_recovery_drill.py` (8/8, 1 POSIX-only skip); this name is the plan's F3 label |
| `test_kat.py` | not built | the known-answer tests are implemented as `sats/test_sats_kat.py` (11/11); this name is the plan's F5 label |
| `test_kdf.py` | not built | planned by `sats-campaign-plan.md` T7 (domain separation) |
| `test_supply.py` | not built | planned by `sats-campaign-plan.md` T10 (supply chain: pinned wheel hash) |

## Cited by path rather than by module name

`sats/referenced_files.py` scans every backticked token, not only `.py` names, so the files above
are not the whole story. The names below are cited in `docs/` as paths — key material, licences,
logs and generated reports. Same rule: each row says where the thing actually is, or that it was
never built.

| file | where it lives | what it is |
|---|---|---|
| `Users\admin\local\dot239\sats\keys\key.priv.pem` | key material — never shipped | signing key from the previous edition; deliberately absent |
| `Users\admin\sats-custody\key.priv.pem` | key material — never shipped | custody key outside the estate; deliberately absent |
| `key.priv.pem` | key material — never shipped | generic citation of the same key |
| `priv.pem` | key material — never shipped | generic citation of the same key |
| `sats-custody/key.priv.pem` | key material — never shipped | custody key; deliberately absent |
| `sats/keys/key.priv.pem` | key material — never shipped | signing key; deliberately absent |
| `signer.pub.pem` | elsewhere on this host: `C:/Bubble/nightly/2026-12-02/signer.pub.pem` | the public half, produced by the nightly run |
| `history.log` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/archive/_verify/history.log` | verification history of the previous edition |
| `archive\_verify\history.log` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/archive/_verify/history.log` | same file, cited with its archive path |
| `bin\verify-daily.cmd` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/bin/verify-daily.cmd` | daily verification wrapper of the previous edition |
| `bubble\run_nightly.cmd` | elsewhere on this host: `C:/Bubble/run_nightly.cmd` | nightly driver on the bubble host |
| `nightly.log` | elsewhere on this host: `C:/Bubble/nightly/nightly.log` | nightly run log |
| `pack-report.json` | elsewhere on this host: `C:/Bubble/nightly/2026-12-02/pack-report.json` | pack report produced by the nightly run |
| `job.json` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/jobs/case-card/job.json` | per-job input, one per dispatch; kept with the previous edition's jobs |
| `task.md` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/jobs/case-card/task.md` | per-job brief, generated per dispatch |
| `work/release-test.json` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/work/release-test.json` | release report of the previous edition |
| `results/dispatch-sats-rotate-20261201-174805.json` | elsewhere on this host: `C:/Users/admin/local/dot239.pre-bubble-2026-12-02-1757/results/dispatch-sats-rotate-20261201-174805.json` | one recorded dispatch result |
| `level.json` | elsewhere on this host: `C:/Users/admin/local/ctf-maze/levels/audit-avenue/level.json` | CTF level definition, lives in the maze project |
| `assets/LICENCE-CC0.txt` | elsewhere on this host: `C:/Users/admin/local/ctf-maze/levels/_kit/assets/LICENCE-CC0.txt` | licence of the level kit assets |
| `vendor/LICENCE-tween.txt` | elsewhere on this host: `C:/Users/admin/local/ctf-maze/levels/_kit/vendor/LICENCE-tween.txt` | licence of the vendored tween library |
| `requirements.txt` | elsewhere on this host: `C:/Users/admin/local/ctf-maze/requirements.txt` | the only requirements file on this host belongs to the maze project |
| `dot239/evidence/gameplay-audit.json` | elsewhere on this host: `C:/Bubble/christine-devnet-handover-2026-12-02/dot239/evidence/gameplay-audit.json` | the live gameplay audit the level roadmap is grounded in; previous edition's evidence, not part of the bubble bundle |
| `level-topics.json` | elsewhere on this host: `C:/Bubble/christine-devnet-handover-2026-12-02/dot239/evidence/level-topics.json` | level topic inventory cited beside the gameplay audit; previous edition's evidence |
| `challenge.json` | not built | named in an older level brief; no file of this name exists |
| `device.txt` | not built | named in an older enrolment note; no file of this name exists |
| `library/left-out.json` | not built | described as an exclusion list in the library brief; never written |
| `retired/DESTROYED-epoch1.txt` | not built | described as the epoch-1 destruction receipt; no file of this name exists |
| `custody_demo.py` | on worker 8020 and 8021 at /opt/sats/custody_demo.py | worker-resident runtime file seen in `/opt/sats` during the Stage 1 survey; never part of this bundle |
| `live_adversary.py` | on worker 8020 and 8021 at /opt/sats/live_adversary.py | worker-resident red-team driver seen in `/opt/sats`; never part of this bundle |
| `live1.py` | on worker 8021 at /opt/sats/live1.py | worker-resident experiment seen in `/opt/sats` on AI2 only; never part of this bundle |
| `live3.py` | on worker 8021 at /opt/sats/live3.py | worker-resident experiment seen in `/opt/sats` on AI2 only; never part of this bundle |
| `merge_demo.py` | on worker 8021 at /opt/sats/merge_demo.py | worker-resident demo seen in `/opt/sats` on AI2 only; never part of this bundle |
