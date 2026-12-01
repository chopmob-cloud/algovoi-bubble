# Files the docs name that are not in this bundle

A doc that names a file is telling a reader where to look. Thirty-four of the names in these
docs point outside `sats/`, and some point outside the bundle entirely: tools that stayed on
another host, scripts that were planned and never written, and a few that were renamed on the
way in. This table is the map. `sats/test_docs_references.py` enforces it in both directions,
so a name cannot be cited without a row here, and a row cannot survive after nothing cites it.

Vocabulary for "where it lives":

- `work/` — a working script in this estate, but `work/` ships only `campaign/`.
- `dot239` — the level/serving estate on the dot239 host. Not part of this bundle.
- `/opt/` — a file on the GPU workers (`bb-8020`, `bb-8021`). Not part of this bundle.
- `cache/` — a file deliberately kept outside `sats/`. Not part of this bundle.
- `not built` — planned in a tranche document and never written under this name.
- `quoted` — named only to report somebody else's failure, not this estate's file.

| file | where it lives | what it is |
|---|---|---|
| `bench_timing.py` | not built | T9 constant-time bench from `sats-campaign-plan.md`. No timing bench ships here. |
| `campaign.py` | not built | The T12 operational runner (deploy, gate, seal) from `sats-campaign-plan.md`. `work/campaign/run.py` is the lane campaign runner, a different job. |
| `christine_library_gate.py` | dot239 | Loads the deployed page with the network blocked; described in `christine-library-brief.md`. |
| `custody_demo.py` | `/opt/` sats on both workers | The live custody demonstration in `bubbles.md`; ran at `/opt/sats`. |
| `dispatch.py` | dot239 | The dispatch harness. `work/campaign/run.py` refers to it at the bundle root, so the runner cannot dispatch from this bundle either. |
| `drill.py` | not built | F3 of `phase-f-plan.md`. The drill shipped as `recovery_drill.py`, gated by `test_recovery_drill.py`. |
| `level_inventory.py` | dot239 | Structural level audit in `model-lane-playbook.md`. |
| `level_visual_audit.py` | dot239 | Behavioural level audit (login, enter, screenshot, motion). |
| `make_job.py` | dot239 | Builds `dot239/jobs/<id>/job.json` with its harness embedded. |
| `model_front.py` | dot239 | The model multiplexer on `:11434` described in `serving-contract.md`. |
| `permanence.py` | `work/` `permanence/permanence.py` | The driver that sealed the 365 eras tabled in `bubble-composition.md`. `work/` ships only `campaign/`, so the table can be read here but not re-run from these files; the partition logic itself is `exposure.py`, gated by `test_exposure.py`. |
| `pipeline.py` | dot239 | The six-stage level pipeline. |
| `push.py` | `work/` `g5/push.py` | The `qm guest exec` base64 push in `foreign-host-hash-pass.md`. `work/` ships only `campaign/`. |
| `quality.py` | dot239 | The motion/palette/first-beat quality gate. |
| `reseed.py` | not built | The next item in `frontier-hardening.md`, written up as the highest-value missing piece. |
| `sats_redteam.py` | not built | T13 of `ai-cryptanalysis-advisory.md`. Shipped as `sats_attacks.py` (ten attacks, `ATTACKS`) and gated by `test_redteam.py`. |
| `sats_refparse.py` | not built | T3 independent parser from the spec. |
| `sats_vectors.py` | not built | T2 wire-conformance vectors. |
| `seal_bubble_v1_263.py` | `cache/` `seal_bubble_v1_263.py` | The pre-rewrite 263-line module kept outside `sats/` when `seal_bubble.py` was rebuilt (`attribution.md`). |
| `server.py` | quoted | A worker's failed deliverable in `serving-contract.md`, named to show the job produced a standalone server instead of a test. |
| `smoke_239.py` | dot239 | Read-only pre-dispatch smoke check. |
| `task_state.py` | dot239 | Records job state into the graph (`task_state.py set`). |
| `test_attribution.py` | not built | F2 gate of `phase-f-plan.md`. Shipped as `test_manifest_attribution.py`. |
| `test_bounds.py` | not built | T5 resource bounds. Limits ship as `sats_limits.py`, gated by `test_limits.py` and `test_limits_wiring.py`. |
| `test_downgrade.py` | not built | T8 downgrade matrix. `DowngradeError` is exercised in `test_sats.py`. |
| `test_drill.py` | not built | F3 gate of `phase-f-plan.md`. Shipped as `test_recovery_drill.py`. |
| `test_kat.py` | not built | F5 gate of `phase-f-plan.md`. Shipped as `sats_kat.py`, gated by `test_sats_kat.py`. |
| `test_kdf.py` | not built | T7 domain separation, shipped as `test_domain_sep.py` and `test_domain_wiring.py`. |
| `test_state.py` | not built | T4 session state machine. |
| `test_supply.py` | not built | T10 supply chain. The pin itself ships as `sats/requirements.lock`. |
| `verify.py` | `work/` `g5/verify.py` | The manifest verifier in `foreign-host-hash-pass.md`. `work/` ships only `campaign/`. |
| `verify_manifest.py` | quoted | Named in `attested-restore.md` only to record a lane writing a file that does not exist; not this estate's file. |
| `verify_publish.py` | dot239 | The deploy gate: hashes shipped assets, compares them to the repo and the endpoints to each other. |
| `visual_audit.py` | dot239 | `dot239/tests/e2e/visual_audit.py`, read at runtime so credentials stay out of documents. |
