# Referenced files

Every filename cited in `docs/*.md` must resolve in the bundle. Where it does not, the reason is
recorded here — by name, with a disposition. Silence is not an exception: `referenced_files.py`
accepts a missing name only if this table carries a row for it.

Measured 2026-12-02 over 38 documents: **164** names cited, **132**
present, **32** absent from the bundle.

    python sats/referenced_files.py --exceptions docs/REFERENCED-FILES.md . docs/*.md

Exit code 0 means every absent name is accounted for below; 1 means a doc cites something nobody
has explained. Dispositions: 5 key material (never shipped), 7
outside the bundle, 0 in the tree but excluded, 20 absent from
the host.

| name | disposition |
|---|---|
| `Users\admin\local\dot239\sats\keys\key.priv.pem` | key material — never shipped, by design |
| `Users\admin\sats-custody\key.priv.pem` | key material — never shipped, by design |
| `assets/LICENCE-CC0.txt` | lives outside this bundle: `ctf-maze/levels/_kit/assets/LICENCE-CC0.txt` |
| `bench_timing.py` | not on this host; retired or never existed |
| `bubble\run_nightly.cmd` | lives outside this bundle: `C:/Bubble/run_nightly.cmd` |
| `challenge.json` | not on this host; retired or never existed |
| `custody_demo.py` | not on this host; retired or never existed |
| `device.txt` | not on this host; retired or never existed |
| `drill.py` | not on this host; retired or never existed |
| `key.priv.pem` | key material — never shipped, by design |
| `level.json` | lives outside this bundle: `ctf-maze-archive/ctf-maze-work-2026-11-07/levels/maze-01/level.json` |
| `library/left-out.json` | not on this host; retired or never existed |
| `priv.pem` | not on this host; retired or never existed |
| `requirements.txt` | lives outside this bundle: `ctf-maze/requirements.txt` |
| `reseed.py` | not on this host; retired or never existed |
| `retired/DESTROYED-epoch1.txt` | not on this host; retired or never existed |
| `sats-custody/key.priv.pem` | key material — never shipped, by design |
| `sats/keys/key.priv.pem` | key material — never shipped, by design |
| `sats_redteam.py` | not on this host; retired or never existed |
| `sats_refparse.py` | not on this host; retired or never existed |
| `sats_vectors.py` | not on this host; retired or never existed |
| `task_state.py` | lives outside this bundle: `memory/task_state.py` |
| `test_attribution.py` | not on this host; retired or never existed |
| `test_bounds.py` | not on this host; retired or never existed |
| `test_downgrade.py` | not on this host; retired or never existed |
| `test_drill.py` | not on this host; retired or never existed |
| `test_kat.py` | not on this host; retired or never existed |
| `test_kdf.py` | not on this host; retired or never existed |
| `test_state.py` | not on this host; retired or never existed |
| `test_supply.py` | not on this host; retired or never existed |
| `tests/e2e/visual_audit.py` | lives outside this bundle: `ctf-maze/tests/e2e/visual_audit.py` |
| `vendor/LICENCE-tween.txt` | lives outside this bundle: `ctf-maze/levels/_kit/vendor/LICENCE-tween.txt` |
| `test_dispatch.py` | planned control, not yet written: gap G4 in `threat_model.py` (a lane may rebind the stdlib) |
