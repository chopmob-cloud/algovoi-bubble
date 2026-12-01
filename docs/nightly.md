# The nightly

Phase D, layer 4. `nightly.py` written by the .239 lane (`gpt-oss:120b`), verified on 8020 and 8021.

## What it does

One operation: emit a bubble from the day's ledger into a staging directory **inside the archive**,
sign its manifest with the operator key, verify both, and only then rename it to `archive/<stamp>/`.
Whatever happens, the staging directory is removed and a run log lands at `archive/_runs/<stamp>.json`.

The ordering is the point. Emitting straight into the archive — the obvious implementation — leaves a
broken bubble in place when any later step fails, and a broken bubble in an evidence archive is worse
than no bubble: it looks like evidence.

## Evidence

- Gate: 10 tests. A run publishes a bubble with manifest and signature; the archive verifies
  afterwards and counts exactly one bubble; the run log records stamp, count and reasons; a second run
  at the same stamp replaces rather than nests; a tampered ledger publishes nothing and leaves no
  bubble; a failed run leaves the previous good bubble byte-identical; a failed run is logged as
  failed; a missing ledger is refused; CLI exit codes 0 and 1; and the module runs **as a script**.
- Discrimination: reference **10/10**. The control — emit and sign straight into the archive, never
  check — fails **5 of 9** (the four safety tests plus a crash on a missing ledger).
- Live: **150/150 on 8020 and 8021**, 150/150 locally. Real run against the 21-block ledger:
  `OK 2026-12-01`, log `{"ok": true, "bubbles": 1}`, `verify_all ../archive` → `PASS`, exit 0.

## The test that only a real run could have found

The lane's first version passed all nine in-process tests and then died on the first real invocation:

```
NameError: name 'sys' is not defined
```

`sys.exit(main())` in the `__main__` block, no `import sys`. Every test called `main()` directly, so
the entry point was never executed. The gate now runs the module through a subprocess with the real
arguments, and the fix went back to the lane as an `editable` job rather than being patched by hand.
That test is the one that would have caught it, so it is now permanent.

## Known cosmetic defect

`nightly.py:31` uses `datetime.datetime.utcnow()`, which Python 3.14 deprecates. It works, it is
logged at `DeprecationWarning`, and it is queued for the next touch of the file rather than justifying
its own dispatch.

## Not yet scheduled

The script is the unit; the cadence is an operator decision. Registration on this workstation would be:

```
schtasks /Create /TN "SATS nightly" /SC DAILY /ST 02:00 /F ^
  /TR "python C:\Users\admin\local\dot239\sats\nightly.py C:\Users\admin\local\dot239\sats\ledger.jsonl
       --archive C:\Users\admin\local\dot239\archive
       --priv C:\Users\admin\local\dot239\sats\keys\key.priv.pem
       --pub C:\Users\admin\local\dot239\sats\keys\key.pub.pem"
```

Two things worth deciding first: the ledger only changes when a seal runs, so a daily bubble would
republish identical evidence under a new stamp; and the run needs the operator private key on the
machine that runs it. A cheaper cadence — `verify_all` daily, `nightly.py` after each seal — audits
without touching the key.

---

# The packing strand (G2/G3, 2026-12-01) — now scheduled

Different job from `nightly.py` above. `nightly.py` emits a **bubble from the ledger**; the packing
strand packs **the source tree** and answers "what was this project on that night, provably".

`pack_bubble.py` (lane, `gpt-oss:120b`, 10-test gate) + `nightly_pack.py` (entry point, 4-test guard)
+ `C:\bubble\run_nightly.cmd`, registered as scheduled task **Bubble Nightly Pack**, daily 02:15,
next run `02/12/2026 02:15:00`, `Last Result: 267011` (never run yet — that code means "has not run").

## Flow

```
python nightly_pack.py --root C:\Users\admin\local\dot239 --out C:\bubble\nightly \
    --priv C:\Users\admin\sats-custody\key.priv.pem --pub C:\Users\admin\sats-custody\key.pub.pem --keep 14
```

1. refuses if the private key is inside `--root`;
2. refuses if any file under the tree **loads** as the operator key (loading, not grepping — custody
   tests contain PEM headers in prose and must not trip it);
3. copies the tree minus `work/ results/ __pycache__/ .git/ .tmp.driveupload/ nightly/` into
   `C:\bubble\nightly\<date>\tree\`;
4. writes `manifest.json` (path, size, sha256 per file, canonical JSON) and signs it; the operator
   **public** key is copied in as `signer.pub.pem` so the pack verifies on a host that never saw the
   tree;
5. verifies immediately — a pack that fails becomes `<date>.failed\`, exit 1, no pruning;
6. prunes to the newest 14, deleting only packs whose own `verify_pack` passes;
7. writes `pack-report.json` and one JSON line to `nightly.log`.

It never overwrites a date: a second run in the same day fails with
`PackError: Pack directory already exists`.

## Evidence

- `test_pack_bubble.py` — 10 tests: changed / deleted / added file each caught and named, zeroed
  signature caught, excluded directories absent, manifest hashes recomputed, same-date rebuild
  refused, `prune(keep=2)` deletes verified old packs and **keeps** a tampered one.
- `test_nightly_pack.py` — 4 tests: planted operator key stops the run before a byte is copied, prose
  with a PEM header does not, a clean tree packs and reports, a key inside `--root` is refused.
- Real first pack: `2026-12-01`, 1622 files, 34,774,059 bytes, `verify_pack` → `ok: true`, zero
  private keys inside.

## The incident that produced the guard

The first real pack at 16:56Z shipped **two copies of the operator private key** left in
`cache/suitecheck/keys/` and `cache/suitecheck2/keys/` since 10:23Z — before the key moved to the
vault. `C:\bubble` is a Google Drive folder, so those copies were uploaded. Removed: both tree
copies in both trees, the first pack, its `.failed` sibling, and three Drive temp copies. Pack rebuilt
and verified clean. Guards 1 and 2 above exist because of it; see `docs/claims.md` R1/R2 and the
rotation note in the handover.

