# F1 — custody

The only binding this system has is custody. `sats_custody.py` is the enforcement point, and the
operator key no longer lives in the tree.

## What changed

| before | after |
|---|---|
| `sats/keys/key.priv.pem`, mode `0644`, beside the code | `C:\Users\admin\sats-custody\key.priv.pem`, ACL stripped to admin/SYSTEM/Administrators, tree copy deleted |
| `write_keypair` wrote the key with the default umask (`0644` on Linux) then left it | created with `os.open(..., 0o600)` in the same call; `chmod 0600` on POSIX |
| any script could load any key from anywhere | `bubble_sign`, `adversary`, `constellation.publish`, `seal_process` all load through `load_operator_key`, which refuses a key inside the tree |
| nothing checked for key material in the tree | `scan_for_key_material` matches PEM block headers only |

The vault location is `~/sats-custody/key.priv.pem` by default, overridable with `SATS_KEY_PATH`.

## The module

```
check_mode(mode)                   group/other bits, owner-read, no exec
check_key_location(path, tree)     realpath comparison; symlinks and relative paths refused
check_key_custody(...)             location always; mode on POSIX; on Windows mode_enforced=False
scan_for_key_material(root)        PEM headers only, any extension
load_signing_key(...)              custody before reading
assert_operator_key(...)           the choke point the four entry points call
```

`mode_enforced: False` on Windows is the honest part. `st_mode` on NTFS carries no ACL information, so
the module reports `0o666` and says it could not verify — rather than claiming a check it did not make.
The ACL is set with `icacls`; the test suite asserts the module never claims more than it can see.

## Evidence

- `test_custody.py`: 21 tests — `0o600`/`0o400` accepted, `0o644`/`0o640`/`0o604`/`0o700`/`0o000`/
  `0o500` refused, relative and in-tree paths refused, symlink into the tree refused (POSIX), Windows
  case-variant refusal, missing key refused, in-tree key refused *before* reading, planted keys found
  under four different extensions, prose and the scanner's own source not flagged.
- Discrimination before dispatch: no module → import error; group-bits-only → 2 failures; string-prefix
  instead of realpath → 1 failure; `.pem`-only scan → 1 failure.
- Full suite **266 tests** green on CG66, 8020 and 8021 (POSIX mode branch enforced for real on the two
  Linux workers, skipped on Windows as it must be). Archive `2026-12-01` verifies PASS.
- Scan result: no file in `sats/`, `archive/` or the **docs** contains a PEM block that parses as a key.
  Two test files carry dummy headers on purpose — that is what tests the scanner.

## What it does not do

- It does not make the key invisible to a root-equivalent attacker on this host — nothing can.
- It does not protect the shards. They are still plaintext Shamir shares: anyone holding k files
  reconstructs the key offline. That is F3, and until it lands the k-of-n boundary is a file-permission
  boundary.

## Harness defect fixed on the way

The first dispatch of this package "passed" against an 81-line stub `sats_seal.py` the worker wrote to
replace the 716-line real one — the dispatch harness only protected `tests`, not `support_files`, and did
not supply the dependencies at all, so the worker invented them. Fixed in `dispatch.py`:

- `support_files` are written into the workdir before the first attempt;
- they are restored after every attempt like the judge;
- a restored file is never counted as worker output;
- an attempt that rewrote a supplied file is a failure even if the gate then passes.
