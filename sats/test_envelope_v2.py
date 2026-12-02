"""Gate for H3: envelope v2 and a freshness floor.

Two separate thin points, one gate, because both are "the format records something nobody checks".

**Envelope.** `shard_seal` derives its KEK with scrypt N=2^14 (16 MiB) and writes a blob whose first
byte is the literal `b"\\x01"`. The version byte is a promise the code does not keep: there is exactly
one version, so an attacker's offline cost against a copied shard set is fixed forever and a future
parameter change has nowhere to live.

**Freshness.** A manifest carries `epoch`. `verify_bubble` checks that the field is a positive int and
then ignores its value; `verify_pack`'s manifest has no epoch at all. So a consumer cannot say "I
accept nothing older than epoch 2" and have it enforced — a pack or bubble from a retired epoch
verifies exactly like a fresh one.

## Contract

### `shard_seal`

| name | meaning |
|---|---|
| `KDF_N` | `2 ** 16` — the parameter used by a new seal |
| `KDF_VERSION` | `2` — the version byte a new seal writes |
| `LEGACY_KDF_N` | `2 ** 14` — the parameter a version-1 blob implies |

- `seal(priv_pem, passphrase, n, k, *, version=2, kdf_n=None)`. A version-2 blob starts with
  `b"\\x02"`; version 1 stays available for legacy material and starts with `b"\\x01"`.
- Version 1 cannot record a different parameter, so version 1 with `kdf_n=2 ** 16` is an error.
- `restore(shards, passphrase, blob, *, kdf_n=None)`. The blob's own version byte selects N. `kdf_n`
  given must match that version, otherwise `SealError` — a caller that believes it is at 2^14 must
  never silently get 2^16, and a v2 blob must not be downgraded to a cheap derivation.
- An unknown version byte is refused with `unsupported blob version`.
- Version 1 material sealed before this change must still restore with no `kdf_n` passed.

### Freshness floors — additive, keyword-only, default `None` (no floor)

```python
seal_bubble.verify_bubble(out_dir, *, min_epoch: int | None = None) -> dict
pack_bubble.verify_pack(pack_dir, pub_key, *, min_epoch: int | None = None) -> dict
pack_bubble.build_pack(src_root, out_dir, *, priv_key, pub_key, date=None, epoch=None, ...) -> dict
```

- With no floor, behaviour is unchanged.
- With a floor, the manifest's `epoch` must be an `int` **and** `>= min_epoch`; otherwise
  `ok: False` and a reason containing the word `epoch`.
- **A pack carries no epoch today.** `build_pack(..., epoch=N)` must record `"epoch": N` in
  `manifest.json`. A pack with no epoch, verified under a floor, is **refused** — missing metadata is
  never evidence of freshness.
- A non-positive or non-integer floor is refused with a reason rather than raising; these verifiers
  return verdicts.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import seal_bubble as E
import sats_seal as L
import shard_seal as SS
import test_manifest_attribution as FIX
import test_pack_bubble as PACKFIX

try:
    import pack_bubble as P
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"pack_bubble did not import: {exc}")

PASS = "correct horse battery staple"
N_V1 = 2 ** 14
N_V2 = 2 ** 16


def reasons_of(verdict) -> str:
    return " | ".join(verdict.get("reasons") or [])


class EnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="h3-")
        priv_path, _pub = L.write_keypair(os.path.join(self.tmp, "k"))
        with open(priv_path, "rb") as fh:
            self.priv_pem = fh.read()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def seal(self, **kwargs):
        return SS.seal(self.priv_pem, PASS, 3, 2, **kwargs)

    # ---- parameters ------------------------------------------------------

    def test_the_new_default_is_two_to_the_sixteen(self) -> None:
        self.assertEqual(SS.KDF_N, N_V2)
        self.assertEqual(SS.KDF_VERSION, 2)
        self.assertEqual(SS.LEGACY_KDF_N, N_V1)

    def test_a_new_seal_is_version_two_and_states_its_parameter(self) -> None:
        blob = self.seal()["blob"]
        self.assertEqual(blob[0:1], b"\x02", "a new seal must not silently keep v1 parameters")
        self.assertEqual(blob[1:2], b"\x10", "a default seal must record log2(2**16) = 16")

    def test_a_cheap_parameter_is_recorded_and_honoured(self) -> None:
        sealed = self.seal(kdf_n=2 ** 10)
        self.assertEqual(sealed["blob"][1:2], b"\x0a")
        self.assertEqual(SS.restore(sealed["shards"][:2], PASS, sealed["blob"]), self.priv_pem)

    def test_an_absurd_parameter_is_refused(self) -> None:
        for n in (2 ** 9, 2 ** 19):
            with self.subTest(kdf_n=n):
                with self.assertRaises(SS.SealError):
                    self.seal(kdf_n=n)

    def test_a_tampered_parameter_byte_is_refused(self) -> None:
        sealed = self.seal(kdf_n=2 ** 10)
        blob = bytearray(sealed["blob"]); blob[1] = 19
        split = SS.shards.split(bytes(blob), 3, 2)
        with self.assertRaises(SS.SealError):
            SS.restore(split["shards"][:2], PASS, bytes(blob))

    def test_version_two_round_trips_without_naming_kdf_n(self) -> None:
        sealed = self.seal()
        self.assertEqual(SS.restore(sealed["shards"][:2], PASS, sealed["blob"]), self.priv_pem)

    # ---- the version byte is authoritative ------------------------------

    def test_a_version_two_blob_cannot_be_downgraded(self) -> None:
        sealed = self.seal()
        with self.assertRaises(SS.SealError) as ctx:
            SS.restore(sealed["shards"][:2], PASS, sealed["blob"], kdf_n=N_V1)
        msg = str(ctx.exception).lower()
        self.assertTrue("version" in msg or "kdf" in msg, msg)

    def test_a_tampered_parameter_byte_is_refused(self) -> None:
        sealed = self.seal(kdf_n=2 ** 10)
        blob = bytearray(sealed["blob"]); blob[1] = 19
        split = SS.shards.split(bytes(blob), 3, 2)
        with self.assertRaises(SS.SealError):
            SS.restore(split["shards"][:2], PASS, bytes(blob))

    def test_version_one_material_still_restores(self) -> None:
        legacy = self.seal(version=1)
        self.assertEqual(legacy["blob"][0:1], b"\x01")
        self.assertEqual(SS.restore(legacy["shards"][:2], PASS, legacy["blob"]), self.priv_pem)

    def test_version_one_accepts_its_own_parameter_explicitly(self) -> None:
        legacy = self.seal(version=1)
        self.assertEqual(SS.restore(legacy["shards"][:2], PASS, legacy["blob"], kdf_n=N_V1), self.priv_pem)

    def test_version_one_refuses_the_version_two_parameter(self) -> None:
        legacy = self.seal(version=1)
        with self.assertRaises(SS.SealError):
            SS.restore(legacy["shards"][:2], PASS, legacy["blob"], kdf_n=N_V2)

    def test_sealing_version_one_with_version_two_parameters_is_an_error(self) -> None:
        with self.assertRaises(SS.SealError):
            self.seal(version=1, kdf_n=N_V2)

    def test_an_unknown_version_byte_is_refused(self) -> None:
        crafted = b"\x03" + os.urandom(16 + 12 + 32)
        split = SS.shards.split(crafted, 3, 2)
        with self.assertRaises(SS.SealError) as ctx:
            SS.restore(split["shards"][:2], PASS, crafted)
        self.assertIn("unsupported blob version", str(ctx.exception))


class FreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="h3f-")
        self.bubble, _priv, self.pub = FIX.build(self.tmp)
        self.pack_src = PACKFIX.make_tree(os.path.join(self.tmp, "packsrc"))
        self.pack_out = os.path.join(self.tmp, "out")
        os.makedirs(self.pack_out, exist_ok=True)
        self.pk, self.pubk = L.write_keypair(os.path.join(self.tmp, "pk"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def pack(self, **kwargs) -> str:
        res = P.build_pack(self.pack_src, self.pack_out, priv_key=self.pk, pub_key=self.pubk,
                           date="2026-12-01", **kwargs)
        return res["pack_dir"]

    # ---- bubbles ---------------------------------------------------------

    def test_a_bubble_below_the_floor_is_refused(self) -> None:
        verdict = E.verify_bubble(self.bubble, min_epoch=2)
        self.assertFalse(verdict["ok"], "an epoch-1 bubble passed a floor of 2")
        self.assertIn("epoch", reasons_of(verdict).lower())

    def test_a_bubble_at_the_floor_is_accepted(self) -> None:
        verdict = E.verify_bubble(self.bubble, min_epoch=1)
        self.assertTrue(verdict["ok"], reasons_of(verdict))

    def test_no_floor_leaves_the_bubble_verdict_unchanged(self) -> None:
        self.assertTrue(E.verify_bubble(self.bubble)["ok"])

    # ---- packs -----------------------------------------------------------

    def test_a_pack_records_its_epoch(self) -> None:
        pack = self.pack(epoch=3)
        with open(os.path.join(pack, "manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh).get("epoch"), 3)

    def test_a_pack_below_the_floor_is_refused(self) -> None:
        pack = self.pack(epoch=1)
        verdict = P.verify_pack(pack, self.pubk, min_epoch=2)
        self.assertFalse(verdict["ok"], "an epoch-1 pack passed a floor of 2")
        self.assertIn("epoch", reasons_of(verdict).lower())

    def test_a_pack_at_the_floor_is_accepted(self) -> None:
        pack = self.pack(epoch=2)
        verdict = P.verify_pack(pack, self.pubk, min_epoch=2)
        self.assertTrue(verdict["ok"], reasons_of(verdict))

    def test_a_pack_without_an_epoch_is_refused_under_a_floor(self) -> None:
        pack = self.pack()
        verdict = P.verify_pack(pack, self.pubk, min_epoch=1)
        self.assertFalse(verdict["ok"], "missing metadata was treated as fresh")
        self.assertIn("epoch", reasons_of(verdict).lower())

    def test_a_pack_without_an_epoch_still_verifies_without_a_floor(self) -> None:
        self.assertTrue(P.verify_pack(self.pack(), self.pubk)["ok"])

    def test_a_nonsense_floor_is_a_verdict_not_a_traceback(self) -> None:
        pack = self.pack(epoch=5)
        for bad in (0, -1, "2", 2.5):
            with self.subTest(floor=bad):
                verdict = P.verify_pack(pack, self.pubk, min_epoch=bad)
                self.assertFalse(verdict["ok"])
                self.assertIn("min_epoch", reasons_of(verdict))


if __name__ == "__main__":
    unittest.main(verbosity=2)


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
