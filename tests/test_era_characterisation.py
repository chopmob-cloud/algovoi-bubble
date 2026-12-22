# SPDX-License-Identifier: Apache-2.0
"""Characterisation tests for the intact ERA construction.

These tests are not fixes. They pin what the shipped code does so the public
claims cannot drift from the implementation again:

* earlier legacy era keys derive every later era key through the ratchet;
* a retained seed rederives a legacy derived era key after EpochStore.prune
  removes the stored copy (the EpochStore.put path);
* EpochStore.create keys are random and are not seed-rederivable, so the stored
  copy is the only copy and r12 shredding covers them;
* the bubble-verify demo uses EpochStore.create and bubble_life.seal, and does
  not call bubble_life.key_at or ML-KEM;
* era_kdf.derive_era_key and bubble_life.key_at are distinct constructions;
* destroy_order removes process copies but does not prevent rederivation from
  a retained seed for derived keys.
"""

import tempfile
import unittest
from unittest import mock

import bubble_life
import chain_context
import destroy_order
import era_kdf
import era_verify
import epoch_store

SEED = bytes(range(32))
HABITAT = chain_context.make_habitat_digest_evm(11155111, "sepolia")
SUITE = "bubble-era-characterisation-v1"
MLKEM_CT_DIGEST = bytes(range(32, 64))
PURPOSE = "era"


def _derive(secret, era):
    return era_kdf.derive_era_key(
        secret,
        suite_id=SUITE,
        era=era,
        habitat_digest=HABITAT,
        mlkem_ct_digest=MLKEM_CT_DIGEST,
        purpose=PURPOSE,
    )


class EraRatchetForwardReachTests(unittest.TestCase):
    def test_earlier_era_key_derives_every_later_key(self):
        k1 = _derive(SEED, 1)
        k2 = era_kdf.ratchet_step(k1, 2)
        k3 = era_kdf.ratchet_step(k2, 3)
        chain = era_kdf.era_key_chain(
            SEED,
            range(1, 4),
            suite_id=SUITE,
            habitat_digest=HABITAT,
            mlkem_ct_digest=MLKEM_CT_DIGEST,
            purpose=PURPOSE,
        )
        self.assertEqual(chain[1], k1)
        self.assertEqual(chain[2], k2)
        self.assertEqual(chain[3], k3)
        self.assertNotEqual(k1, k2)


class EraStoreRetainedSeedTests(unittest.TestCase):
    def test_retained_seed_rederives_era_after_prune(self):
        seed = bytes(reversed(range(32)))
        vault_key = bytes([0x5A]) * 32
        era = 3
        key = bubble_life.key_at(seed, era)
        with tempfile.TemporaryDirectory() as root:
            store = epoch_store.EpochStore(root, window=1)
            store.put(era, key, vault_key=vault_key)
            self.assertEqual(store.get(era, vault_key=vault_key), key)
            destroyed = store.prune(current=era + store.window + 1,
                                    vault_key=vault_key)
            self.assertIn(era, destroyed)
            with self.assertRaisesRegex(epoch_store.StoreError, "destroyed"):
                store.get(era, vault_key=vault_key)
            self.assertEqual(bubble_life.key_at(seed, era), key)


class BubbleVerifyDemoPathTests(unittest.TestCase):
    def test_demo_seal_uses_a_random_stored_key_not_derivation(self):
        with tempfile.TemporaryDirectory() as root:
            with mock.patch.object(bubble_life, "key_at",
                                   wraps=bubble_life.key_at) as spy:
                record = era_verify.make_demo_seal(root)
            spy.assert_not_called()
            key = epoch_store.EpochStore(root, window=1).get(
                era_verify.DEMO_ERA, vault_key=era_verify.DEMO_VAULT_KEY)
        self.assertFalse(hasattr(era_verify, "DEMO_SEED"))
        self.assertFalse(hasattr(era_verify, "kem_binding"))
        self.assertFalse(hasattr(era_verify, "x448_agility"))
        plain = bubble_life.open_(
            key,
            __import__("base64").b64decode(record["blob"]),
            epoch=record["epoch"],
            habitat=bytes.fromhex(record["habitat"]),
        )
        self.assertEqual(plain, era_verify.DEMO_MESSAGE)


class TwoEraConstructionsTests(unittest.TestCase):
    def test_era_kdf_and_bubble_life_are_different_constructions(self):
        era = 7
        era_kdf_key = _derive(SEED, era)
        life_key = bubble_life.key_at(SEED, era)
        self.assertNotEqual(era_kdf_key, life_key)


class DestroyOrderRetainedSeedTests(unittest.TestCase):
    def test_destroy_removes_copies_but_retained_seed_rederives_key(self):
        era = 7
        message = b"bubble characterisation message"
        key = _derive(SEED, era)
        blob = bubble_life.seal(key, message, epoch=era, habitat=HABITAT)
        store = destroy_order.Store()
        envelope = destroy_order.Envelope()
        store.seal(era, key)
        envelope.seal(era, blob)
        result = destroy_order.execute_destroy(store, envelope, era)
        self.assertEqual(result["status"], "COMPLETE")
        self.assertFalse(store.has(era))
        with self.assertRaises(KeyError):
            envelope.open(era)
        rederived = _derive(SEED, era)
        self.assertEqual(rederived, key)
        self.assertEqual(
            bubble_life.open_(rederived, blob, epoch=era, habitat=HABITAT),
            message,
        )


class EpochStoreProvenanceContractTests(unittest.TestCase):
    def test_provenance_limits_are_documented_on_the_api(self):
        class_doc = epoch_store.EpochStore.__doc__ or ""
        put_doc = epoch_store.EpochStore.put.__doc__ or ""
        destroy_doc = epoch_store.EpochStore.destroy.__doc__ or ""
        prune_doc = epoch_store.EpochStore.prune.__doc__ or ""
        for text in (class_doc, put_doc, destroy_doc, prune_doc):
            self.assertIn("create", text)
        self.assertIn("caller-supplied", class_doc)
        self.assertIn("without verifying", class_doc)
        self.assertIn("rederivable", class_doc)
        self.assertIn("Provenance is not verified", put_doc)
        self.assertIn("rederive", put_doc)
        self.assertIn("rederive", destroy_doc)
        self.assertIn("put", prune_doc)


if __name__ == "__main__":
    unittest.main()
