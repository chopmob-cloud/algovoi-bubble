# SPDX-License-Identifier: Apache-2.0
"""Tests for encrypted share envelopes and checked reconstruction."""

from __future__ import annotations

import copy
import secrets
import unittest
from unittest import mock

import era_custody as EC
import era_share_vault as SV
from era_custody_topology import Custodian


class ShareVaultTests(unittest.TestCase):
    def setUp(self):
        self.metadata = EC.split_root(b"\x11" * 32, threshold=2, shares=3)
        self.shares = list(self.metadata["shards"])
        self.binding = SV.ShareBinding(
            suite=SV.SUITE_DEFAULT,
            domain="domain-1",
            lineage="lineage-1",
            share_index=1,
            k=2,
            n=3,
            root_commitment=self.metadata["root_commitment"],
        )
        self.passphrase = b"correct horse battery staple"

    def _seal(self, index=1, domain="domain-1", passphrase=None, share=None):
        binding = SV.ShareBinding(
            suite=SV.SUITE_DEFAULT, domain=domain, lineage="lineage-1",
            share_index=index, k=2, n=3,
            root_commitment=self.metadata["root_commitment"],
        )
        return SV.seal_share(
            self.shares[index - 1] if share is None else share,
            self.passphrase if passphrase is None else passphrase,
            binding,
        ), binding

    def test_round_trip_and_ciphertext_hides_share(self):
        envelope, binding = self._seal()
        opened = SV.open_share(envelope, self.passphrase, binding)
        self.assertIsInstance(opened, bytearray)
        self.assertEqual(opened, self.shares[0])
        raw = bytes.fromhex(envelope["ciphertext"])
        self.assertNotIn(self.shares[0], raw)

    def test_wrong_passphrase_refused(self):
        envelope, binding = self._seal()
        with self.assertRaises(SV.ShareVaultError):
            SV.open_share(envelope, b"wrong passphrase", binding)

    def test_repeated_seals_use_distinct_salt_and_nonce(self):
        first, binding = self._seal()
        second, _ = self._seal()
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertEqual(SV.open_share(first, self.passphrase, binding), self.shares[0])

    def test_aad_binds_every_interpretive_field(self):
        for field, replacement in (
            ("suite", "other-suite"),
            ("domain", "domain-2"),
            ("lineage", "lineage-2"),
            ("share_index", 2),
            ("k", 3),
            ("n", 4),
            ("root_commitment", "a" * 64),
            ("kdf", {"name": "argon2id", "memory_cost": 65536, "iterations": 3, "lanes": 2}),
            ("salt", "bb" * SV.SALT_LEN),
            ("nonce", "cc" * SV.NONCE_LEN),
        ):
            # Keep k <= n for the k/n substitutions.
            if field == "k":
                replacement = 1
            envelope, binding = self._seal(index=1)
            if field == "kdf":
                # Change a valid KDF parameter upwards to produce a different AAD/key.
                replacement = {"name": "argon2id", "memory_cost": 65536, "iterations": 4, "lanes": 2}
            envelope = copy.deepcopy(envelope)
            envelope[field] = replacement
            # Supply an expected binding that matches the changed envelope fields where
            # the field is part of the binding, so binding comparison cannot be the
            # only thing that refuses the tamper.
            expected = binding
            if field in {"suite", "domain", "lineage", "share_index", "k", "n", "root_commitment"}:
                kwargs = dict(binding.__dict__)
                kwargs[field] = replacement
                expected = SV.ShareBinding(**kwargs)
            with self.assertRaises(SV.ShareVaultError, msg=field):
                SV.open_share(envelope, self.passphrase, expected)

    def test_canonical_aad_changes_for_every_bound_field(self):
        base = dict(
            version=SV.ENVELOPE_VERSION, suite=SV.SUITE_DEFAULT,
            domain="domain-1", lineage="lineage-1", share_index=1, k=2, n=3,
            root_commitment="ab" * 32,
            kdf={"name": "argon2id", "memory_cost": 65536, "iterations": 3, "lanes": 2},
            salt="11" * SV.SALT_LEN, nonce="22" * SV.NONCE_LEN,
        )
        original = SV._canonical_aad(**base)
        changes = {
            "version": 2, "suite": "other", "domain": "domain-2",
            "lineage": "lineage-2", "share_index": 2, "k": 1, "n": 4,
            "root_commitment": "cd" * 32,
            "kdf": {"name": "argon2id", "memory_cost": 65536, "iterations": 4, "lanes": 2},
            "salt": "33" * SV.SALT_LEN, "nonce": "44" * SV.NONCE_LEN,
        }
        for field, replacement in changes.items():
            changed = dict(base)
            changed[field] = replacement
            self.assertNotEqual(SV._canonical_aad(**changed), original, msg=field)

    def test_odd_length_ciphertext_hex_is_vault_error(self):
        envelope, binding = self._seal()
        odd = copy.deepcopy(envelope)
        odd["ciphertext"] = odd["ciphertext"][:-1]
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaises(SV.ShareVaultError):
                SV.open_share(odd, self.passphrase, binding)
            derive.assert_not_called()

    def test_five_ceiling_memory_envelopes_exceed_aggregate_budget(self):
        metadata = EC.split_root(b"\x11" * 32, threshold=5, shares=5)
        binding = SV.ShareBinding(
            suite=SV.SUITE_DEFAULT, domain="domain-1", lineage="lineage-1",
            share_index=1, k=5, n=5, root_commitment=metadata["root_commitment"],
        )
        base_env = SV.seal_share(metadata["shards"][0], self.passphrase, binding)
        envelopes = []
        items = []
        for i in range(1, 6):
            env = copy.deepcopy(base_env)
            env["share_index"] = i
            env["domain"] = f"domain-{i}"
            env["salt"] = f"{i:032x}"
            env["nonce"] = f"{i:024x}"
            env["kdf"] = {"name": "argon2id", "memory_cost": 262144,
                          "iterations": 4, "lanes": 4}
            envelopes.append(env)
            items.append(Custodian(
                f"domain-{i}", f"host-{i}.example", "lineage-1", i,
            ))
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaisesRegex(SV.ShareVaultError, "aggregate KDF budget"):
                SV.reconstruct_checked(
                    envelopes, [self.passphrase] * 5, items, metadata,
                )
            derive.assert_not_called()

    def test_float_version_refused(self):
        envelope, binding = self._seal()
        float_version = copy.deepcopy(envelope)
        float_version["version"] = 1.0
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaises(SV.ShareVaultError):
                SV.open_share(float_version, self.passphrase, binding)
            derive.assert_not_called()

    def test_ciphertext_tamper_refused(self):
        envelope, binding = self._seal()
        raw = bytearray.fromhex(envelope["ciphertext"])
        raw[-1] ^= 1
        envelope = copy.deepcopy(envelope)
        envelope["ciphertext"] = bytes(raw).hex()
        with self.assertRaises(SV.ShareVaultError):
            SV.open_share(envelope, self.passphrase, binding)

    def test_version_rollback_and_schema_extra_field_refused(self):
        envelope, binding = self._seal()
        rolled = copy.deepcopy(envelope)
        rolled["version"] = SV.ENVELOPE_VERSION - 1
        with self.assertRaisesRegex(SV.ShareVaultError, "version"):
            SV.open_share(rolled, self.passphrase, binding)
        extra = copy.deepcopy(envelope)
        extra["unexpected"] = "value"
        with self.assertRaises(SV.ShareVaultError):
            SV.open_share(extra, self.passphrase, binding)
        missing = copy.deepcopy(envelope)
        del missing["salt"]
        with self.assertRaises(SV.ShareVaultError):
            SV.open_share(missing, self.passphrase, binding)

    def test_kdf_floor_and_ceiling_refused_before_derive(self):
        envelope, binding = self._seal()
        for field, value in (("memory_cost", SV.KDF_FLOOR["memory_cost"] - 1),
                             ("iterations", SV.KDF_FLOOR["iterations"] - 1),
                             ("lanes", SV.KDF_FLOOR["lanes"] - 1),
                             ("memory_cost", SV.KDF_CEILING["memory_cost"] + 1),
                             ("iterations", SV.KDF_CEILING["iterations"] + 1),
                             ("lanes", SV.KDF_CEILING["lanes"] + 1)):
            tampered = copy.deepcopy(envelope)
            tampered["kdf"][field] = value
            with mock.patch.object(SV, "_derive_key") as derive:
                with self.assertRaises(SV.ShareVaultError, msg=(field, value)):
                    SV.open_share(tampered, self.passphrase, binding)
                derive.assert_not_called()

    def test_malformed_metadata_and_oversized_fields_refused(self):
        with self.assertRaises(SV.ShareVaultError):
            self._seal(share=b"")
        with self.assertRaises(SV.ShareVaultError):
            SV.seal_share(b"x" * (SV.MAX_SHARE_BYTES + 1), self.passphrase, self.binding)
        with self.assertRaises(SV.ShareVaultError):
            SV.seal_share(self.shares[0], b"", self.binding)
        with self.assertRaises(SV.ShareVaultError):
            SV.open_share({}, self.passphrase, self.binding)

    def test_checked_reconstruction_returns_root_when_topology_is_sound(self):
        items = []
        envelopes = []
        for i in (1, 2):
            env, binding = self._seal(index=i, domain=f"domain-{i}")
            envelopes.append(env)
            items.append(Custodian(f"domain-{i}", f"host-{i}.example", "lineage-1", i))
        root = SV.reconstruct_checked(
            envelopes, [self.passphrase, self.passphrase], items, self.metadata,
        )
        self.assertEqual(bytes(root), b"\x11" * 32)
        for i in range(len(root)):
            root[i] = 0

    def test_checked_reconstruction_refuses_topology_before_any_kdf(self):
        envelopes = []
        items = []
        for i in (1, 2):
            env, _ = self._seal(index=i, domain=f"domain-{i}")
            envelopes.append(env)
            items.append(Custodian(f"domain-{i}", "same.example", "lineage-1", i))
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaises(SV.ShareVaultError):
                SV.reconstruct_checked(
                    envelopes, [b"wrong", b"wrong"], items, self.metadata,
                )
            derive.assert_not_called()

    def test_checked_reconstruction_pins_suite_and_rejects_huge_kdf(self):
        items = []
        envelopes = []
        for i in (1, 2):
            env, _ = self._seal(index=i, domain=f"domain-{i}")
            envelopes.append(env)
            items.append(Custodian(f"domain-{i}", f"host-{i}.example", "lineage-1", i))
        with self.assertRaisesRegex(SV.ShareVaultError, "suite"):
            SV.reconstruct_checked(
                envelopes, [self.passphrase, self.passphrase], items, self.metadata,
                suite="other-suite",
            )
        envelope, binding = self._seal()
        tampered = copy.deepcopy(envelope)
        tampered["kdf"] = {"name": "argon2id", "memory_cost": 1048576, "iterations": 20, "lanes": 16}
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaises(SV.ShareVaultError):
                SV.open_share(tampered, self.passphrase, binding)
            derive.assert_not_called()
        short = copy.deepcopy(envelope)
        short["ciphertext"] = "aa" * 16
        with mock.patch.object(SV, "_derive_key") as derive:
            with self.assertRaises(SV.ShareVaultError):
                SV.open_share(short, self.passphrase, binding)
            derive.assert_not_called()
        root = SV.reconstruct_checked(
            envelopes, [self.passphrase, self.passphrase], items, self.metadata,
        )
        self.assertIsInstance(root, bytearray)
        for i in range(len(root)):
            root[i] = 0

    def test_checked_reconstruction_accepts_canonical_equivalent_domain(self):
        envelopes = []
        items = []
        for i in (1, 2):
            env, _ = self._seal(index=i, domain=f"Vault-{i}.")
            envelopes.append(env)
            items.append(Custodian(f"vault-{i}", f"host-{i}.example", "lineage-1", i))
        root = SV.reconstruct_checked(
            envelopes, [self.passphrase, self.passphrase], items, self.metadata,
        )
        self.assertEqual(bytes(root), b"\x11" * 32)
        for i in range(len(root)):
            root[i] = 0

    def test_aggregate_kdf_budget_is_enforced_before_any_kdf(self):
        items = []
        envelopes = []
        for i in (1, 2):
            env, _ = self._seal(index=i, domain=f"domain-{i}")
            envelopes.append(env)
            items.append(Custodian(f"domain-{i}", f"host-{i}.example", "lineage-1", i))
        with mock.patch.object(SV, "MAX_KDF_TOTAL_MEMORY_KIB", 1):
            with mock.patch.object(SV, "_derive_key") as derive:
                with self.assertRaisesRegex(SV.ShareVaultError, "aggregate KDF budget"):
                    SV.reconstruct_checked(
                        envelopes, [self.passphrase, self.passphrase], items, self.metadata,
                    )
                derive.assert_not_called()

    def test_checked_reconstruction_refuses_reused_salt_and_bad_metadata(self):
        env1, binding = self._seal(index=1, domain="domain-1")
        env2, _ = self._seal(index=2, domain="domain-2")
        reused = copy.deepcopy(env2)
        reused["salt"] = env1["salt"]
        items = [
            Custodian("domain-1", "host-1.example", "lineage-1", 1),
            Custodian("domain-2", "host-2.example", "lineage-1", 2),
        ]
        with self.assertRaisesRegex(SV.ShareVaultError, "reused salt"):
            SV.reconstruct_checked(
                [env1, reused], [self.passphrase, self.passphrase], items, self.metadata,
            )
        bad = dict(self.metadata)
        bad["k"] = 3
        with self.assertRaises(SV.ShareVaultError):
            SV.reconstruct_checked(
                [env1, env2], [self.passphrase, self.passphrase], items, bad,
            )


if __name__ == "__main__":
    unittest.main()
