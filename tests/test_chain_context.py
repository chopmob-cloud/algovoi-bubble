"""test_chain_context.py -- tests for chain_context.py (Algorand/VOI native support).

Verifies:
- Genesis constants are well-formed (valid base64, 32 bytes decoded)
- ALGORAND_MAINNET_HABITAT and VOI_MAINNET_HABITAT are distinct 32-byte values
- make_habitat_digest is deterministic
- Chain isolation: same secret + same era + different habitat -> different era key
- AVM suite identifiers bind correctly on the standard toolchain (I10 on deficient tc)
- AVM suite_id produces era keys distinct from the agility suite_id counterpart
"""

import base64
import unittest


class TestGenesisConstants(unittest.TestCase):
    def test_algorand_mainnet_genesis_hash_is_valid_base64_32_bytes(self):
        import chain_context as CC
        raw = base64.b64decode(CC.ALGORAND_MAINNET["genesis_hash"])
        self.assertEqual(len(raw), 32)

    def test_voi_mainnet_genesis_hash_is_valid_base64_32_bytes(self):
        import chain_context as CC
        raw = base64.b64decode(CC.VOI_MAINNET["genesis_hash"])
        self.assertEqual(len(raw), 32)

    def test_algorand_genesis_id(self):
        import chain_context as CC
        self.assertEqual(CC.ALGORAND_MAINNET["genesis_id"], "mainnet-v1.0")

    def test_voi_genesis_id(self):
        import chain_context as CC
        self.assertEqual(CC.VOI_MAINNET["genesis_id"], "voimain-v1.0")


class TestMakeHabitatDigest(unittest.TestCase):
    def test_returns_32_bytes(self):
        import chain_context as CC
        raw32 = base64.b64encode(b"\x00" * 32).decode()
        d = CC.make_habitat_digest(genesis_id="test-v1.0",
                                   genesis_hash_b64=raw32)
        self.assertIsInstance(d, bytes)
        self.assertEqual(len(d), 32)

    def test_deterministic(self):
        import chain_context as CC
        raw32 = base64.b64encode(b"\xab" * 32).decode()
        a = CC.make_habitat_digest(genesis_id="x-v1.0", genesis_hash_b64=raw32)
        b = CC.make_habitat_digest(genesis_id="x-v1.0", genesis_hash_b64=raw32)
        self.assertEqual(a, b)

    def test_different_genesis_id_gives_different_digest(self):
        import chain_context as CC
        raw32 = base64.b64encode(b"\xab" * 32).decode()
        a = CC.make_habitat_digest(genesis_id="chain-a-v1.0", genesis_hash_b64=raw32)
        b = CC.make_habitat_digest(genesis_id="chain-b-v1.0", genesis_hash_b64=raw32)
        self.assertNotEqual(a, b)

    def test_bad_base64_refused(self):
        import chain_context as CC
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="x-v1.0", genesis_hash_b64="not-b64!!!")

    def test_wrong_length_hash_refused(self):
        import chain_context as CC
        short = base64.b64encode(b"\x00" * 16).decode()
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="x-v1.0", genesis_hash_b64=short)

    def test_empty_genesis_id_refused(self):
        import chain_context as CC
        raw32 = base64.b64encode(b"\x00" * 32).decode()
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="", genesis_hash_b64=raw32)

    def test_non_str_genesis_id_refused(self):
        import chain_context as CC
        raw32 = base64.b64encode(b"\x00" * 32).decode()
        for bad in (None, 42, b"voimain-v1.0"):
            with self.assertRaises((ValueError, TypeError)):
                CC.make_habitat_digest(genesis_id=bad, genesis_hash_b64=raw32)  # type: ignore[arg-type]

    def test_null_byte_in_genesis_id_refused(self):
        """Zero byte is the separator in the preimage; it must be rejected
        in genesis_id to preserve the collision-resistance argument."""
        import chain_context as CC
        raw32 = base64.b64encode(b"\x00" * 32).decode()
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="main\x00net-v1.0",
                                   genesis_hash_b64=raw32)


class TestPreComputedHabitats(unittest.TestCase):
    def test_algorand_and_voi_habitats_are_distinct(self):
        import chain_context as CC
        self.assertNotEqual(CC.ALGORAND_MAINNET_HABITAT, CC.VOI_MAINNET_HABITAT)

    def test_habitats_are_32_bytes(self):
        import chain_context as CC
        self.assertEqual(len(CC.ALGORAND_MAINNET_HABITAT), 32)
        self.assertEqual(len(CC.VOI_MAINNET_HABITAT), 32)

    def test_algorand_habitat_is_stable(self):
        """Pin the computed value -- a genesis constant change must break this."""
        import chain_context as CC
        import hashlib
        expected = hashlib.sha256(
            b"mainnet-v1.0\x00" +
            base64.b64decode("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=")
        ).digest()
        self.assertEqual(CC.ALGORAND_MAINNET_HABITAT, expected)

    def test_voi_habitat_is_stable(self):
        """Pin the computed value -- a genesis constant change must break this."""
        import chain_context as CC
        import hashlib
        expected = hashlib.sha256(
            b"voimain-v1.0\x00" +
            base64.b64decode("r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=")
        ).digest()
        self.assertEqual(CC.VOI_MAINNET_HABITAT, expected)


class TestChainIsolation(unittest.TestCase):
    """Same secret + same era + different habitat -> different era key."""

    def test_algorand_and_voi_produce_different_era_keys(self):
        import chain_context as CC
        import era_kdf as EK
        secret = b"\x42" * 32
        kwargs = dict(suite_id="bubble-avm-pqc-v1", era=0,
                      mlkem_ct_digest=b"\x00" * 32, purpose="seal")
        ka = EK.derive_era_key(secret, habitat_digest=CC.ALGORAND_MAINNET_HABITAT, **kwargs)
        kv = EK.derive_era_key(secret, habitat_digest=CC.VOI_MAINNET_HABITAT, **kwargs)
        self.assertNotEqual(ka, kv)

    def test_avm_suite_id_distinct_from_agility_suite_id(self):
        """bubble-avm-pqc-v1 and bubble-agility-pqc-v1 must produce different
        era keys even with the same habitat, because suite_id is a bound field."""
        import chain_context as CC
        import era_kdf as EK
        secret = b"\x42" * 32
        hab = CC.ALGORAND_MAINNET_HABITAT
        kd = dict(era=0, habitat_digest=hab,
                  mlkem_ct_digest=b"\x00" * 32, purpose="seal")
        k_avm = EK.derive_era_key(secret, suite_id="bubble-avm-pqc-v1", **kd)
        k_agi = EK.derive_era_key(secret, suite_id="bubble-agility-pqc-v1", **kd)
        self.assertNotEqual(k_avm, k_agi)


class TestAVMSuiteIdentifiers(unittest.TestCase):
    """AVM suite identifiers bind correctly via suite_providers."""

    def test_avm_suites_present_in_specs(self):
        from suite_providers import SPECS
        for sid in ("bubble-avm-classical-v1", "bubble-avm-pqc-v1",
                    "bubble-avm-kem-v1", "bubble-avm-hybrid-v1"):
            self.assertIn(sid, SPECS, f"{sid} missing from SPECS")

    def test_avm_classical_binds_on_standard_toolchain(self):
        from suite_providers import Provider
        p = Provider("bubble-avm-classical-v1")
        sig = p.sign(b"voi-test")
        self.assertTrue(p.verify(sig, b"voi-test"))

    def test_avm_pqc_binds_or_refuses(self):
        from suite_providers import Provider, PrimitiveUnavailable, detect_toolchain
        tc = detect_toolchain()
        if "mldsa65" in tc:
            p = Provider("bubble-avm-pqc-v1")
            sig = p.sign(b"algorand-pqc-test")
            self.assertTrue(p.verify(sig, b"algorand-pqc-test"))
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-avm-pqc-v1")

    def test_avm_hybrid_binds_or_refuses(self):
        from suite_providers import Provider, PrimitiveUnavailable, detect_toolchain
        tc = detect_toolchain()
        if "mldsa65" in tc and "mlkem768" in tc:
            p = Provider("bubble-avm-hybrid-v1")
            sig = p.sign(b"avm-hybrid-test")
            self.assertTrue(p.verify(sig, b"avm-hybrid-test"))
            ss, ct = p.encapsulate()
            self.assertEqual(p.decapsulate(ct), ss)
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-avm-hybrid-v1")

    def test_avm_i10_on_deficient_toolchain(self):
        """AVM suites refuse with I10 on a hash-only toolchain."""
        from cryptography.hazmat.primitives import hashes
        from suite_providers import Provider, PrimitiveUnavailable
        hash_only = {"sha256": hashes.SHA256}
        for sid in ("bubble-avm-classical-v1", "bubble-avm-pqc-v1",
                    "bubble-avm-kem-v1", "bubble-avm-hybrid-v1"):
            with self.assertRaises(PrimitiveUnavailable,
                                   msg=f"{sid} must refuse with no sig/kem"):
                Provider(sid, toolchain=hash_only)


if __name__ == "__main__":
    unittest.main(verbosity=2)
