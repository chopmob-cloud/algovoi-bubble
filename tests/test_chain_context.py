# SPDX-License-Identifier: Apache-2.0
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

    def test_reserved_domain_tag_genesis_id_refused(self):
        """The other factories' tags are reserved so this factory cannot
        reproduce their preimages."""
        import chain_context as CC
        raw32 = base64.b64encode(b"\x00" * 32).decode()
        for tag in sorted(CC.RESERVED_GENESIS_IDS):
            with self.assertRaises(ValueError, msg=f"{tag} must be reserved"):
                CC.make_habitat_digest(genesis_id=tag, genesis_hash_b64=raw32)

    def test_no_cross_factory_collision_is_constructible(self):
        """A crafted claim of the EVM or named preimage is refused, so the
        cross-factory collision cannot be built through this factory."""
        import chain_context as CC
        # would-be EVM preimage: chain_id8 || 0x00 || 23-byte name
        raw_evm = (1).to_bytes(8, "big") + b"\x00" + b"n" * 23
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="evm",
                                   genesis_hash_b64=base64.b64encode(raw_evm).decode())
        # would-be named preimage: a 32-byte canonical name
        raw_named = b"n" * 32
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="named",
                                   genesis_hash_b64=base64.b64encode(raw_named).decode())

    def test_malformed_base64_rejected(self):
        """Non-alphabet characters must raise, not be silently discarded."""
        import chain_context as CC
        good = CC.ALGORAND_MAINNET["genesis_hash"]
        bad = good[:10] + "!!!" + good[10:]
        with self.assertRaises(ValueError):
            CC.make_habitat_digest(genesis_id="x-v1.0", genesis_hash_b64=bad)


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


class TestEVMChainContext(unittest.TestCase):
    def test_ethereum_and_arc_habitats_are_distinct(self):
        import chain_context as CC
        self.assertNotEqual(CC.ETHEREUM_MAINNET_HABITAT, CC.ARC_MAINNET_HABITAT)

    def test_evm_habitats_distinct_from_avm(self):
        import chain_context as CC
        self.assertNotEqual(CC.ETHEREUM_MAINNET_HABITAT, CC.ALGORAND_MAINNET_HABITAT)
        self.assertNotEqual(CC.ETHEREUM_MAINNET_HABITAT, CC.VOI_MAINNET_HABITAT)

    def test_btc_habitat_distinct_from_evm_and_avm(self):
        import chain_context as CC
        for name, h in [("algorand", CC.ALGORAND_MAINNET_HABITAT),
                        ("voi", CC.VOI_MAINNET_HABITAT),
                        ("ethereum", CC.ETHEREUM_MAINNET_HABITAT),
                        ("arc", CC.ARC_MAINNET_HABITAT)]:
            self.assertNotEqual(CC.BTC_MAINNET_HABITAT, h,
                                msg=f"BTC habitat must differ from {name}")

    def test_btc_genesis_hash_is_32_bytes(self):
        import base64, chain_context as CC
        raw = base64.b64decode(CC.BTC_MAINNET["genesis_hash"])
        self.assertEqual(len(raw), 32,
            "BTC genesis_hash must decode to exactly 32 bytes")
        # 5 leading zero bytes then 27 non-zero bytes
        self.assertEqual(raw[:5], bytes(5),
            "BTC genesis has 5 leading zero bytes")

    def test_make_habitat_digest_evm_deterministic(self):
        import chain_context as CC
        a = CC.make_habitat_digest_evm(chain_id=1, name="ethereum")
        b = CC.make_habitat_digest_evm(chain_id=1, name="ethereum")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 32)

    def test_make_habitat_digest_evm_binds_chain_id(self):
        """The habitat must depend on the EIP-155 chain_id itself, not only on
        the name: a chain-id-agnostic habitat would let two networks with the
        same label share an era key."""
        import chain_context as CC
        a = CC.make_habitat_digest_evm(chain_id=1, name="same")
        b = CC.make_habitat_digest_evm(chain_id=2, name="same")
        self.assertNotEqual(a, b)

    def test_make_habitat_digest_evm_binds_name(self):
        import chain_context as CC
        a = CC.make_habitat_digest_evm(chain_id=1, name="alpha")
        b = CC.make_habitat_digest_evm(chain_id=1, name="beta")
        self.assertNotEqual(a, b)

    def test_evm_habitat_preimage_is_domain_separated(self):
        """Pin the documented preimage: sha256("evm" 0x00 || chain_id_be8 0x00 || name)."""
        import hashlib
        import chain_context as CC
        expected = hashlib.sha256(
            b"evm\x00" + (1).to_bytes(8, "big") + b"\x00" + b"ethereum"
        ).digest()
        self.assertEqual(CC.ETHEREUM_MAINNET_HABITAT, expected)

    def test_named_habitat_preimage_is_domain_separated(self):
        """Pin the documented preimage: sha256("named" 0x00 || canonical_name)."""
        import hashlib
        import chain_context as CC
        expected = hashlib.sha256(b"named\x00" + b"cosmos:cosmoshub-4").digest()
        self.assertEqual(CC.COSMOS_HUB_HABITAT, expected)

    def test_make_habitat_digest_evm_bad_chain_id_refused(self):
        import chain_context as CC
        for bad in (0, -1, True, "1"):
            with self.assertRaises((ValueError, TypeError)):
                CC.make_habitat_digest_evm(chain_id=bad, name="test")  # type: ignore[arg-type]

    def test_make_habitat_digest_evm_u64_bound_refused(self):
        """RT-1: chain_id at or above 2**64 must raise a clean ValueError.

        The EIP-155 binding packs chain_id into 8 bytes; without the bound
        check, chain_id=2**64 leaks a raw OverflowError from to_bytes()
        instead of the module's ValueError contract (red team 2026-12-06).
        """
        import chain_context as CC
        for cid in (2**64, 2**64 + 1, 2**70):
            with self.assertRaises(ValueError) as ctx:
                CC.make_habitat_digest_evm(chain_id=cid, name="test")
            self.assertIn("u64", str(ctx.exception))
        # Boundary values that fit the u64 binding are accepted.
        for cid in (1, 2**63 - 1, 2**64 - 1):
            self.assertEqual(
                len(CC.make_habitat_digest_evm(chain_id=cid, name="test")), 32)

    def test_all_habitats_are_distinct(self):
        """Every supported chain produces a unique habitat digest."""
        import chain_context as CC
        habitats = CC.ALL_HABITATS
        values = list(habitats.values())
        for i, (name_a, ha) in enumerate(habitats.items()):
            for name_b, hb in list(habitats.items())[i+1:]:
                self.assertNotEqual(ha, hb,
                                    msg=f"{name_a} and {name_b} habitats must differ")

    def test_all_habitats_count(self):
        """ALL_HABITATS covers the 50 ranked chains plus the 66 extras."""
        import chain_context as CC
        self.assertEqual(len(CC.ALL_HABITATS), 116)
        self.assertEqual(len(CC.TVL_TOP_50), 50)
        self.assertEqual(len(CC.EXTRA_HABITATS), 66)

    def test_all_habitats_are_32_bytes(self):
        import chain_context as CC
        for name, h in CC.ALL_HABITATS.items():
            self.assertEqual(len(h), 32, msg=f"{name} habitat must be 32 bytes")

    def test_make_habitat_digest_named_deterministic(self):
        import chain_context as CC
        a = CC.make_habitat_digest_named("cosmos:cosmoshub-4")
        b = CC.make_habitat_digest_named("cosmos:cosmoshub-4")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 32)

    def test_make_habitat_digest_named_distinct_names(self):
        import chain_context as CC
        a = CC.make_habitat_digest_named("near:mainnet:9820210")
        b = CC.make_habitat_digest_named("cosmos:cosmoshub-4")
        self.assertNotEqual(a, b)

    def test_make_habitat_digest_named_null_byte_refused(self):
        import chain_context as CC
        with self.assertRaises(ValueError):
            CC.make_habitat_digest_named("bad\x00name")

    def test_named_habitats_differ_from_genesis_bound(self):
        """Named habitats must not collide with genesis-bound habitats."""
        import chain_context as CC
        named = set(CC.NAMED_CHAINS.keys())
        genesis_bound = {k for k in CC.ALL_HABITATS if k not in named}
        for n_name in named:
            for g_name in genesis_bound:
                self.assertNotEqual(CC.ALL_HABITATS[n_name], CC.ALL_HABITATS[g_name],
                    msg=f"named '{n_name}' must not collide with genesis '{g_name}'")

    def test_provenance_covers_every_habitat(self):
        """R4: every habitat carries a provenance record and an allowed kind."""
        import chain_context as CC
        self.assertEqual(set(CC.HABITAT_PROVENANCE), set(CC.ALL_HABITATS))
        for name, rec in CC.HABITAT_PROVENANCE.items():
            self.assertIn(rec["kind"], CC.PROVENANCE_KINDS, msg=name)
            self.assertTrue(rec.get("detail"), msg=f"{name} needs a detail")

    def test_provenance_marks_non_genesis_derivations(self):
        """R4: passphrase-derived, earliest-ledger, config-file and named
        habitats must not be presented as genesis-bound."""
        import chain_context as CC
        self.assertEqual(CC.HABITAT_PROVENANCE["stellar"]["kind"], "passphrase-sha256")
        self.assertEqual(CC.HABITAT_PROVENANCE["xrpl"]["kind"], "earliest-ledger")
        self.assertEqual(CC.HABITAT_PROVENANCE["cardano"]["kind"], "named")
        named_kinds = {CC.HABITAT_PROVENANCE[k]["kind"] for k in CC.NAMED_CHAINS}
        self.assertEqual(named_kinds, {"named"})
        self.assertEqual({CC.HABITAT_PROVENANCE[k]["kind"] for k in CC._EVM_CHAINS},
                         {"eip155"})

    def test_eip155_provenance_distinguishes_snapshot_from_rpc(self):
        """R4 (external review 2026-12-08): an EIP-155 chain_id taken from the
        DeFiLlama snapshot and not RPC-probed must say so in the data, not
        only in a comment. The 2026-12-08 expansion entries are snapshot, the
        ChainList-only entries are chainlist, and the rest claim rpc."""
        import chain_context as CC
        for name in CC._SNAPSHOT_ONLY_EVM:
            rec = CC.HABITAT_PROVENANCE[name]
            self.assertEqual(rec["kind"], "eip155", msg=name)
            self.assertEqual(rec["chain_id_provenance"], "snapshot", msg=name)
        for name in CC._CHAINLIST_ONLY_EVM:
            self.assertEqual(
                CC.HABITAT_PROVENANCE[name]["chain_id_provenance"], "chainlist",
                msg=name)
        for name, rec in CC.HABITAT_PROVENANCE.items():
            if rec["kind"] == "eip155":
                self.assertIn(rec["chain_id_provenance"],
                              {"rpc", "chainlist", "snapshot"}, msg=name)

    def test_genesis_kind_claims_only_live_verified_chains(self):
        """The chains labelled 'genesis' are exactly the ones re-verified live:
        Algorand, VOI, BTC, BCH, LTC, DOGE, Polkadot, Kusama, Solana, Tron."""
        import chain_context as CC
        genesis = {k for k, v in CC.HABITAT_PROVENANCE.items() if v["kind"] == "genesis"}
        self.assertEqual(genesis, {"algorand", "voi", "btc", "bch", "ltc", "doge",
                                   "polkadot", "kusama", "solana", "tron"})

    def test_antelope_chains_are_chain_id_bound_not_named(self):
        """An Antelope chain_id is a genesis-state hash, so it must not be
        sold as a network name (and must not claim a block header hash)."""
        import chain_context as CC
        for key in ("xpr", "vaulta"):
            rec = CC.HABITAT_PROVENANCE[key]
            self.assertEqual(rec["kind"], "chain-id-sha256", msg=key)
            self.assertEqual(len(bytes.fromhex(rec["chain_id"])), 32, msg=key)
            self.assertEqual(rec["chain_id"], bytes.fromhex(rec["chain_id"]).hex(), msg=key)

    def test_antelope_habitat_is_derived_from_the_chain_id(self):
        import hashlib
        import chain_context as CC
        expected = hashlib.sha256(
            b"antelope:xpr\x00" + bytes.fromhex(CC.XPR_MAINNET["chain_id"])).digest()
        self.assertEqual(CC.ALL_HABITATS["xpr"], expected)

    def test_tron_habitat_is_the_verified_genesis_block_id(self):
        import base64
        import chain_context as CC
        raw = base64.b64decode(CC.TRON_MAINNET["genesis_hash"])
        self.assertEqual(len(raw), 32)
        self.assertEqual(raw[:8], bytes(8), "Tron genesis has 8 leading zero bytes")
        self.assertEqual(
            raw, bytes(8) + bytes.fromhex(
                "1ebf88508a03865c71d452e25f4d51194196a1d22b6653dc"))


class TestCoverageRanking(unittest.TestCase):
    """The ranking is data, and the documents are generated from it."""

    def test_ranks_are_one_to_fifty_and_the_keys_are_unique(self):
        import chain_context as CC
        self.assertEqual([r for r, _n, _k in CC.TVL_TOP_50], list(range(1, 51)))
        self.assertEqual(len(set(CC.TVL_TOP_50_KEYS)), 50)

    def test_every_ranked_chain_has_a_habitat(self):
        import chain_context as CC
        self.assertLessEqual(set(CC.TVL_TOP_50_KEYS), set(CC.ALL_HABITATS))

    def test_extras_are_exactly_the_unranked_habitats(self):
        import chain_context as CC
        self.assertEqual(set(CC.EXTRA_HABITATS),
                         set(CC.ALL_HABITATS) - set(CC.TVL_TOP_50_KEYS))

    def test_snapshot_records_source_date_and_one_figure_per_chain(self):
        import chain_context as CC
        self.assertTrue(CC.TVL_SNAPSHOT["source"].startswith("https://"))
        self.assertRegex(CC.TVL_SNAPSHOT["fetched_utc"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(set(CC.TVL_SNAPSHOT["tvl_usd"]), set(CC.TVL_TOP_50_KEYS))
        for key, value in CC.TVL_SNAPSHOT["tvl_usd"].items():
            self.assertIsInstance(value, int, msg=key)
            self.assertGreater(value, 0, msg=key)

    def test_every_evm_chain_in_the_table_has_a_habitat(self):
        """_EVM_HABITATS drives ALL_HABITATS, so a chain added to _EVM_CHAINS
        cannot be left out of the habitat set."""
        import chain_context as CC
        eip155 = {k for k, v in CC.HABITAT_PROVENANCE.items() if v["kind"] == "eip155"}
        self.assertEqual(set(CC._EVM_CHAINS), eip155)
        self.assertLessEqual(set(CC._EVM_CHAINS), set(CC.ALL_HABITATS))

    def test_generated_documents_are_up_to_date(self):
        """Re-render the tables and require the committed files to match."""
        import os
        import subprocess
        import sys
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, PYTHONPATH=str(root / "src"))
        proc = subprocess.run(
            [sys.executable, str(root / "tools" / "gen_chain_table.py"), "--check"],
            cwd=str(root), env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         msg=f"chain tables are stale, run tools/gen_chain_table.py\n"
                             f"{proc.stdout}{proc.stderr}")
        proc = subprocess.run(
            [sys.executable, str(root / "tools" / "gen_chain_catalogue.py"), "--check"],
            cwd=str(root), env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         msg=f"chain catalogue is stale, run tools/gen_chain_catalogue.py\n"
                             f"{proc.stdout}{proc.stderr}")


class TestSecp256k1Suites(unittest.TestCase):
    def test_evm_classical_roundtrip(self):
        from suite_providers import Provider
        p = Provider("bubble-evm-classical-v1")
        sig = p.sign(b"ethereum-test")
        self.assertTrue(p.verify(sig, b"ethereum-test"))
        self.assertFalse(p.verify(sig, b"tampered"))

    def test_btc_classical_roundtrip(self):
        from suite_providers import Provider
        p = Provider("bubble-btc-classical-v1")
        sig = p.sign(b"bitcoin-test")
        self.assertTrue(p.verify(sig, b"bitcoin-test"))

    def test_secp256k1_public_key_bytes_uncompressed_65_bytes(self):
        from suite_providers import Provider
        p = Provider("bubble-evm-classical-v1")
        pk = p.public_key_bytes()
        # Uncompressed secp256k1 point: 0x04 prefix + 32 + 32 bytes
        self.assertEqual(len(pk), 65)
        self.assertEqual(pk[0], 0x04)

    def test_evm_i10_on_deficient_toolchain(self):
        from cryptography.hazmat.primitives import hashes
        from suite_providers import Provider, PrimitiveUnavailable
        hash_only = {"sha256": hashes.SHA256}
        for sid in ("bubble-evm-classical-v1", "bubble-evm-pqc-v1",
                    "bubble-evm-kem-v1", "bubble-evm-hybrid-v1",
                    "bubble-btc-classical-v1", "bubble-btc-pqc-v1"):
            with self.assertRaises(PrimitiveUnavailable):
                Provider(sid, toolchain=hash_only)

    def test_evm_and_btc_classical_produce_different_era_keys(self):
        """EVM and BTC suites derive distinct era keys on the same habitat."""
        import chain_context as CC
        import era_kdf as EK
        secret = b"\x55" * 32
        kw = dict(era=0, habitat_digest=CC.ETHEREUM_MAINNET_HABITAT,
                  mlkem_ct_digest=b"\x00" * 32, purpose="seal")
        k_evm = EK.derive_era_key(secret, suite_id="bubble-evm-classical-v1", **kw)
        k_btc = EK.derive_era_key(secret, suite_id="bubble-btc-classical-v1", **kw)
        self.assertNotEqual(k_evm, k_btc)


class TestHabitatFreeze(unittest.TestCase):
    """Drift canary: a single hash over every habitat digest.

    Any change to a habitat's derivation (a constant, a domain tag, a binding
    kind, or the set of habitats) changes this hash, so the whole 116-habitat
    set is pinned by one assertion rather than a sample. This freezes the
    published set; re-deriving the hash is a deliberate act that must cite why.
    """

    GOLDEN = "f64e6d31c7af16c711bfee2130306cf1600c1239c2c596aee6d1dbb00b32f406"

    def test_every_habitat_digest_is_frozen(self):
        import hashlib
        import chain_context as CC
        h = hashlib.sha256()
        for name in sorted(CC.ALL_HABITATS):
            h.update(name.encode("utf-8"))
            h.update(b"\x00")
            h.update(CC.ALL_HABITATS[name])
            h.update(b"\n")
        self.assertEqual(h.hexdigest(), self.GOLDEN,
                         "a habitat digest changed; re-derive GOLDEN only with a stated reason")


if __name__ == "__main__":
    unittest.main(verbosity=2)
