# SPDX-License-Identifier: Apache-2.0
"""Tests for the user-selectable custody ladder and HSM signing halves."""

import contextlib
import io
import json
import unittest

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import bubble_custody
import sign_binding
from bubble_custody import (
    LADDER,
    OPTION_NAMES,
    RoutedHsm,
    SandboxSoftwareHsm,
    authority_halves,
    authority_proof,
    available_options,
    ladder,
    main,
    open_backend,
)
from bubble_hsm import (
    ED25519,
    ECDSA_P256_SHA256,
    ML_DSA_65,
    HsmError,
    HsmKey,
    KeyExists,
    KeySpec,
    UnsupportedAlgorithm,
)
from bubble_pki import (
    BubbleCA,
    BubCertError,
    FixedEpochSource,
    HYBRID_PQC_AVAILABLE,
    verify_chain,
)
from bubble_crl import BubCRL
from composite_authority import CompositeAuthority, Lineage

_HAB = bytes.fromhex("ab" * 32)
_PQC = HYBRID_PQC_AVAILABLE


class _OneAlgProvider(SandboxSoftwareHsm):
    """A sandbox provider advertising exactly one algorithm (routing helper)."""

    def __init__(self, algorithm):
        super().__init__(allow_sandbox=True)
        self._algorithm = algorithm

    def capabilities(self):
        return frozenset({self._algorithm})

    def generate_key(self, spec):
        if spec.algorithm != self._algorithm:
            raise UnsupportedAlgorithm(spec.algorithm)
        return super().generate_key(spec)


class LadderTests(unittest.TestCase):
    def test_ladder_has_four_rungs_in_order(self):
        self.assertEqual(OPTION_NAMES, ("software", "pkcs11-software",
                                        "aws-kms", "pkcs11-enterprise"))
        self.assertEqual([o.rung for o in LADDER], [0, 1, 2, 3])
        self.assertEqual(ladder(), LADDER)
        self.assertFalse(LADDER[0].hardware)
        self.assertFalse(LADDER[0].production)
        self.assertFalse(LADDER[1].hardware)
        self.assertTrue(LADDER[2].hardware)
        self.assertTrue(LADDER[2].production)
        self.assertTrue(LADDER[3].hardware)
        self.assertTrue(LADDER[3].production)
        for option in LADDER:
            self.assertEqual(option.algorithms, (ML_DSA_65, ED25519))

    def test_available_options_have_library_scope(self):
        rows = available_options()
        self.assertEqual([r["name"] for r in rows], list(OPTION_NAMES))
        for row in rows:
            self.assertIn("library_available", row)
            self.assertIsInstance(row["library_available"], bool)
            self.assertEqual(row["availability_scope"],
                             "library only; no credential or token probe")
        self.assertTrue(rows[0]["library_available"])

    def test_cli_list_and_json(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--list"]), 0)
        out = buf.getvalue()
        for name in OPTION_NAMES:
            self.assertIn(name, out)
        self.assertIn("rung 0", out)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--json"]), 0)
        rows = json.loads(buf.getvalue())
        self.assertEqual([r["name"] for r in rows], list(OPTION_NAMES))

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--describe", "aws-kms"]), 0)
        self.assertIn("aws-kms", buf.getvalue())
        self.assertNotIn("pkcs11-enterprise", buf.getvalue())

    def test_unknown_backend_and_option_refused(self):
        with self.assertRaises(HsmError):
            open_backend("no-such-rung")
        with self.assertRaisesRegex(HsmError, "near-match"):
            open_backend("aws-kms ")
        with self.assertRaisesRegex(HsmError, "near-match"):
            open_backend("aws_kms")
        with self.assertRaises(HsmError):
            bubble_custody._option("no-such-rung")
        with self.assertRaises(HsmError):
            open_backend("software")
        with self.assertRaises(HsmError):
            open_backend("pkcs11-software", module_path="")
        with self.assertRaises(HsmError):
            open_backend("pkcs11-enterprise", module_path="/x")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class SandboxSoftwareHsmTests(unittest.TestCase):
    def test_requires_explicit_sandbox_flag(self):
        with self.assertRaisesRegex(HsmError, "sandbox"):
            SandboxSoftwareHsm()
        with self.assertRaisesRegex(HsmError, "sandbox"):
            SandboxSoftwareHsm(allow_sandbox=False)

    def test_generate_sign_verify_and_destroy(self):
        hsm = SandboxSoftwareHsm(allow_sandbox=True)
        self.assertEqual(hsm.capabilities(), frozenset({ED25519, ML_DSA_65}))
        ml = hsm.generate_key(KeySpec(ML_DSA_65, "ml"))
        ed = hsm.generate_key(KeySpec(ED25519, "ed"))
        self.assertEqual(len(ml.public_key), 1952)
        self.assertEqual(len(ed.public_key), 32)
        msg = b"custody ladder message"
        ml_sig = hsm.sign("ml", msg)
        ed_sig = hsm.sign("ed", msg)
        self.assertEqual(len(ml_sig), 3309)
        self.assertEqual(len(ed_sig), 64)
        self.assertTrue(hsm.verify("ml", msg, ml_sig))
        self.assertTrue(hsm.verify("ed", msg, ed_sig))
        self.assertFalse(hsm.verify("ml", msg + b"!", ml_sig))
        with self.assertRaises(KeyExists):
            hsm.generate_key(KeySpec(ML_DSA_65, "ml"))
        with self.assertRaises(UnsupportedAlgorithm):
            hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "p256"))
        hsm.destroy_key("ml")
        with self.assertRaises(HsmError):
            hsm.public_key("ml")
        hsm.close()
        with self.assertRaisesRegex(HsmError, "closed"):
            hsm.public_key("ed")

    def test_software_fallback_never_default(self):
        with self.assertRaisesRegex(HsmError, "sandbox"):
            open_backend("software", allow_sandbox=1)  # only literal True accepted


class RoutedHsmTests(unittest.TestCase):
    def test_routes_algorithms_to_single_purpose_providers(self):
        routed = RoutedHsm((_OneAlgProvider(ED25519), _OneAlgProvider(ML_DSA_65)))
        self.assertEqual(routed.capabilities(), frozenset({ED25519, ML_DSA_65}))
        ed = routed.generate_key(KeySpec(ED25519, "ed"))
        ml = routed.generate_key(KeySpec(ML_DSA_65, "ml"))
        self.assertEqual(ed.algorithm, ED25519)
        self.assertEqual(ml.algorithm, ML_DSA_65)
        msg = b"routed message"
        self.assertTrue(routed.verify("ed", msg, routed.sign("ed", msg)))
        self.assertTrue(routed.verify("ml", msg, routed.sign("ml", msg)))

    def test_ambiguous_provider_or_key_refused(self):
        routed = RoutedHsm((_OneAlgProvider(ED25519), _OneAlgProvider(ED25519)))
        self.assertEqual(routed.capabilities(), frozenset())
        with self.assertRaisesRegex(HsmError, "ambiguous routed providers"):
            routed.generate_key(KeySpec(ED25519, "ed"))
        routed = RoutedHsm((_OneAlgProvider(ED25519), _OneAlgProvider(ED25519),
                            _OneAlgProvider(ML_DSA_65)))
        self.assertEqual(routed.capabilities(), frozenset({ML_DSA_65}))
        ed_provider = _OneAlgProvider(ED25519)
        ml_provider = _OneAlgProvider(ML_DSA_65)
        routed = RoutedHsm((ed_provider, ml_provider))
        routed.generate_key(KeySpec(ED25519, "same"))
        ml_provider.generate_key(KeySpec(ML_DSA_65, "same"))
        with self.assertRaisesRegex(HsmError, "ambiguous routed key id"):
            routed.public_key("same")

    def test_missing_key_refused(self):
        routed = RoutedHsm((_OneAlgProvider(ED25519),))
        with self.assertRaises(HsmError):
            routed.sign("missing", b"x")

    def test_empty_routing_refused(self):
        with self.assertRaises(ValueError):
            RoutedHsm(())
        with self.assertRaises(ValueError):
            RoutedHsm((_OneAlgProvider(ED25519),), algorithms=())

    def test_routed_provider_skips_unsupported_public_key_and_filters_ladder(self):
        class _LegacyRaisesUnsupported(SandboxSoftwareHsm):
            def __init__(self):
                super().__init__(allow_sandbox=True)
                self._seen = []

            def capabilities(self):
                return frozenset({ED25519, ECDSA_P256_SHA256})

            def public_key(self, key_id):
                if key_id.startswith("ml-"):
                    raise UnsupportedAlgorithm("key type ML_DSA is not supported")
                return super().public_key(key_id)

        legacy = _LegacyRaisesUnsupported()
        ml = _OneAlgProvider(ML_DSA_65)
        routed = RoutedHsm((legacy, ml), algorithms=(ML_DSA_65, ED25519))
        self.assertEqual(routed.capabilities(), frozenset({ML_DSA_65, ED25519}))
        with self.assertRaises(UnsupportedAlgorithm):
            routed.generate_key(KeySpec(ECDSA_P256_SHA256, "p256"))
        ml_info = routed.generate_key(KeySpec(ML_DSA_65, "ml-live-route"))
        self.assertEqual(routed.public_key(ml_info.key_id).algorithm, ML_DSA_65)
        msg = b"live route"
        self.assertTrue(routed.verify(ml_info.key_id, msg, routed.sign(ml_info.key_id, msg)))
        ed_info = routed.generate_key(KeySpec(ED25519, "ed-live-route"))
        self.assertTrue(routed.verify(ed_info.key_id, msg, routed.sign(ed_info.key_id, msg)))
        routed.close()


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class AuthorityBindingTests(unittest.TestCase):
    def _setup(self):
        hsm = SandboxSoftwareHsm(allow_sandbox=True)
        ml = hsm.generate_key(KeySpec(ML_DSA_65, "ca-ml"))
        ed = hsm.generate_key(KeySpec(ED25519, "ca-ed"))
        ml_half, ed_half = authority_halves(
            hsm, ml_dsa_key_id="ca-ml", ed25519_key_id="ca-ed"
        )
        return hsm, ml, ed, ml_half, ed_half

    def test_hsm_halves_drive_bubbleca_and_verify_chain(self):
        hsm, ml, ed, ml_half, ed_half = self._setup()
        ca = BubbleCA.from_signing_halves(
            "root", ml_half, ed_half, _HAB, sandbox=True
        )
        root = ca.self_sign((0, 10))
        leaf_ml = mldsa.MLDSA65PrivateKey.generate()
        leaf_ed = Ed25519PrivateKey.generate()
        leaf = ca.issue(
            "leaf",
            leaf_ml.public_key().public_bytes_raw(),
            leaf_ed.public_key().public_bytes_raw(),
            (1, 2),
        )
        result = verify_chain(
            [leaf, root], epoch_source=FixedEpochSource(1),
            trust_anchors=[root],
        )
        self.assertIsInstance(result, dict)
        self.assertEqual(root._dsa_pk, ml.public_key)
        self.assertEqual(root._ed_pk, ed.public_key)
        hsm.close()

    def test_hsm_halves_drive_bubcrl(self):
        hsm, _, _, ml_half, ed_half = self._setup()
        ca = BubbleCA.from_signing_halves(
            "root", ml_half, ed_half, _HAB, sandbox=True
        )
        root = ca.self_sign((0, 10))
        crl = BubCRL.issue(
            issuer_cert=root,
            ml_dsa_private_key=ml_half,
            ed25519_private_key=ed_half,
            era=1,
            revoked=[],
        )
        crl.verify_issuer(root)
        self.assertEqual(crl.era, 1)
        hsm.close()

    def test_authority_proof_from_halves_authorizes(self):
        hsm, ml, ed, ml_half, ed_half = self._setup()
        lineage = Lineage(
            lineage_id="l1",
            classical_pk=ed.public_key,
            pqc_pk=ml.public_key,
        )
        auth = CompositeAuthority(
            lineages=[lineage], threshold=1,
            epoch_source=FixedEpochSource(3),
        )
        challenge = b"era-authority-act-1"
        proof = authority_proof(
            "l1", classical_half=ed_half, pqc_half=ml_half,
            challenge=challenge, era=3,
        )
        result = auth.authorize(challenge, [proof])
        self.assertTrue(result["authorized"])
        self.assertEqual(result["era"], 3)
        hsm.close()

    def test_authority_halves_refuse_swapped_algorithms(self):
        hsm = SandboxSoftwareHsm(allow_sandbox=True)
        hsm.generate_key(KeySpec(ED25519, "ed"))
        hsm.generate_key(KeySpec(ML_DSA_65, "ml"))
        with self.assertRaises(HsmError):
            authority_halves(hsm, ml_dsa_key_id="ed", ed25519_key_id="ml")
        hsm.close()

    def test_raw_bytes_still_refused_by_bubbleca(self):
        with self.assertRaises(BubCertError):
            BubbleCA("root", b"\x00" * 1952, b"\x00" * 32, _HAB, sandbox=True)

    def test_half_public_bytes_reach_signing_message(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        hsm, ml, ed, ml_half, ed_half = self._setup()
        bundle = sign_binding.bundle_from_halves(
            classical_half=ed_half, pqc_half=ml_half,
            suite_id="bubble-sig-v1-test", era=1, payload=b"payload",
        )
        self.assertTrue(sign_binding.SignatureBundle(
            bundle.classical_sig, bundle.pqc_sig
        ).verify(
            classical_public_key=Ed25519PublicKey.from_public_bytes(ed.public_key),
            pqc_public_key=mldsa.MLDSA65PublicKey.from_public_bytes(ml.public_key),
            suite_id="bubble-sig-v1-test", era=1, payload=b"payload",
        ))
        hsm.close()


class KmsOptionTests(unittest.TestCase):
    def test_aws_kms_option_wraps_injected_client(self):
        class EmptyClient:
            pass
        client = EmptyClient()
        hsm = open_backend("aws-kms", client=client, keys={})
        self.assertIsInstance(hsm, bubble_custody.AwsKmsHsm)
        self.assertEqual(hsm.capabilities(), frozenset())
        hsm.close()

    def test_describe_unknown_option_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                main(["--describe", "missing"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
