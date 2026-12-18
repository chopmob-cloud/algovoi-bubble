# SPDX-License-Identifier: Apache-2.0
"""Tests for the AWS KMS custody backend (fake client, no AWS credentials)."""

import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bubble_hsm import (
    ED25519,
    ECDSA_P256_SHA256,
    ML_DSA_65,
    HsmError,
    KeyExists,
    KeySpec,
    UnsupportedAlgorithm,
)
from bubble_hsm_kms import AwsKmsHsm, KMS_MAX_RAW_MESSAGE


class FakeKmsError(Exception):
    pass


class FakeKmsClient:
    """Tiny boto3-shaped KMS client backed by in-memory cryptography keys."""

    def __init__(self):
        self.keys = {}
        self.deleted = []
        self.created = []
        self._next = 0

    def _new_key(self, key_id, kms_spec, description=""):
        if kms_spec == "ML_DSA_65":
            priv = mldsa.MLDSA65PrivateKey.generate()
            algorithm = "ML_DSA_SHAKE_256"
            bubble_alg = ML_DSA_65
        elif kms_spec == "ECC_NIST_EDWARDS25519":
            priv = Ed25519PrivateKey.generate()
            algorithm = "ED25519_SHA_512"
            bubble_alg = ED25519
        else:
            priv = None
            algorithm = None
            bubble_alg = None
        metadata = {
            "KeyId": key_id,
            "KeySpec": kms_spec,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": [algorithm] if algorithm else [],
            "Description": description,
        }
        self.keys[key_id] = {"metadata": metadata, "priv": priv,
                             "bubble_alg": bubble_alg}
        return metadata

    def add(self, key_id, kms_spec):
        return self._new_key(key_id, kms_spec)

    def describe_key(self, KeyId):
        if KeyId not in self.keys:
            raise FakeKmsError("NotFoundException")
        return {"KeyMetadata": dict(self.keys[KeyId]["metadata"])}

    def get_public_key(self, KeyId):
        if KeyId not in self.keys:
            raise FakeKmsError("NotFoundException")
        entry = self.keys[KeyId]
        if entry["priv"] is None:
            return {"PublicKey": b"not-a-public-key"}
        der = entry["priv"].public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {"PublicKey": der}

    def create_key(self, **kwargs):
        self._next += 1
        key_id = f"arn:aws:kms:eu-west-2:111122223333:key/{self._next:08d}"
        metadata = self._new_key(
            key_id, kwargs.get("KeySpec"), kwargs.get("Description", "")
        )
        self.created.append(dict(kwargs))
        return {"KeyMetadata": metadata}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        if KeyId not in self.keys:
            raise FakeKmsError("NotFoundException")
        entry = self.keys[KeyId]
        if entry["priv"] is None:
            raise FakeKmsError("UnsupportedOperationException")
        if MessageType != "RAW":
            raise FakeKmsError("InvalidMessageType")
        if entry["bubble_alg"] == ML_DSA_65:
            if SigningAlgorithm != "ML_DSA_SHAKE_256":
                raise FakeKmsError("InvalidSigningAlgorithm")
        elif SigningAlgorithm != "ED25519_SHA_512":
            raise FakeKmsError("InvalidSigningAlgorithm")
        return {"Signature": entry["priv"].sign(Message),
                "SigningAlgorithm": SigningAlgorithm}

    def schedule_key_deletion(self, KeyId, PendingWindowInDays):
        if KeyId not in self.keys:
            raise FakeKmsError("NotFoundException")
        self.deleted.append((KeyId, PendingWindowInDays))
        self.keys.pop(KeyId)
        return {"KeyId": KeyId, "PendingWindowInDays": PendingWindowInDays}


class AwsKmsHsmTests(unittest.TestCase):
    def _provider(self):
        client = FakeKmsClient()
        client.add("arn:ed", "ECC_NIST_EDWARDS25519")
        client.add("arn:ml", "ML_DSA_65")
        hsm = AwsKmsHsm(client=client, keys={"root-ed": "arn:ed",
                                             "root-ml": "arn:ml"})
        return hsm, client

    def test_capabilities_and_public_keys(self):
        hsm, _ = self._provider()
        self.assertEqual(hsm.capabilities(), frozenset({ED25519, ML_DSA_65}))
        ed = hsm.public_key("root-ed")
        self.assertEqual(ed.algorithm, ED25519)
        self.assertEqual(len(ed.public_key), 32)
        ml = hsm.public_key("root-ml")
        self.assertEqual(ml.algorithm, ML_DSA_65)
        self.assertEqual(len(ml.public_key), 1952)

    def test_sign_and_verify_both_algorithms(self):
        hsm, _ = self._provider()
        message = b"bubble kms signing check"
        ed_sig = hsm.sign("root-ed", message)
        ml_sig = hsm.sign("root-ml", message)
        self.assertEqual(len(ed_sig), 64)
        self.assertEqual(len(ml_sig), 3309)
        self.assertTrue(hsm.verify("root-ed", message, ed_sig))
        self.assertTrue(hsm.verify("root-ml", message, ml_sig))
        self.assertFalse(hsm.verify("root-ed", message + b"x", ed_sig))
        self.assertFalse(hsm.verify("root-ml", message + b"x", ml_sig))

    def test_generate_key_creates_sign_verify_keys(self):
        client = FakeKmsClient()
        hsm = AwsKmsHsm(client=client)
        info = hsm.generate_key(KeySpec(ML_DSA_65, "new-ml"))
        self.assertEqual(info.key_id, "new-ml")
        self.assertEqual(info.algorithm, ML_DSA_65)
        self.assertEqual(client.created[-1]["KeySpec"], "ML_DSA_65")
        self.assertEqual(client.created[-1]["KeyUsage"], "SIGN_VERIFY")
        self.assertEqual(hsm.capabilities(), frozenset({ML_DSA_65}))
        ed_info = hsm.generate_key(KeySpec(ED25519, "new-ed"))
        self.assertEqual(ed_info.algorithm, ED25519)
        self.assertEqual(client.created[-1]["KeySpec"], "ECC_NIST_EDWARDS25519")

    def test_generate_key_refuses_duplicate_and_unsupported(self):
        client = FakeKmsClient()
        client.add("arn:ed", "ECC_NIST_EDWARDS25519")
        hsm = AwsKmsHsm(client=client, keys={"root-ed": "arn:ed"})
        with self.assertRaises(KeyExists):
            hsm.generate_key(KeySpec(ED25519, "root-ed"))
        with self.assertRaises(UnsupportedAlgorithm):
            hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "p256"))

    def test_raw_message_limit_refused(self):
        hsm, client = self._provider()
        too_big = b"x" * (KMS_MAX_RAW_MESSAGE + 1)
        with self.assertRaisesRegex(HsmError, "at most 4096"):
            hsm.sign("root-ed", too_big)
        # exactly the limit is allowed and reaches the client
        sig = hsm.sign("root-ed", b"x" * KMS_MAX_RAW_MESSAGE)
        self.assertEqual(len(sig), 64)

    def test_unknown_key_and_closed_provider_refused(self):
        hsm, _ = self._provider()
        with self.assertRaises(HsmError):
            hsm.public_key("missing")
        hsm.close()
        with self.assertRaisesRegex(HsmError, "closed"):
            hsm.sign("root-ed", b"x")

    def test_unsupported_key_spec_not_advertised(self):
        client = FakeKmsClient()
        client.add("arn:rsa", "RSA_2048")
        hsm = AwsKmsHsm(client=client, keys={"rsa": "arn:rsa"})
        self.assertEqual(hsm.capabilities(), frozenset())
        with self.assertRaises(UnsupportedAlgorithm):
            hsm.public_key("rsa")

    def test_key_usage_must_be_sign_verify(self):
        client = FakeKmsClient()
        client.add("arn:dec", "ML_DSA_65")
        client.keys["arn:dec"]["metadata"]["KeyUsage"] = "ENCRYPT_DECRYPT"
        hsm = AwsKmsHsm(client=client, keys={"dec": "arn:dec"})
        with self.assertRaises(UnsupportedAlgorithm):
            hsm.sign("dec", b"message")

    def test_malformed_public_key_refused(self):
        client = FakeKmsClient()
        client.add("arn:bad", "ML_DSA_65")
        client.keys["arn:bad"]["priv"] = None
        hsm = AwsKmsHsm(client=client, keys={"bad": "arn:bad"})
        with self.assertRaises(HsmError):
            hsm.public_key("bad")

    def test_destroy_key_schedules_seven_day_deletion(self):
        hsm, client = self._provider()
        hsm.destroy_key("root-ed")
        self.assertEqual(client.deleted, [("arn:ed", 7)])
        with self.assertRaises(HsmError):
            hsm.sign("root-ed", b"message")

    def test_region_validation(self):
        with self.assertRaises(ValueError):
            AwsKmsHsm(region_name="", client=FakeKmsClient())
        with self.assertRaises(TypeError):
            AwsKmsHsm(client=FakeKmsClient(), keys=["not-a-mapping"])

    def test_generate_key_readback_failure_schedules_deletion_and_warns(self):
        import warnings

        class ReadbackFailureClient(FakeKmsClient):
            def get_public_key(self, KeyId):
                raise FakeKmsError("ReadbackFailed")

        client = ReadbackFailureClient()
        hsm = AwsKmsHsm(client=client)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaisesRegex(HsmError, "scheduled for deletion"):
                hsm.generate_key(KeySpec(ML_DSA_65, "new-ml"))
        self.assertEqual(client.keys, {})
        self.assertEqual(len(client.deleted), 1)
        self.assertEqual(client.deleted[0][1], 7)
        self.assertEqual(hsm._keys, {})
        self.assertEqual(hsm._metadata, {})
        self.assertTrue(any(issubclass(w.category, RuntimeWarning) and
                            "scheduled for deletion" in str(w.message)
                            for w in caught))

    def test_generate_key_readback_failure_warns_when_cleanup_fails(self):
        import warnings

        class ReadbackAndDeleteFailureClient(FakeKmsClient):
            def get_public_key(self, KeyId):
                raise FakeKmsError("ReadbackFailed")

            def schedule_key_deletion(self, KeyId, PendingWindowInDays):
                raise FakeKmsError("DeleteDenied")

        client = ReadbackAndDeleteFailureClient()
        hsm = AwsKmsHsm(client=client)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaisesRegex(
                    HsmError, r"DeleteDenied; the key is orphaned"):
                hsm.generate_key(KeySpec(ML_DSA_65, "new-ml"))
        self.assertEqual(len(client.keys), 1)
        self.assertEqual(hsm._keys, {})
        self.assertEqual(hsm._metadata, {})
        self.assertTrue(any(issubclass(w.category, RuntimeWarning) and
                            "orphaned" in str(w.message) for w in caught))


if __name__ == "__main__":
    unittest.main()
