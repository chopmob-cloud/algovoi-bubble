# SPDX-License-Identifier: Apache-2.0
"""Software protocol tests for the narrow custody broker boundary."""

from __future__ import annotations

import unittest
from unittest import mock

import bubble_custody as BC
import bubble_custody_broker as BB
import bubble_hsm as BH


class CustodyBrokerTests(unittest.TestCase):
    def setUp(self):
        self.provider = BC.open_backend("software", allow_sandbox=True)
        self.provider.generate_key(BH.KeySpec(algorithm=BH.ED25519, label="broker-ed"))
        self.broker = BB.CustodyBroker(self.provider, rung="software")
        self.client = BB.LocalBrokerClient(
            self.broker, key_algorithms={"broker-ed": BH.ED25519}
        )

    def tearDown(self):
        self.client.close()

    def test_capabilities_and_sign_round_trip_over_json_protocol(self):
        self.assertIn(BH.ED25519, self.client.capabilities())
        info = self.client.public_key("broker-ed")
        self.assertEqual(info.algorithm, BH.ED25519)
        message = b"broker protocol message"
        signature = self.client.sign("broker-ed", message)
        self.assertTrue(BH.verify_with_public_key(
            info.algorithm, info.public_key, message, signature
        ))
        response = self.broker.handle({
            "protocol_version": BB.BROKER_PROTOCOL_VERSION,
            "operation": "sign",
            "key_id": "broker-ed",
            "algorithm": BH.ED25519,
            "message": "YnJva2VyIHByb3RvY29sIG1lc3NhZ2U=",
        })
        self.assertTrue(response["ok"])
        self.assertIn("signature", response)
        self.assertEqual(response["key_id"], "broker-ed")
        self.assertEqual(response["algorithm"], BH.ED25519)
        self.assertEqual(len(response["message_sha256"]), 64)
        self.assertEqual(len(self.broker.statements), 4)

    def test_client_refuses_a_signature_that_does_not_match_the_returned_key(self):
        original = self.broker.handle
        def tampered(request):
            response = original(request)
            if request.get("operation") == "sign":
                response = dict(response, signature="AAAA")
            return response
        with mock.patch.object(self.broker, "handle", side_effect=tampered):
            with self.assertRaises(BH.HsmError):
                self.client.sign("broker-ed", b"message")

    def test_client_refuses_a_sign_response_that_mismatches_the_request(self):
        original = self.broker.handle
        def tampered(request):
            response = original(request)
            if request.get("operation") == "sign":
                response = dict(response, message_sha256="0" * 64)
            return response
        with mock.patch.object(self.broker, "handle", side_effect=tampered):
            with self.assertRaises(BH.HsmError):
                self.client.sign("broker-ed", b"message")

    def test_client_refuses_a_public_key_response_with_the_wrong_algorithm(self):
        original = self.broker.handle
        def tampered(request):
            response = original(request)
            if request.get("operation") == "public_key":
                response = dict(response, algorithm=BH.ML_DSA_65)
            return response
        with mock.patch.object(BH, "load_public_key", return_value=None):
            with mock.patch.object(self.broker, "handle", side_effect=tampered):
                with self.assertRaises(BH.HsmError):
                    self.client.public_key("broker-ed")

    def test_broker_statements_are_a_bounded_ring_buffer(self):
        self.broker.statements = BB.deque(maxlen=1)
        self.client.public_key("broker-ed")
        self.client.sign("broker-ed", b"message")
        self.assertEqual(len(self.broker.statements), 1)

    def test_broker_rejects_a_provider_signature_that_does_not_verify(self):
        with mock.patch.object(self.provider, "sign", return_value=b"0" * 64):
            with self.assertRaises(BH.HsmError):
                self.broker.handle({
                    "protocol_version": BB.BROKER_PROTOCOL_VERSION,
                    "operation": "sign",
                    "key_id": "broker-ed",
                    "algorithm": BH.ED25519,
                    "message": "YnJva2VyIHByb3RvY29sIG1lc3NhZ2U=",
                })
        self.assertEqual(len(self.broker.statements), 0)

    def test_protocol_refuses_versions_operations_algorithms_and_oversize(self):
        with self.assertRaises(BH.HsmError):
            self.broker.handle([])
        with self.assertRaises(BH.HsmError):
            self.broker.handle({"protocol_version": 2, "operation": "capabilities"})
        with self.assertRaises(BH.HsmError):
            self.broker.handle({
                "protocol_version": BB.BROKER_PROTOCOL_VERSION,
                "operation": "destroy_key",
            })
        with self.assertRaises(BH.HsmError):
            self.client.sign_for("broker-ed", BH.ML_DSA_65, b"x")
        oversized = b"x" * (BC.MAX_CUSTODY_MESSAGE_BYTES + 1)
        with self.assertRaises(BH.HsmError):
            self.client.sign("broker-ed", oversized)
        with self.assertRaises((TypeError, BH.HsmError)):
            self.client.sign("broker-ed", "not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(BH.HsmError):
            self.broker.handle({
                "protocol_version": BB.BROKER_PROTOCOL_VERSION,
                "operation": "sign",
                "key_id": "broker-ed",
                "algorithm": BH.ED25519,
                "message": "not base64!!!",
            })
        self.assertEqual(len(self.broker.statements), 0)

    def test_policy_is_enforced_in_the_broker_and_statement_records_are_public(self):
        self.broker.close()
        provider = BC.open_backend("software", allow_sandbox=True)
        provider.generate_key(BH.KeySpec(algorithm=BH.ED25519, label="policy-ed"))
        policy = BC.CustodyPolicy(allowed_algorithms=(BH.ML_DSA_65,))
        broker = BB.CustodyBroker(provider, rung="software", policy=policy)
        client = BB.LocalBrokerClient(
            broker, key_algorithms={"policy-ed": BH.ED25519}
        )
        try:
            with self.assertRaises(BH.HsmError):
                client.public_key("policy-ed")
            with self.assertRaises(BH.HsmError):
                client.sign("policy-ed", b"message")
            self.assertEqual(len(broker.statements), 0)
        finally:
            client.close()

    def test_broker_client_requires_declared_algorithm_and_handles_close(self):
        client = BB.LocalBrokerClient(self.broker)
        with self.assertRaises(BH.HsmError):
            client.public_key("broker-ed")
        with self.assertRaises(BH.HsmError):
            client.sign("broker-ed", b"message")
        client.close()
        with self.assertRaises(BH.HsmError):
            client.public_key_for("broker-ed", BH.ED25519)


if __name__ == "__main__":
    unittest.main()
