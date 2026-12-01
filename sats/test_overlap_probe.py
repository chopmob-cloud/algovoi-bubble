"""Gate for the overlap probe: does bubble semantics fit AlgoVoi artifact shapes?

Two classes of artifact, two different laws. Getting this split wrong is how a good idea damages a
good product, so the gate enforces both sides:

- **authority** (an AC2 consent, an AP2 mandate, an x402 payment authorisation) is a *permission*.
  It must be tied to the chain, the anchor and the caller it was granted for, and it must perish —
  an authorisation sealed for epoch e is refused at epoch e + window + 1, with no clock on the
  verifier.
- **evidence** (an avm-proofpack bundle, a mesh settlement receipt) is a *record*. It must be
  verifiable forever and must travel, so it is sealed without an epoch and without a habitat. A
  record that expires is not evidence; it is a receipt with an obsolescence bug.

The probe is deliberately small: it demonstrates the rule, it does not ship the integration.
"""

from __future__ import annotations

import json
import unittest

import overlap_probe as OP

KEY = bytes(range(32))
TOKEN = "KOERHNGJPLUUQK4WJ4YPY5OC3BOINDH2J4E6HM2RYARSJ5R3FAYA"

HABITAT = {"chain": "voi-mainnet", "anchor": "3f9a0c", "caller": "agent-alt-7"}
SAME_OTHER_ORDER = {"caller": "agent-alt-7", "chain": "voi-mainnet", "anchor": "3f9a0c"}
OTHER_CHAIN = {"chain": "algorand-mainnet", "anchor": "3f9a0c", "caller": "agent-alt-7"}
OTHER_CALLER = {"chain": "voi-mainnet", "anchor": "3f9a0c", "caller": "agent-alt-8"}

MANDATE = {
    "type": "payment_mandate",
    "payTo": "AGENT7VOUCHERADDRESSXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
    "network": "voi-mainnet",
    "asset": 0,
    "maxAmount": 1000000,
    "issuedEpoch": 10,
}
EVIDENCE = {"txid": TOKEN, "round": 41_000_123, "chain": "voi-mainnet", "kind": "proofpack"}


class AuthorityTests(unittest.TestCase):
    def test_an_authority_opens_in_its_habitat(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        self.assertEqual(OP.open_authority(blob, epoch=10, current_epoch=10, habitat=HABITAT, key=KEY), MANDATE)

    def test_the_same_authority_on_another_chain_is_refused(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        with self.assertRaises(OP.ProbeError):
            OP.open_authority(blob, epoch=10, current_epoch=10, habitat=OTHER_CHAIN, key=KEY)

    def test_another_caller_cannot_spend_it(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        with self.assertRaises(OP.ProbeError):
            OP.open_authority(blob, epoch=10, current_epoch=10, habitat=OTHER_CALLER, key=KEY)

    def test_key_order_in_the_habitat_does_not_matter(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        self.assertEqual(
            OP.open_authority(blob, epoch=10, current_epoch=10, habitat=SAME_OTHER_ORDER, key=KEY), MANDATE)

    def test_an_authority_expires_without_a_clock(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        self.assertEqual(OP.open_authority(blob, epoch=10, current_epoch=40, habitat=HABITAT, key=KEY,
                                           window=30), MANDATE)
        with self.assertRaises(OP.ProbeError):
            OP.open_authority(blob, epoch=10, current_epoch=41, habitat=HABITAT, key=KEY, window=30)

    def test_a_replayed_authority_from_an_old_epoch_is_refused(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=1, habitat=HABITAT, key=KEY)
        with self.assertRaises(OP.ProbeError):
            OP.open_authority(blob, epoch=1, current_epoch=10, habitat=HABITAT, key=KEY, window=3)

    def test_tampered_terms_are_refused(self) -> None:
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        raw = json.loads(blob) if blob.lstrip().startswith("{") else None
        self.assertIsNone(raw, "the authority must be opaque bytes to its holder")
        tampered = blob[:-4] + ("AAAA" if not blob.endswith("AAAA") else "BBBB")
        with self.assertRaises(OP.ProbeError):
            OP.open_authority(tampered, epoch=10, current_epoch=10, habitat=HABITAT, key=KEY)


class EvidenceTests(unittest.TestCase):
    def test_evidence_survives_every_epoch(self) -> None:
        blob = OP.seal_evidence(EVIDENCE, key=KEY)
        self.assertEqual(OP.open_evidence(blob, key=KEY), EVIDENCE)

    def test_evidence_has_no_expiry_argument_to_get_wrong(self) -> None:
        import inspect
        params = set(inspect.signature(OP.open_evidence).parameters)
        self.assertEqual(params, {"blob", "key"},
                         "evidence must not take an epoch or a window: a record that expires is not evidence")

    def test_evidence_with_the_wrong_key_is_refused(self) -> None:
        blob = OP.seal_evidence(EVIDENCE, key=KEY)
        with self.assertRaises(OP.ProbeError):
            OP.open_evidence(blob, key=bytes(range(32, 64)))

    def test_an_authority_cannot_be_laundered_into_evidence(self) -> None:
        """A sealed authority must not open through the evidence path: the two laws are separate."""
        blob = OP.seal_authority(MANDATE, epoch=10, habitat=HABITAT, key=KEY)
        with self.assertRaises(OP.ProbeError):
            OP.open_evidence(blob, key=KEY)


class ShapeTests(unittest.TestCase):
    def test_the_probe_reports_what_it_demonstrates(self) -> None:
        report = OP.demonstrate()
        self.assertEqual(set(report), {"habitat_binding", "epoch_expiry", "evidence_durable"})
        self.assertTrue(all(v is True for v in report.values()), report)
