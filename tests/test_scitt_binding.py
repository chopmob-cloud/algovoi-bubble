"""Can-fail tests for the SCITT binding (prep lane).

Every test here must be able to fail: the RFC 9162 s2.1.5 worked example
pins the Merkle machinery against the specification itself, and every
refusal path (tampered signature, stale proof, misbound index, dropped
statement) has an explicit negative case.
"""
import hashlib
import unittest

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import scitt_binding as sb
from era_kdf import MAX_ERA

# --- fixtures -------------------------------------------------------------

def _keypair():
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def _entries(n, prefix=b"d"):
    return [prefix + str(i).encode() for i in range(n)]


def _leaf(entry):
    return hashlib.sha256(b"\x00" + entry).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _statement(**over):
    base = dict(iss="bubble-lab", era=3, ts=1764800000, suite_id="bubble-suite-1")
    base.update(over)
    return base


def _destroy_stmt():
    return sb.make_statement("destroy", **_statement(), canary_ok=True, store_gone=True)


def _receipt_wire(ts_priv, proofs):
    """Build a faithful RFC 9942 receipt: outer Sign1 carrying header 394
    with bstr .cbor inner Receipt objects (vds=1, vdp {-1: [proofs]})."""
    inner_prot = cbor2.dumps({1: -8, 395: 1})
    inner_unprot = {396: {-1: [cbor2.dumps(p) for p in proofs]}}
    inner_sig = ts_priv.sign(sb._sig_structure(inner_prot, None))
    inner = cbor2.dumps(cbor2.CBORTag(18, [inner_prot, inner_unprot, None, inner_sig]))
    outer_prot = cbor2.dumps({1: -8})
    outer_unprot = {394: [inner]}
    outer_sig = ts_priv.sign(sb._sig_structure(outer_prot, None))
    return cbor2.dumps(cbor2.CBORTag(18, [outer_prot, outer_unprot, None, outer_sig]))


def _merkle_receipt_wire(ts_priv, *, alg, tree_size, leaf_index, path, root):
    """Build a merkle-tree-proofs receipt (the shape the reference TS scittles
    issues): a single Sign1 with VDS (395) in the protected header, the proof
    (396/-1) in the unprotected header, and the Merkle root as the detached
    payload authenticated by the signature."""
    prot = cbor2.dumps({1: alg, 395: 1})
    uhdr = {396: {-1: [cbor2.dumps([tree_size, leaf_index, path])]}}
    if alg == -8:
        sig = ts_priv.sign(sb._sig_structure(prot, root))
    else:
        der = ts_priv.sign(sb._sig_structure(prot, root), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return cbor2.dumps(cbor2.CBORTag(18, [prot, uhdr, None, sig]))


# --- RFC 9162 s2.1.5 worked example (structural KAT) ----------------------

class MthKnownAnswer(unittest.TestCase):
    def setUp(self):
        self.d = _entries(7)
        a, b, c, dd = (_leaf(x) for x in self.d[:4])
        e, f = (_leaf(x) for x in self.d[4:6])
        j = _leaf(self.d[6])
        self.b, self.c, self.dd = b, c, dd
        self.f, self.j = f, j
        g = _node(a, b)
        h = _node(c, dd)
        i = _node(e, f)
        k = _node(g, h)
        l = _node(i, j)
        self.root = _node(k, l)

    def test_proof_shapes_match_rfc_figure(self):
        # RFC 9162 s2.1.5: proof for d0 is [b, h, l]; d3 [c, g, l];
        # d4 [f, j, k]; d6 [i, k].
        self.assertEqual(sb.inclusion_proof(0, self.d), [self.b, self._h(), self._l()])
        self.assertEqual(sb.inclusion_proof(3, self.d), [self.c, self._g(), self._l()])
        self.assertEqual(sb.inclusion_proof(4, self.d), [self.f, self.j, self._k()])
        self.assertEqual(sb.inclusion_proof(6, self.d), [self._i(), self._k()])

    def _g(self):
        return _node(_leaf(self.d[0]), self.b)

    def _h(self):
        return _node(self.c, self.dd)

    def _i(self):
        return _node(_leaf(self.d[4]), self.f)

    def _k(self):
        return _node(self._g(), self._h())

    def _l(self):
        return _node(self._i(), self.j)

    def test_generated_proofs_verify_against_pinned_root(self):
        for m in range(7):
            proof = sb.inclusion_proof(m, self.d)
            self.assertTrue(
                sb.verify_inclusion(_leaf(self.d[m]), m, 7, proof, self.root),
                f"leaf {m} failed inclusion verification")

    def test_tampered_proofs_fail(self):
        leaf = _leaf(self.d[0])
        proof = sb.inclusion_proof(0, self.d)
        self.assertFalse(sb.verify_inclusion(leaf, 0, 7, proof, hashlib.sha256(b"x").digest()))
        self.assertFalse(sb.verify_inclusion(leaf, 0, 7, proof[:2], self.root))
        self.assertFalse(sb.verify_inclusion(_leaf(self.d[1]), 0, 7, proof, self.root))
        self.assertFalse(sb.verify_inclusion(leaf, 7, 7, proof, self.root))

    def test_empty_tree_root_is_hash_of_empty(self):
        self.assertEqual(sb.mth([]), hashlib.sha256().digest())

    def test_roundtrip_property_holds_for_all_tree_sizes(self):
        # Genuine can-fail property: for n = 1..16, every generated
        # inclusion proof must verify against the MTH root. A wrong split
        # point (e.g. at power-of-two sizes) breaks the round trip.
        for n in range(1, 17):
            entries = _entries(n, prefix=b"x")
            root = sb.mth(entries)
            for m in range(n):
                proof = sb.inclusion_proof(m, entries)
                self.assertTrue(
                    sb.verify_inclusion(_leaf(entries[m]), m, n, proof, root),
                    f"n={n} leaf {m} failed round trip")


# --- statement schema (fail-closed) ---------------------------------------

class StatementSchema(unittest.TestCase):
    def test_all_five_kinds_build(self):
        digest = "0" * 64
        sb.make_statement("destroy", **_statement(), canary_ok=True, store_gone=True)
        sb.make_statement("verdict", **_statement(), verdict="EXECUTE", reasons=["r"],
                          signal_count=3, distinct_key_count=3, quorum_min=2)
        sb.make_statement("disclosure", **_statement(), break_kind="partial",
                          exposed_eras=[1, 2], chain_head=digest)
        sb.make_statement("checkpoint", **_statement(), era_head_digest=digest, chain_len=4)
        sb.make_statement("merge", **_statement(), lineage_digest=digest,
                          index_digest=digest, clash_resolution="era-majority")

    def test_unknown_kind_rejected(self):
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("teleport", **_statement())

    def test_missing_required_field_rejected(self):
        for kind, fields in {
            "destroy": dict(canary_ok=True),
            "verdict": dict(verdict="EXECUTE"),
            "disclosure": dict(break_kind="partial"),
            "checkpoint": dict(era_head_digest="0" * 64),
            "merge": dict(lineage_digest="0" * 64),
        }.items():
            with self.assertRaises(sb.ScittSchemaError):
                sb.make_statement(kind, **_statement(), **fields)

    def test_unknown_field_rejected(self):
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("destroy", **_statement(), canary_ok=True,
                              store_gone=True, habbit="typo")

    def test_era_bounds_enforced(self):
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("destroy", **_statement(era=MAX_ERA + 1),
                              canary_ok=True, store_gone=True)
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("destroy", **_statement(era=-1),
                              canary_ok=True, store_gone=True)

    def test_habitat_must_be_digest(self):
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("destroy", **_statement(), canary_ok=True,
                              store_gone=True, habitat="not-a-digest")
        stmt = sb.make_statement("destroy", **_statement(), canary_ok=True,
                                 store_gone=True, habitat="ab" * 32)
        self.assertEqual(stmt["habitat"], "ab" * 32)

    def test_verdict_vocabulary_enforced(self):
        for bad in ("MAYBE", "execute", ""):
            with self.assertRaises(sb.ScittSchemaError):
                sb.make_statement("verdict", **_statement(), verdict=bad, reasons=[],
                                  signal_count=1, distinct_key_count=1, quorum_min=1)

    def test_exposed_eras_bounds_enforced(self):
        with self.assertRaises(sb.ScittSchemaError):
            sb.make_statement("disclosure", **_statement(), break_kind="partial",
                              exposed_eras=[MAX_ERA + 1], chain_head="0" * 64)


# --- signing / verification ------------------------------------------------

class Signing(unittest.TestCase):
    def test_roundtrip(self):
        priv, pub = _keypair()
        wire = sb.sign_statement(priv, _destroy_stmt())
        self.assertEqual(sb.verify_statement(wire, pub)["canary_ok"], True)

    def test_wrong_key_fails(self):
        priv, _ = _keypair()
        _, other = _keypair()
        wire = sb.sign_statement(priv, _destroy_stmt())
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_statement(wire, other)

    def test_tampered_payload_fails(self):
        priv, pub = _keypair()
        wire = sb.sign_statement(priv, _destroy_stmt())
        obj = cbor2.loads(wire)
        stmt = cbor2.loads(obj.value[2])
        stmt["canary_ok"] = False  # flip the erasure claim
        # cbor2 6.x: CBORTag.value is a read-only tuple — rebuild the tag.
        tampered = cbor2.dumps(cbor2.CBORTag(18, [obj.value[0], obj.value[1],
                                                  cbor2.dumps(stmt), obj.value[3]]))
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_statement(tampered, pub)

    def test_key_id_carried(self):
        priv, pub = _keypair()
        wire = sb.sign_statement(priv, _destroy_stmt(), key_id="issuer-1")
        obj = cbor2.loads(wire)
        self.assertEqual(obj.value[1][sb.HDR_KID], b"issuer-1")
        sb.verify_statement(wire, pub)

    def test_non_cose_wire_rejected(self):
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_statement(b"not cbor", Ed25519PrivateKey.generate().public_key())


# --- receipt verification --------------------------------------------------

class ReceiptVerification(unittest.TestCase):
    def setUp(self):
        self.ts_priv, self.ts_pub = _keypair()
        self.entries = _entries(3)
        self.root = sb.mth(self.entries)
        self.leaf = _leaf(self.entries[1])
        self.proof = sb.inclusion_proof(1, self.entries)
        self.wire = _receipt_wire(self.ts_priv, [(3, 1, self.proof)])

    def test_valid_receipt_verifies(self):
        self.assertTrue(sb.verify_receipt(self.wire, self.ts_pub, self.leaf, 1, (3, self.root)))

    def test_wrong_root_refused(self):
        self.assertFalse(sb.verify_receipt(self.wire, self.ts_pub, self.leaf, 1,
                                           (3, hashlib.sha256(b"wrong").digest())))

    def test_stale_tree_size_refused(self):
        self.assertFalse(sb.verify_receipt(self.wire, self.ts_pub, self.leaf, 1,
                                           (4, self.root)))

    def test_misbound_leaf_index_refused(self):
        # Carried proof is for leaf 1; client expected leaf 0.
        self.assertFalse(sb.verify_receipt(self.wire, self.ts_pub, _leaf(self.entries[0]),
                                           0, (3, self.root)))

    def test_wrong_ts_key_refused(self):
        _, other = _keypair()
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(self.wire, other, self.leaf, 1, (3, self.root))

    def test_forged_receipt_signature_refused(self):
        forged = _receipt_wire(Ed25519PrivateKey.generate(), [(3, 1, self.proof)])
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(forged, self.ts_pub, self.leaf, 1, (3, self.root))

    def test_receipt_without_proofs_rejected(self):
        inner_prot = cbor2.dumps({1: -8, 395: 1})
        inner_unprot = {396: {-1: []}}
        inner_sig = self.ts_priv.sign(sb._sig_structure(inner_prot, None))
        inner = cbor2.dumps(cbor2.CBORTag(18, [inner_prot, inner_unprot, None, inner_sig]))
        outer_prot = cbor2.dumps({1: -8})
        outer_sig = self.ts_priv.sign(sb._sig_structure(outer_prot, None))
        wire = cbor2.dumps(cbor2.CBORTag(18, [outer_prot, {394: [inner]}, None, outer_sig]))
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(wire, self.ts_pub, self.leaf, 1, (3, self.root))

    def test_tampered_path_inside_proof_fails(self):
        bad_proof = list(self.proof)
        bad_proof[0] = hashlib.sha256(b"tamper").digest()
        wire = _receipt_wire(self.ts_priv, [(3, 1, bad_proof)])
        self.assertFalse(sb.verify_receipt(wire, self.ts_pub, self.leaf, 1, (3, self.root)))


# --- transport --------------------------------------------------------------

class Transport(unittest.TestCase):
    class _Working:
        def __init__(self):
            self.seen = []

        def submit(self, wire):
            self.seen.append(wire)
            return b"receipt-bytes"

    class _Down:
        def submit(self, wire):
            raise sb.TransportUnavailable("ts unreachable")

    def test_working_transport_returns_receipt(self):
        priv, _ = _keypair()
        inner = self._Working()
        result = sb.register(priv, _destroy_stmt(), "k1", inner)
        self.assertEqual(result, b"receipt-bytes")
        self.assertEqual(len(inner.seen), 1)

    def test_unavailable_transport_queues_without_blocking(self):
        priv, _ = _keypair()
        qt = sb.QueuedTransport(inner=self._Down())
        self.assertIsNone(sb.register(priv, _destroy_stmt(), "k1", qt))
        self.assertEqual(len(qt.queue), 1)

    def test_queue_full_raises_instead_of_dropping(self):
        priv, _ = _keypair()
        qt = sb.QueuedTransport(inner=self._Down(), limit=2)
        sb.register(priv, _destroy_stmt(), "k1", qt)
        sb.register(priv, _destroy_stmt(), "k1", qt)
        with self.assertRaises(sb.QueueFull):
            sb.register(priv, _destroy_stmt(), "k1", qt)

    def test_flush_delivers_queued_statements(self):
        priv, _ = _keypair()
        inner = self._Working()
        qt = sb.QueuedTransport(inner=self._Down())
        sb.register(priv, _destroy_stmt(), "k1", qt)
        sb.register(priv, _destroy_stmt(), "k1", qt)
        qt._inner = inner  # TS comes back
        self.assertEqual(qt.flush(), 2)
        self.assertEqual(qt.queue, [])
        self.assertEqual(len(inner.seen), 2)

    def test_flush_rerqueues_on_outage(self):
        priv, _ = _keypair()
        qt = sb.QueuedTransport(inner=self._Down())
        sb.register(priv, _destroy_stmt(), "k1", qt)
        self.assertEqual(qt.flush(), 0)
        self.assertEqual(len(qt.queue), 1)


# --- statement-to-ledger binding -------------------------------------------

class StatementBinding(unittest.TestCase):
    def test_statement_payload_binds_into_mmr(self):
        priv, _ = _keypair()
        wires = [sb.sign_statement(priv, _destroy_stmt()) for _ in range(3)]
        payloads = [sb.payload_bytes(w) for w in wires]
        root = sb.mth(payloads)
        proof = sb.inclusion_proof(1, payloads)
        self.assertTrue(sb.verify_inclusion(sb.leaf_hash(payloads[1]), 1, 3, proof, root))
        # A genuinely different statement does not verify under this leaf's
        # proof (two identical statements would hash identically).
        other_stmt = sb.make_statement("destroy", **_statement(ts=1764800001),
                                       canary_ok=True, store_gone=True)
        other = sb.payload_bytes(sb.sign_statement(priv, other_stmt))
        self.assertFalse(sb.verify_inclusion(sb.leaf_hash(other), 1, 3, proof, root))

    def test_payload_bytes_rejects_non_cose(self):
        with self.assertRaises(sb.ScittVerificationError):
            sb.payload_bytes(b"\xff" * 8)


class MerkleReceiptVerification(unittest.TestCase):
    """The merkle-tree-proofs receipt shape (draft-ietf-cose-merkle-tree-proofs,
    as issued by the reference TS scittles): single Sign1, VDS in protected,
    proof in unprotected, detached root. ES256 and Ed25519."""

    def setUp(self):
        self.entries = _entries(3)
        self.root = sb.mth(self.entries)
        self.leaf = _leaf(self.entries[1])
        self.proof = sb.inclusion_proof(1, self.entries)
        self.ed_priv, self.ed_pub = _keypair()
        self.ec_priv = ec.generate_private_key(ec.SECP256R1())
        self.ec_pub = self.ec_priv.public_key()

    def _wire_ed(self, **over):
        kw = dict(alg=-8, tree_size=3, leaf_index=1, path=self.proof, root=self.root)
        kw.update(over)
        return _merkle_receipt_wire(self.ed_priv, **kw)

    def _wire_ec(self, **over):
        kw = dict(alg=-7, tree_size=3, leaf_index=1, path=self.proof, root=self.root)
        kw.update(over)
        return _merkle_receipt_wire(self.ec_priv, **kw)

    def test_es256_receipt_verifies(self):
        self.assertTrue(sb.verify_receipt(self._wire_ec(), self.ec_pub,
                                          self.leaf, 1, (3, self.root)))

    def test_ed25519_receipt_verifies(self):
        self.assertTrue(sb.verify_receipt(self._wire_ed(), self.ed_pub,
                                          self.leaf, 1, (3, self.root)))

    def test_es256_key_from_coords_verifies(self):
        nums = self.ec_pub.public_numbers()
        pub = sb.p256_public_key(nums.x, nums.y)
        self.assertTrue(sb.verify_receipt(self._wire_ec(), pub,
                                          self.leaf, 1, (3, self.root)))

    def test_wrong_key_refused(self):
        _, other = _keypair()
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(self._wire_ec(), other, self.leaf, 1, (3, self.root))

    def test_tampered_proof_breaks_signature(self):
        bad = list(self.proof)
        bad[0] = hashlib.sha256(b"tamper").digest()
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(self._wire_ec(path=bad), self.ec_pub,
                              self.leaf, 1, (3, self.root))

    def test_stale_tree_size_refused(self):
        self.assertFalse(sb.verify_receipt(self._wire_ec(), self.ec_pub,
                                           self.leaf, 1, (4, self.root)))

    def test_misbound_leaf_index_refused(self):
        self.assertFalse(sb.verify_receipt(self._wire_ec(), self.ec_pub,
                                           _leaf(self.entries[0]), 0, (3, self.root)))

    def test_unknown_shape_refused(self):
        prot = cbor2.dumps({1: -8})
        sig = self.ed_priv.sign(sb._sig_structure(prot, None))
        wire = cbor2.dumps(cbor2.CBORTag(18, [prot, {}, None, sig]))
        with self.assertRaises(sb.ScittVerificationError):
            sb.verify_receipt(wire, self.ed_pub, self.leaf, 1, (3, self.root))

    def test_single_leaf_empty_path_verifies(self):
        # A one-entry tree has an empty inclusion proof (RFC 9162 s2.1.3.1:
        # PATH(0, D[1]) = []); the root is the leaf itself.
        root = sb.mth([self.entries[0]])
        leaf = sb.leaf_hash(self.entries[0])
        wire = _merkle_receipt_wire(self.ec_priv, alg=-7, tree_size=1, leaf_index=0,
                                    path=[], root=root)
        self.assertTrue(sb.verify_receipt(wire, self.ec_pub, leaf, 0, (1, root)))


if __name__ == "__main__":
    unittest.main()