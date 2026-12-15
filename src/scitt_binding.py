# SPDX-License-Identifier: Apache-2.0
"""SCITT interop binding for Bubble — prep lane (offline-first).

Grounding (verified against IETF text, 2026-12-08):
- RFC 9943: SCITT architecture — a single issuer signs a statement, a
  Transparency Service (TS) checks a registration policy, records it on
  a linear irrevocable ledger, and issues a receipt.
- RFC 9942: COSE receipts. A receipt is a COSE_Sign1 (#6.18) whose
  unprotected header carries parameter 394 ("receipts"): signed VDS
  proofs (395 = vds, 396 = vdp). Verifiers MUST recompute roots from
  the proof (RFC 9942 s4.4) — carried identifiers are never trusted.
- RFC 9162 s2.1: MTH definition (s2.1.1), inclusion-proof generation
  (s2.1.3.1) and verification (s2.1.3.2) — implemented here verbatim,
  pinned by the s2.1.5 worked example in tests/test_scitt_binding.py.
- RFC 9052: COSE_Sign1 structure; Ed25519 is alg -8 with raw 64-byte
  signatures over Sig_structure ["Signature1", body_protected,
  external_aad (empty), suffix (payload; empty when payload is nil)].

Design boundary (docs/BUBBLE-SCITT-INTEROP.md):
- The ledger records claims ABOUT erasure, never eras, keys or sealed
  data.
- TS unavailability must never change a shred verdict: registration is
  async attestation; the local quorum stays authoritative. Mirrors the
  standing rule that judging stays off the request path.
- No network in this module. Transports are injected; the live SCRAPI
  adapter (``ScrapiTransport``) is provided, and the operator selects the
  TS endpoint, auth and HTTP implementation.

Wire-format caveat: statements are signed over the exact protected-header
bytes embedded in the object. Canonical-CBOR interop with third-party TS
implementations must be validated against a reference implementation
before any live registration (open question for the SCITT ecosystem).
"""
import hashlib
import time
from urllib.parse import urlsplit

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,  # noqa: F401  (re-exported for callers/tests)
    Ed25519PublicKey,  # noqa: F401
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from era_kdf import MAX_ERA

ALG_ED25519 = -8
ALG_ES256 = -7
COSE_SIGN1_TAG = 18
HDR_ALG = 1
HDR_KID = 4
HDR_RECEIPTS = 394
HDR_VDS = 395
HDR_VDP = 396
VDS_RFC9162_SHA256 = 1
VDS_MMR = 3
VDP_INCLUSION = -1

KINDS = ("destroy", "verdict", "disclosure", "checkpoint", "merge", "bind")

_COMMON = ("iss", "era", "ts", "suite_id")
_REQUIRED = {
    "destroy": ("canary_ok", "store_gone"),
    "verdict": ("verdict", "reasons", "signal_count", "distinct_key_count",
                "quorum_min"),
    "disclosure": ("break_kind", "exposed_eras", "chain_head"),
    "checkpoint": ("era_head_digest", "chain_len"),
    "merge": ("lineage_digest", "index_digest", "clash_resolution"),
    # A keystone binding: a commerce decision bound to a durable write. See
    # docs/BUBBLE-SCITT-BIND-PROFILE.md records the payload fields; the
    # statement itself is SCITT as published (RFC 9943 / RFC 9942).
    "bind": ("decision_ref", "execution_ref", "binding_ref", "action_type", "outcome"),
}
_DIGEST_FIELDS = {
    "disclosure": ("chain_head",),
    "checkpoint": ("era_head_digest",),
    "merge": ("lineage_digest", "index_digest"),
    "bind": ("decision_ref", "execution_ref", "binding_ref"),
}
_VERDICTS = ("EXECUTE", "REFUSE", "LEDGER_FAIL")
# The keystone execution outcomes a bind statement may carry.
_BIND_OUTCOMES = ("COMMITTED", "SKIPPED", "FAILED", "REVERSED")


class ScittError(Exception):
    """Base class for SCITT binding errors."""


class ScittSchemaError(ScittError):
    """A statement failed fail-closed schema validation."""


class ScittVerificationError(ScittError):
    """A signature or proof did not verify, or structure was malformed."""


class TransportUnavailable(ScittError):
    """Raised by a transport when the TS cannot be reached."""


class QueueFull(ScittError):
    """Raised instead of silently dropping statements when the queue is
    at its limit. Fail loud, never drop: an erasure attestation that
    vanishes quietly is worse than one that is late."""


def _is_digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _require_bool(value, field):
    if type(value) is not bool:
        raise ScittSchemaError(f"{field} must be a bool, got {type(value).__name__}")


def _require_int(value, field, minimum=0):
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ScittSchemaError(f"{field} must be an int >= {minimum}")


def _require_text(value, field):
    if not isinstance(value, str) or not value:
        raise ScittSchemaError(f"{field} must be a non-empty string")


def make_statement(kind, *, iss, era, ts, suite_id, habitat=None, **extra):
    """Build and validate a statement payload (fail-closed).

    Every field is validated here so that a malformed statement can never
    reach a signature. Unknown kwargs are rejected: a typo'd optional
    field must fail loudly, not vanish.
    """
    if kind not in KINDS:
        raise ScittSchemaError(f"unknown statement kind {kind!r}; expected one of {KINDS}")
    known = set(_REQUIRED[kind]) | {"habitat"}
    unexpected = set(extra) - known
    if unexpected:
        raise ScittSchemaError(f"unexpected fields for {kind!r}: {sorted(unexpected)}")
    _require_text(iss, "iss")
    _require_int(era, "era")
    if era > MAX_ERA:
        raise ScittSchemaError(f"era {era} exceeds MAX_ERA {MAX_ERA}")
    _require_int(ts, "ts")
    _require_text(suite_id, "suite_id")
    stmt = {"typ": f"urn:bubble:stmt:{kind}", "iss": iss, "era": era,
            "ts": ts, "suite_id": suite_id}
    if habitat is not None:
        if not _is_digest(habitat):
            raise ScittSchemaError("habitat must be a 64-char lowercase sha256 hex digest")
        stmt["habitat"] = habitat
    for field in _REQUIRED[kind]:
        if field not in extra:
            raise ScittSchemaError(f"statement {kind!r} missing required field {field!r}")
    if kind == "destroy":
        _require_bool(extra["canary_ok"], "canary_ok")
        _require_bool(extra["store_gone"], "store_gone")
    elif kind == "verdict":
        if extra["verdict"] not in _VERDICTS:
            raise ScittSchemaError(f"verdict must be one of {_VERDICTS}")
        reasons = extra["reasons"]
        if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
            raise ScittSchemaError("reasons must be a list of strings")
        for field in ("signal_count", "distinct_key_count", "quorum_min"):
            _require_int(extra[field], field)
    elif kind == "disclosure":
        _require_text(extra["break_kind"], "break_kind")
        eras = extra["exposed_eras"]
        if not isinstance(eras, list) or not all(
                isinstance(e, int) and not isinstance(e, bool)
                and 0 <= e <= MAX_ERA for e in eras):
            raise ScittSchemaError("exposed_eras must be a list of era ints within MAX_ERA")
        if not _is_digest(extra["chain_head"]):
            raise ScittSchemaError("chain_head must be a 64-char lowercase sha256 hex digest")
    elif kind == "checkpoint":
        if not _is_digest(extra["era_head_digest"]):
            raise ScittSchemaError("era_head_digest must be a 64-char lowercase sha256 hex digest")
        _require_int(extra["chain_len"], "chain_len")
    elif kind == "merge":
        for field in ("lineage_digest", "index_digest"):
            if not _is_digest(extra[field]):
                raise ScittSchemaError(f"{field} must be a 64-char lowercase sha256 hex digest")
        _require_text(extra["clash_resolution"], "clash_resolution")
    elif kind == "bind":
        for field in ("decision_ref", "execution_ref", "binding_ref"):
            if not _is_digest(extra[field]):
                raise ScittSchemaError(
                    f"{field} must be a 64-char lowercase sha256 hex digest "
                    "(strip the 'sha256:' prefix before building the statement)")
        _require_text(extra["action_type"], "action_type")
        if extra["outcome"] not in _BIND_OUTCOMES:
            raise ScittSchemaError(f"outcome must be one of {_BIND_OUTCOMES}")
    stmt.update({k: extra[k] for k in _REQUIRED[kind]})
    return stmt


def _protected_header():
    return cbor2.dumps({HDR_ALG: ALG_ED25519})


def _sig_structure(body_protected, payload):
    # RFC 9052 Sig_structure for COSE_Sign1: context "Signature1",
    # body_protected, external_aad (empty), suffix (payload; empty when
    # the payload is nil).
    suffix = b"" if payload is None else payload
    return cbor2.dumps(["Signature1", body_protected, b"", suffix])


def sign_statement(priv, stmt, key_id=None):
    """Sign a validated statement; returns COSE_Sign1 wire bytes."""
    if not isinstance(stmt, dict):
        raise ScittSchemaError("statement must be a dict")
    payload = cbor2.dumps(stmt)
    protected = _protected_header()
    signature = priv.sign(_sig_structure(protected, payload))
    unprotected = {HDR_KID: key_id.encode()} if key_id else {}
    return cbor2.dumps(cbor2.CBORTag(COSE_SIGN1_TAG,
                                     [protected, unprotected, payload, signature]))


def _loads_cbor(wire, what):
    try:
        return cbor2.loads(wire)
    except Exception as exc:  # any decode failure = malformed wire; fail closed
        raise ScittVerificationError(f"{what}: malformed CBOR ({exc})") from None


def payload_bytes(wire):
    """The exact signed payload bytes of a COSE_Sign1 wire object."""
    obj = _loads_cbor(wire, "payload_bytes")
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != COSE_SIGN1_TAG:
        raise ScittVerificationError("not a COSE_Sign1 (#6.18)")
    payload = obj.value[2]
    if not isinstance(payload, bytes):
        raise ScittVerificationError("COSE_Sign1 payload is not a bstr")
    return payload


def verify_statement(wire, pub):
    """Verify a COSE_Sign1 statement; returns the decoded payload dict.

    Raises ScittVerificationError on any structural or signature failure.
    The embedded protected-header bytes are used as-is (never re-serialised)
    so verification binds exactly what was signed.
    """
    obj = _loads_cbor(wire, "verify_statement")
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != COSE_SIGN1_TAG:
        raise ScittVerificationError("not a COSE_Sign1 (#6.18)")
    protected, unprotected, payload, signature = obj.value
    if not isinstance(protected, bytes) or not isinstance(signature, bytes):
        raise ScittVerificationError("malformed COSE_Sign1 header or signature")
    hdr = _loads_cbor(protected, "verify_statement")
    if not hasattr(hdr, "get") or hdr.get(HDR_ALG) != ALG_ED25519:
        raise ScittVerificationError("algorithm is not Ed25519 (-8); refusing")
    try:
        pub.verify(signature, _sig_structure(protected, payload))
    except InvalidSignature:
        raise ScittVerificationError("signature does not verify") from None
    if not isinstance(payload, bytes):
        raise ScittVerificationError("COSE_Sign1 payload is not a bstr")
    return cbor2.loads(payload)


# --- RFC 9162 s2.1 Merkle machinery (verbatim algorithms) ---------------

def leaf_hash(entry):
    """RFC 9162 s2.1.1: leaf = HASH(0x00 || entry)."""
    return hashlib.sha256(b"\x00" + entry).digest()


def _largest_power_of_two_below(n):
    # k with k < n <= 2k (RFC 9162 s2.1.1); n >= 2.
    return 1 << ((n - 1).bit_length() - 1)


def _mth_leaves(nodes):
    if len(nodes) == 1:
        return nodes[0]
    k = _largest_power_of_two_below(len(nodes))
    left = _mth_leaves(nodes[:k])
    right = _mth_leaves(nodes[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def mth(entries):
    """MTH(D_n) per RFC 9162 s2.1.1. entries: list of entry byte strings."""
    if not entries:
        return hashlib.sha256().digest()
    return _mth_leaves([leaf_hash(e) for e in entries])


def inclusion_proof(m, entries):
    """PATH(m, D_n) per RFC 9162 s2.1.3.1; returns the missing-node list."""
    nodes = [leaf_hash(e) for e in entries]
    if m < 0 or m >= len(nodes):
        raise ScittSchemaError(f"leaf index {m} outside tree of {len(nodes)} leaves")

    def path(idx, ns):
        n = len(ns)
        if n == 1:
            return []
        k = _largest_power_of_two_below(n)
        if idx < k:
            return path(idx, ns[:k]) + [_mth_leaves(ns[k:])]
        return path(idx - k, ns[k:]) + [_mth_leaves(ns[:k])]

    return path(m, nodes)


def _recompute_root(leaf_h, leaf_index, tree_size, path):
    """Recompute the RFC 9162 root from a leaf and its path. Returns the root
    bytes, or None when the path is malformed for the given index/size."""
    if leaf_index >= tree_size:
        return None
    fn, sn = leaf_index, tree_size - 1
    r = leaf_h
    for p in path:
        if sn == 0:
            return None
        if (fn & 1) or fn == sn:
            r = hashlib.sha256(b"\x01" + p + r).digest()
            if not (fn & 1):
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            r = hashlib.sha256(b"\x01" + r + p).digest()
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_inclusion(leaf_h, leaf_index, tree_size, path, root_hash):
    """RFC 9162 s2.1.3.2 verification, verbatim. Returns bool."""
    r = _recompute_root(leaf_h, leaf_index, tree_size, path)
    return r is not None and r == root_hash


# --- Receipt verification (RFC 9942) ------------------------------------

def _check_cose_sign1(obj, what):
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != COSE_SIGN1_TAG:
        raise ScittVerificationError(f"{what} is not a COSE_Sign1 (#6.18)")
    protected, unprotected, payload, signature = obj.value
    if not isinstance(protected, bytes) or not isinstance(signature, bytes):
        raise ScittVerificationError(f"malformed {what}")
    hdr = _loads_cbor(protected, what)
    if not hasattr(hdr, "get") or hdr.get(HDR_ALG) != ALG_ED25519:
        raise ScittVerificationError(f"{what} algorithm is not Ed25519 (-8); refusing")
    return protected, unprotected, payload, signature


def _parse_sign1(obj, what):
    """Parse a COSE_Sign1 without enforcing an algorithm (a receipt may be
    Ed25519 or ES256)."""
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != COSE_SIGN1_TAG:
        raise ScittVerificationError(f"{what} is not a COSE_Sign1 (#6.18)")
    protected, unprotected, payload, signature = obj.value
    if not isinstance(protected, bytes) or not isinstance(signature, bytes):
        raise ScittVerificationError(f"malformed {what}")
    hdr = _loads_cbor(protected, what)
    if not hasattr(hdr, "get"):
        raise ScittVerificationError(f"{what} protected header is not a map")
    return protected, hdr, unprotected, payload, signature


def _verify_sig_alg(ts_pub, alg, signature, protected, payload, what):
    """Verify a signature over Sig_structure for Ed25519 (-8) or ES256 (-7)."""
    data = _sig_structure(protected, payload)
    if alg == ALG_ED25519:
        try:
            ts_pub.verify(signature, data)
        except InvalidSignature:
            raise ScittVerificationError(f"{what} signature does not verify") from None
        except Exception:
            raise ScittVerificationError(
                f"{what} algorithm is Ed25519 but the TS key does not match") from None
    elif alg == ALG_ES256:
        if not isinstance(ts_pub, ec.EllipticCurvePublicKey):
            raise ScittVerificationError(
                f"{what} algorithm is ES256 but the TS key is not a P-256 EC key")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ScittVerificationError("ES256 signature must be 64 bytes (raw r||s)")
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        try:
            ts_pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise ScittVerificationError(f"{what} signature does not verify") from None
    else:
        raise ScittVerificationError(f"{what} uses unsupported algorithm {alg}")


def p256_public_key(x, y):
    """Build a P-256 (ES256) public key from raw 32-byte coordinates, e.g. the
    ``x``/``y`` members of a TS's published JWK. Use as ``ts_pub`` in
    ``verify_receipt`` for an ES256 TS."""
    xb = x.to_bytes(32, "big") if isinstance(x, int) else x
    yb = y.to_bytes(32, "big") if isinstance(y, int) else y
    if not (isinstance(xb, bytes) and len(xb) == 32
            and isinstance(yb, bytes) and len(yb) == 32):
        raise ScittVerificationError("P-256 coordinates must be 32 bytes each")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + xb + yb)


def _verify_sig(pub, signature, protected, payload, what):
    try:
        pub.verify(signature, _sig_structure(protected, payload))
    except InvalidSignature:
        raise ScittVerificationError(f"{what} signature does not verify") from None


def _inclusion_proofs(inner, ts_pub):
    """Extract and signature-check one inner Receipt (#6.18)."""
    protected, unprotected, payload, signature = _check_cose_sign1(inner, "inner receipt")
    hdr = cbor2.loads(protected)
    if hdr.get(HDR_VDS) != VDS_RFC9162_SHA256:
        raise ScittVerificationError("receipt VDS is not RFC9162_SHA256 (395: 1)")
    _verify_sig(ts_pub, signature, protected, payload, "inner receipt")
    vdp = unprotected.get(HDR_VDP) if hasattr(unprotected, "get") else None
    if not hasattr(vdp, "get"):
        raise ScittVerificationError("inner receipt has no VDP map (header 396)")
    proofs = vdp.get(VDP_INCLUSION)
    if not isinstance(proofs, (list, tuple)) or not proofs:
        raise ScittVerificationError("inner receipt has no inclusion proofs (vdp -1)")
    out = []
    for p in proofs:
        if not isinstance(p, bytes):
            raise ScittVerificationError("inclusion proof must be bstr .cbor content")
        content = _loads_cbor(p, "inclusion proof")
        if not isinstance(content, (list, tuple)) or len(content) != 3:
            raise ScittVerificationError("malformed inclusion-proof content")
        tree_size, leaf_index, path = content
        if (isinstance(tree_size, bool) or not isinstance(tree_size, int)
                or isinstance(leaf_index, bool) or not isinstance(leaf_index, int)
                or not isinstance(path, (list, tuple))
                or not all(isinstance(h, bytes) for h in path)):
            raise ScittVerificationError("malformed inclusion-proof fields")
        out.append((tree_size, leaf_index, path))
    return out


# --- MMR receipt (draft-ietf-scitt-receipts-mmr-profile-01) --------------

def _mmr_ih(i):
    """Height of leaf i in the MMR (from the reference client verbatim)."""
    pos = i + 1
    while pos != (1 << pos.bit_length()) - 1:
        pos = pos - (1 << (pos.bit_length() - 1)) + 1
    return pos.bit_length() - 1


def _mmr_hp(pos, a, b):
    """Position-aware MMR node hash: sha256(pos || a || b)."""
    return hashlib.sha256(pos.to_bytes(8, "big") + a + b).digest()


def _mmr_included_root(i, node, path):
    """Walk an MMR inclusion path to the peak (from the reference client verbatim)."""
    g = _mmr_ih(i)
    for s in path:
        if _mmr_ih(i + 1) > g:
            i += 1
            node = _mmr_hp(i + 1, s, node)
        else:
            i += 2 << g
            node = _mmr_hp(i + 1, node, s)
        g += 1
    return node


def normalise_entry_digest(wire: bytes) -> bytes:
    """CCF entry-digest: SHA-256 of COSE_Sign1 with the unprotected map replaced
    by an empty map and tag 18 applied.

    Justin Dobson (sebbi.pro, 2026-12-08) confirmed the rule:

        entry_digest = SHA-256( cbor( Tag(18, [protected_bstr, {}, payload, sig]) ) )

    The protected header, payload and signature are taken byte-for-byte as
    submitted. Only the unprotected map is replaced. An untagged statement is
    treated as if it carried tag 18 (the tag is added before hashing).

    Anything that must be covered by the log entry should sit in the protected
    header; the unprotected map is explicitly outside the digest by design.
    """
    obj = cbor2.loads(wire)
    if isinstance(obj, cbor2.CBORTag) and obj.tag == 18:
        prot, _, payload, sig = obj.value
    else:
        prot, _, payload, sig = obj
    return hashlib.sha256(
        cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, sig]))
    ).digest()


def mmr_leaf_hash(index, entry_digest, ts=b""):
    """MMR leaf hash per draft-ietf-scitt-receipts-mmr-profile-01.

    ``H(0x00 || (index+1) || H(ts) || entry_digest)``

    ``entry_digest`` must be the CCF-normalised digest; use
    :func:`normalise_entry_digest` to compute it from the submitted statement
    bytes. For statements submitted with an empty unprotected map (the common
    case) ``normalise_entry_digest(wire)`` equals ``sha256(wire)``.

    ``ts`` is the per-entry timestamp bytes carried in the proof; pass ``b""``
    when the proof entry has only two elements (index + path).
    """
    pos = (index + 1).to_bytes(8, "big")
    return hashlib.sha256(b"\x00" + pos + hashlib.sha256(ts).digest()
                          + entry_digest).digest()


def _mmr_receipt(protected, hdr, unprotected, signature, ts_pub, leaf_h,
                 leaf_index, expected):
    """Verify an MMR receipt (draft-ietf-scitt-receipts-mmr-profile-01).

    Shape: single COSE_Sign1, VDS=3 in protected header, proof (396/-1) in
    unprotected header as CBOR-encoded ``[index, path]`` or
    ``[index, path, ts]``. The detached payload is the MMR peak authenticated
    by the signature: the verifier walks the inclusion path to the peak and
    checks the TS signature over that peak, so a tampered proof, index or ts
    produces a different peak and breaks the signature (fail closed).

    ``expected[0]`` pins the expected log index; a receipt whose carried index
    differs is stale or misbound and refused. ``expected[1]`` is ignored; the
    root is proven by the TS signature.
    """
    exp_index = expected[0]
    if hdr.get(HDR_VDS) != VDS_MMR:
        raise ScittVerificationError("receipt VDS is not MMR (395: 3)")
    alg = hdr.get(HDR_ALG)
    proofs_map = unprotected.get(HDR_VDP) if hasattr(unprotected, "get") else None
    if not hasattr(proofs_map, "get"):
        raise ScittVerificationError("MMR receipt has no VDP map (header 396)")
    proofs = proofs_map.get(VDP_INCLUSION)
    if not isinstance(proofs, (list, tuple)) or not proofs:
        raise ScittVerificationError("MMR receipt has no inclusion proofs (vdp -1)")
    peaks = []
    for p in proofs:
        if not isinstance(p, bytes):
            raise ScittVerificationError(
                "MMR inclusion proof must be bstr .cbor content")
        content = _loads_cbor(p, "MMR inclusion proof")
        if not isinstance(content, (list, tuple)) or len(content) < 2:
            raise ScittVerificationError("malformed MMR inclusion-proof content")
        index = content[0]
        path = content[1]
        if (isinstance(index, bool) or not isinstance(index, int)
                or not isinstance(path, (list, tuple))
                or not all(isinstance(h, bytes) for h in path)):
            raise ScittVerificationError("malformed MMR inclusion-proof fields")
        if index != exp_index:
            return False  # stale or misbound
        peaks.append(_mmr_included_root(index, leaf_h, path))
    if len(set(peaks)) != 1:
        raise ScittVerificationError(
            "MMR receipt proofs recompute to different peaks")
    _verify_sig_alg(ts_pub, alg, signature, protected, peaks[0], "MMR receipt")
    return True


def _rfc9942_receipt(obj, ts_pub, leaf_h, leaf_index, expected):
    """Verify an RFC 9942 receipt: an outer Sign1 signed by the TS carries
    inner receipts (header 394), each with VDS/VDP inclusion proofs. Ed25519."""
    exp_size, exp_root = expected
    protected, unprotected, payload, signature = _check_cose_sign1(obj, "receipt")
    _verify_sig(ts_pub, signature, protected, payload, "receipt")
    receipts = unprotected.get(HDR_RECEIPTS) if hasattr(unprotected, "get") else None
    if not isinstance(receipts, (list, tuple)) or not receipts:
        raise ScittVerificationError("receipt carries no VDS proofs (header 394)")
    for rw in receipts:
        if not isinstance(rw, bytes):
            raise ScittVerificationError("header 394 entries must be bstr .cbor Receipt")
        for tree_size, carried_index, path in _inclusion_proofs(
                _loads_cbor(rw, "receipt entry"), ts_pub):
            if tree_size != exp_size or carried_index != leaf_index:
                return False
            if not verify_inclusion(leaf_h, leaf_index, tree_size, path, exp_root):
                return False
    return True


def _merkle_receipt(protected, hdr, unprotected, signature, ts_pub, leaf_h,
                    leaf_index, expected):
    """Verify a merkle-tree-proofs receipt (draft-ietf-cose-merkle-tree-proofs):
    a single COSE_Sign1 with VDS (395) in the protected header and the proof
    (396/-1) in the unprotected header. The detached payload is the Merkle
    root, authenticated by the signature: the verifier recomputes the root
    from the proof and checks the signature over it, so a tampered proof,
    index or size changes the root and breaks the signature. ``expected``
    pins the tree size; the root is proven by the signature. ES256 or
    Ed25519."""
    exp_size, _ = expected
    if hdr.get(HDR_VDS) != VDS_RFC9162_SHA256:
        raise ScittVerificationError("receipt VDS is not RFC9162_SHA256 (395: 1)")
    alg = hdr.get(HDR_ALG)
    proofs_map = unprotected.get(HDR_VDP) if hasattr(unprotected, "get") else None
    if not hasattr(proofs_map, "get"):
        raise ScittVerificationError("receipt has no VDP map (header 396)")
    proofs = proofs_map.get(VDP_INCLUSION)
    if not isinstance(proofs, (list, tuple)) or not proofs:
        raise ScittVerificationError("receipt has no inclusion proofs (vdp -1)")
    roots = []
    for p in proofs:
        if not isinstance(p, bytes):
            raise ScittVerificationError("inclusion proof must be bstr .cbor content")
        content = _loads_cbor(p, "inclusion proof")
        if not isinstance(content, (list, tuple)) or len(content) != 3:
            raise ScittVerificationError("malformed inclusion-proof content")
        tree_size, carried_index, path = content
        if (isinstance(tree_size, bool) or not isinstance(tree_size, int)
                or isinstance(carried_index, bool) or not isinstance(carried_index, int)
                or not isinstance(path, (list, tuple))
                or not all(isinstance(h, bytes) for h in path)):
            raise ScittVerificationError("malformed inclusion-proof fields")
        if tree_size != exp_size or carried_index != leaf_index:
            return False  # stale or misbound proof
        root = _recompute_root(leaf_h, leaf_index, tree_size, path)
        if root is None:
            return False
        roots.append(root)
    if len(set(roots)) != 1:
        raise ScittVerificationError("receipt inclusion proofs recompute to different roots")
    _verify_sig_alg(ts_pub, alg, signature, protected, roots[0], "receipt")
    return True


def verify_receipt(receipt_wire, ts_pub, leaf_h, leaf_index, expected):
    """Verify a TS receipt against operator-pinned state, in either shape.

    - RFC 9942 (header 394): an outer COSE_Sign1 signed by the TS carries
      inner receipts, each with VDS (395) and VDP (396) inclusion proofs.
      Ed25519. ``expected`` is the pinned ``(tree_size, root_hash)``; a proof
      whose carried size or index differs is stale or misbound and refused,
      and every proof in header 394 must verify (RFC 9942 s4.4: recompute,
      never trust carried identifiers).
    - merkle-tree-proofs (protected 395): a single COSE_Sign1 with VDS (395)
      in the protected header and the proof (396/-1) in the unprotected
      header; the detached payload is the Merkle root, authenticated by the
      signature. ES256 or Ed25519. ``expected[0]`` pins the tree size; the
      root is proven by the signature.

    Returns True only then.
    """
    obj = _loads_cbor(receipt_wire, "receipt")
    protected, hdr, unprotected, _payload, signature = _parse_sign1(obj, "receipt")
    if hasattr(unprotected, "get") and HDR_RECEIPTS in unprotected:
        return _rfc9942_receipt(obj, ts_pub, leaf_h, leaf_index, expected)
    if HDR_VDS in hdr:
        vds = hdr.get(HDR_VDS)
        if vds == VDS_MMR:
            return _mmr_receipt(protected, hdr, unprotected, signature,
                                ts_pub, leaf_h, leaf_index, expected)
        return _merkle_receipt(protected, hdr, unprotected, signature,
                               ts_pub, leaf_h, leaf_index, expected)
    raise ScittVerificationError(
        "receipt shape not recognised (neither header 394 nor protected VDS 395)")


# --- Transport -----------------------------------------------------------

class QueuedTransport:
    """Bounded queue in front of an injected inner transport.

    TS unavailability must never change a shred verdict: when the inner
    transport raises TransportUnavailable the statement is queued — never
    dropped, never blocking the caller. At the limit it raises QueueFull
    instead of silently losing an erasure attestation.
    """

    def __init__(self, inner=None, limit=64):
        if limit < 1:
            raise ValueError("limit must be >= 1")
        self._inner = inner
        self._limit = limit
        self.queue = []

    def submit(self, wire):
        if self._inner is not None:
            try:
                return self._inner.submit(wire)
            except TransportUnavailable:
                pass
        if len(self.queue) >= self._limit:
            raise QueueFull("registration queue is full; refusing to drop statements")
        self.queue.append(wire)
        return None

    def flush(self):
        """Deliver queued statements in order; re-queue the remainder on
        the first unavailability. Returns the number delivered."""
        if self._inner is None:
            return 0
        delivered = 0
        pending, self.queue = self.queue, []
        for i, wire in enumerate(pending):
            try:
                self._inner.submit(wire)
                delivered += 1
            except TransportUnavailable:
                # Keep the failing wire and every statement after it, in order.
                self.queue = pending[i:]
                break
        return delivered


def register(priv, stmt, key_id, transport):
    """Sign a statement and submit it. Returns receipt bytes, or None
    when the statement was queued (TS unavailable)."""
    wire = sign_statement(priv, stmt, key_id)
    return transport.submit(wire)


# --- Live SCRAPI adapter (draft-ietf-scitt-scrapi-11) ---------------------

class RegistrationRejected(ScittError):
    """The Transparency Service refused a statement (auth or policy)."""


def _normalise_origin(url):
    """Return (scheme, host, port) with default ports normalised, or None."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


class ScrapiTransport:
    """Live SCRAPI adapter: submits a signed statement to a TS and returns
    its receipt.

    Everything that talks to the network is operator-supplied, so this
    module still makes no network call of its own. ``base_url`` names the
    service; ``token`` (optional) is sent as a bearer token; ``http`` is an
    injected callable with the signature

        http(method, url, *, headers, body, timeout) -> (status, headers, body)

    where ``status`` is an int, ``headers`` a dict of lower-cased names to
    values, and ``body`` the raw response bytes (b"" when none). The caller
    backs it with urllib, requests, httpx or a test double.

    Registration is synchronous (201 with the receipt) or asynchronous
    (202 with a receipt-resource Location, polled until the receipt is
    ready) per draft-ietf-scitt-scrapi-11. A network failure raises
    ``TransportUnavailable`` so a ``QueuedTransport`` in front of this one
    buffers the statement instead of changing a shred verdict.

    Wire-format caveat (inherited from the module): the async receipt
    polling (202, then poll the receipt resource for 200/204/404, per
    draft sections 2.3-2.4) is implemented per the draft but has not been
    exercised against a live TS implementation.
    """

    def __init__(self, base_url, http, *, token=None, poll_interval=1.0,
                 max_attempts=20, timeout=None):
        if not base_url or not isinstance(base_url, str):
            raise ValueError("base_url must be a non-empty string")
        if http is None:
            raise ValueError("an injected http callable is required")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self._base = base_url.rstrip("/")
        self._base_origin = _normalise_origin(self._base)
        if self._base_origin is None:
            raise ValueError("base_url must be an absolute http(s) URL")
        self._http = http
        self._token = token
        self._poll_interval = poll_interval
        self._max_attempts = max_attempts
        self._timeout = timeout

    def _request(self, method, url, *, headers, body=b""):
        try:
            kwargs = {"headers": headers, "body": body}
            if self._timeout is not None:
                kwargs["timeout"] = self._timeout
            status, rheaders, rbody = self._http(method, url, **kwargs)
            return int(status), dict(rheaders), rbody
        except ScittError:
            raise
        except Exception as exc:
            raise TransportUnavailable(
                f"TS {method} {url} unreachable: {exc}") from exc

    def _auth_headers(self, extra=None):
        headers = {"Content-Type": "application/cose",
                   "Accept": "application/cose"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if extra:
            headers.update(extra)
        return headers

    def _resolve(self, loc):
        parsed = urlsplit(loc)
        if parsed.netloc and not parsed.scheme:
            # Network-path reference ("//host/path") inherits the base scheme;
            # resolve it before the same-origin comparison.
            loc = f"{urlsplit(self._base).scheme}:{loc}"
            parsed = urlsplit(loc)
        if parsed.scheme or parsed.netloc:
            # Only follow a Location back to the configured origin (scheme,
            # host and normalised port); anything else could exfiltrate the
            # bearer token to a foreign host or downgrade to plaintext HTTP.
            if _normalise_origin(loc) != self._base_origin:
                raise ScittVerificationError(
                    f"refusing Location off the configured origin: {loc!r}"
                )
            return loc
        return f"{self._base}/{loc.lstrip('/')}"

    def submit(self, wire):
        status, headers, body = self._request(
            "POST", f"{self._base}/entries",
            headers=self._auth_headers(), body=wire)
        if status == 201:
            if body:
                return body
            loc = headers.get("location")
            if loc:
                return self._poll_receipt(self._resolve(loc))
            raise ScittVerificationError(
                "201 without a receipt body or Location header")
        if status == 202:
            loc = headers.get("location")
            if not loc:
                raise ScittVerificationError(
                    "202 Accepted without a Location header")
            return self._poll_receipt(self._resolve(loc))
        raise RegistrationRejected(
            f"TS refused registration: HTTP {status} {body[:200]!r}")

    def _poll_receipt(self, url):
        for _ in range(self._max_attempts):
            status, headers, body = self._request(
                "GET", url, headers=self._auth_headers())
            if status == 200:
                return body
            if status == 204:
                retry = headers.get("retry-after")
                if retry is not None:
                    try:
                        time.sleep(float(retry))
                        continue
                    except (TypeError, ValueError):
                        pass
                time.sleep(self._poll_interval)
                continue
            if status == 404:
                raise RegistrationRejected(
                    "registration failed: no receipt produced (404)")
            raise RegistrationRejected(f"receipt poll HTTP {status}")
        raise TransportUnavailable(
            f"receipt not ready within {self._max_attempts} polls")