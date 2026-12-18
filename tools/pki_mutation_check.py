#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""pki_mutation_check.py — prove each PKI security guard is load-bearing.

For every guard in bubble_pki.py, disable it with a single-anchor mutation and
require the covering test to fail; then restore the exact bytes and require the
file green again.  A guard whose mutation leaves the suite green is reported
MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted anchor
is reported UNAPPLIED (unproven) rather than silently skipped.  __pycache__ is
purged before every run and PYTHONDONTWRITEBYTECODE is set, so a restored module
is never shadowed by a stale .pyc holding the mutant.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bubble_pki.py"
TESTFILE = "tests/test_bubble_pki.py"
# G3 entries cover tests/test_crypto_agility.py (a NEW file; test_bubble_pki.py
# is never edited for this item). Each mutation entry may override the
# default testfile via an optional "testfile" key.
AGILITY_TESTFILE = "tests/test_crypto_agility.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "F1-epoch-authenticity",
        "old": b'    if not epoch_source.is_authentic():\n        raise BubCertError("epoch source is not authentic (F1)")',
        "new": b'    if False:  # MUT-F1\n        raise BubCertError("epoch source is not authentic (F1)")',
        "test": "F1EpochTests::test_unauthenticated_source_refused",
    },
    {
        "id": "F1-leaf-era-check",
        "old": b'    if not (leaf._era_start <= epoch <= leaf._era_end):  # noqa: SLF001',
        "new": b'    if False:  # MUT-F1B',
        "test": "F1EpochTests::test_expired_cert_refused_caller_cannot_pick_epoch",
    },
    {
        "id": "F2-trust-anchor-match",
        "old": b'    if root.cert_digest() not in anchor_digests:',
        "new": b'    if False:  # MUT-F2',
        "test": "F2TrustAnchorTests::test_foreign_root_not_trusted",
    },
    {
        "id": "F2-anchor-era-check",
        "old": b'    if not (root._era_start <= epoch <= root._era_end):  # noqa: SLF001',
        "new": b'    if False:  # MUT-F2B',
        "test": "F2TrustAnchorTests::test_expired_trust_anchor_refused",
    },
    {
        "id": "F2-no-trust-anchors",
        "old": b'    if not trust_anchors:\n        raise BubCertError("no trust anchors configured")',
        "new": b'    if False:  # MUT-F2C\n        raise BubCertError("no trust anchors configured")',
        "test": "F2TrustAnchorTests::test_no_anchors_refused",
    },
    {
        "id": "F2-self-signed-root",
        "old": b'    if not root.is_self_signed:\n        raise BubCertError("chain does not terminate at a self-signed root")',
        "new": b'    if False:  # MUT-F2D\n        raise BubCertError("chain does not terminate at a self-signed root")',
        "test": "F2TrustAnchorTests::test_non_self_signed_root_refused",
    },
    {
        "id": "F3-algorithm-binding",
        "old": b'    if alg not in _KNOWN_ALGS:\n        raise BubCertError(f"unknown algorithm: {alg!r}")',
        "new": b'    if False:  # MUT-F3\n        raise BubCertError(f"unknown algorithm: {alg!r}")',
        "test": "F3AlgorithmTests::test_unknown_algorithm_refused_at_decode",
    },
    {
        "id": "F4-signed-at-committed",
        "old": b'        "sat": signed_at,',
        "new": b'        "sat": signed_at + 1,  # MUT-F4',
        "test": "F4SignedAtTests::test_signed_at_is_in_the_tbs",
    },
    {
        "id": "F5-habitat-uniformity",
        "old": b'        if c._hab != leaf_habitat:  # noqa: SLF001',
        "new": b'        if False:  # MUT-F5',
        "test": "F5HabitatTests::test_cross_habitat_chain_refused",
    },
    {
        "id": "F6-era-coherence-decode",
        "old": b'    if era_start > era_end:\n        raise BubCertError(\n            f"era start ({era_start}) must be <= era end ({era_end})"\n        )',
        "new": b'    if False:  # MUT-F6\n        raise BubCertError(\n            f"era start ({era_start}) must be <= era end ({era_end})"\n        )',
        "test": "F6EraCoherenceTests::test_incoherent_era_refused_at_decode",
    },
    {
        "id": "F6-negative-era-decode",
        "old": b'        if val < 0:\n            raise BubCertError(f"{name} must be non-negative")',
        "new": b'        if False:  # MUT-F6B\n            raise BubCertError(f"{name} must be non-negative")',
        "test": "F6EraCoherenceTests::test_negative_era_refused_at_decode",
    },
    {
        "id": "F7-dsa-pk-length",
        "old": b'    if len(dsa_pk) != _MLDSA65_PK_LEN:\n        raise BubCertError(\n            f"dsa_pk must be {_MLDSA65_PK_LEN} bytes for ML-DSA-65 (got {len(dsa_pk)})"\n        )',
        "new": b'    if False:  # MUT-F7\n        raise BubCertError(\n            f"dsa_pk must be {_MLDSA65_PK_LEN} bytes for ML-DSA-65 (got {len(dsa_pk)})"\n        )',
        "test": "F7KeySizeTests::test_short_dsa_pk_refused_at_decode",
    },
    {
        "id": "F7-kem-pk-length",
        "old": b'        if len(kem_pk) != _MLKEM768_PK_LEN:\n            raise BubCertError(\n                f"kem_pk must be {_MLKEM768_PK_LEN} bytes for ML-KEM-768 (got {len(kem_pk)})"\n            )',
        "new": b'        if False:  # MUT-F7B\n            raise BubCertError(\n                f"kem_pk must be {_MLKEM768_PK_LEN} bytes for ML-KEM-768 (got {len(kem_pk)})"\n            )',
        "test": "F7KeySizeTests::test_bad_kem_len_refused",
    },
    {
        "id": "F7-ed-pk-length",
        "old": b'    if len(ed_pk) != _ED25519_PK_LEN:\n        raise BubCertError(\n            f"ed_pk must be {_ED25519_PK_LEN} bytes for Ed25519 (got {len(ed_pk)})"\n        )',
        "new": b'    if False:  # MUT-F7C\n        raise BubCertError(\n            f"ed_pk must be {_ED25519_PK_LEN} bytes for Ed25519 (got {len(ed_pk)})"\n        )',
        "test": "F7KeySizeTests::test_bad_ed_len_refused",
    },
    {
        "id": "F8-key-object-type",
        "old": b'        if not (software_pair or half_pair):\n            raise BubCertError(\n                "keys must be an MLDSA65PrivateKey/Ed25519PrivateKey pair or "\n                "a SigningHalf pair (raw bytes are refused, F8)")',
        "new": b'        if False:  # MUT-F8\n            raise BubCertError(\n                "keys must be an MLDSA65PrivateKey/Ed25519PrivateKey pair or "\n                "a SigningHalf pair (raw bytes are refused, F8)")',
        "test": "F8KeyObjectTests::test_ca_refuses_raw_key_bytes",
    },
    {
        "id": "F8-ed25519-key-type",
        "old": b'        software_pair = (isinstance(ml_dsa_private_key, MLDSA65PrivateKey)\n                         and isinstance(ed25519_private_key, Ed25519PrivateKey))',
        "new": b'        software_pair = (isinstance(ml_dsa_private_key, MLDSA65PrivateKey))  # MUT-F8B',
        "test": "F8KeyObjectTests::test_ca_refuses_non_ed25519_for_classical",
    },
    {
        "id": "F9-duplicate-link",
        "old": b'    seen: set[bytes] = set()\n    for c in chain:\n        d = c.cert_digest()\n        if d in seen:\n            raise BubCertError("circular chain detected (duplicate cert in chain)")\n        seen.add(d)',
        "new": b'    seen: set[bytes] = set()  # MUT-F9 disabled\n    for c in chain:\n        pass',
        "test": "F9ChainTests::test_duplicate_cert_in_chain_refused",
    },
    {
        "id": "F9-contiguity",
        "old": b'        if chain[i]._isd != chain[i + 1].cert_digest():  # noqa: SLF001\n            raise BubCertError("chain link mismatch: issuer digest does not match")',
        "new": b'        if False:  # MUT-F9B\n            raise BubCertError("chain link mismatch: issuer digest does not match")',
        "test": "F9ChainTests::test_broken_link_refused",
    },
    {
        "id": "F9-chain-depth",
        "old": b'    if len(chain) > max_chain_depth:',
        "new": b'    if False:  # MUT-F9C',
        "test": "F9ChainTests::test_chain_too_deep_refused",
    },
    {
        "id": "F11-transparency-required",
        "old": b'        if not sandbox and transparency is None:\n            raise BubCertError(\n                "a production CA requires a transparency backend; pass sandbox=True "\n                "only for sandbox use"\n            )',
        "new": b'        if False:  # MUT-F11\n            raise BubCertError(\n                "a production CA requires a transparency backend; pass sandbox=True "\n                "only for sandbox use"\n            )',
        "test": "F11TransparencyTests::test_production_ca_requires_transparency",
    },
    {
        "id": "F11-issuance-recorded",
        "old": b'            self._transparency.register(cert.cert_digest(), cert.encode())',
        "new": b'            pass  # MUT-F11B: recording disabled',
        "test": "F11TransparencyTests::test_issuance_is_recorded",
    },
    {
        "id": "F11-scitt-backend-submit",
        "old": b'        receipt = self._transport.submit(wire)',
        "new": b'        receipt = None  # MUT-F11C: submission disabled',
        "test": "ScittTransparencyBackendTests::test_register_submits_to_service",
    },
    {
        "id": "F12-identity-normalisation",
        "old": b'    return value.strip() if isinstance(value, str) else value',
        "new": b'    return value  # MUT-F12: normalisation disabled',
        "test": "F12IdentityTests::test_subject_id_is_whitespace_stripped",
    },
    {
        "id": "F12-control-characters",
        "old": b'        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):\n            raise BubCertError(f"{name} must not contain control characters")',
        "new": b'        if False:  # MUT-F12B\n            raise BubCertError(f"{name} must not contain control characters")',
        "test": "F12IdentityTests::test_control_character_refused",
    },
    {
        "id": "F15-duplicate-issuance",
        "old": b'        prev = self._registry.get(subject_id)\n        if prev is not None and prev == era_start:\n            raise BubCertError(\n                f"duplicate issuance: {subject_id!r} already issued for era {era_start}"\n            )',
        "new": b'        prev = self._registry.get(subject_id)  # MUT-F15\n        if False:\n            raise BubCertError(\n                f"duplicate issuance: {subject_id!r} already issued for era {era_start}"\n            )',
        "test": "F15DuplicateIssuanceTests::test_second_issue_same_era_refused",
    },
    {
        "id": "F16-non-ca-issuer",
        "old": b'        if not issuer_cert._is_ca:  # noqa: SLF001\n            raise BubCertError(\n                f"non-CA cert cannot sign another certificate: {issuer_cert.subject_id!r}"\n            )',
        "new": b'        if False:  # MUT-F16\n            raise BubCertError(\n                f"non-CA cert cannot sign another certificate: {issuer_cert.subject_id!r}"\n            )',
        "test": "F16BasicConstraintsTests::test_non_ca_as_issuer_refused",
    },
    {
        "id": "F16-pathlen",
        "old": b'        if issuer_cert._path_len is not None and (i - 1) > issuer_cert._path_len:  # noqa: SLF001\n            raise BubCertError(\n                f"pathLen exceeded: {issuer_cert.subject_id!r} allows at most "\n                f"{issuer_cert._path_len} intermediate CA(s) below it"  # noqa: SLF001\n            )',
        "new": b'        if False:  # MUT-F16B\n            raise BubCertError(\n                f"pathLen exceeded: {issuer_cert.subject_id!r} allows at most "\n                f"{issuer_cert._path_len} intermediate CA(s) below it"  # noqa: SLF001\n            )',
        "test": "F16BasicConstraintsTests::test_pathlen_exceeded_refused",
    },
    {
        "id": "F1-intermediate-era",
        "old": b'        if not (inter_cert._era_start <= epoch <= inter_cert._era_end):  # noqa: SLF001',
        "new": b'        if False:  # MUT-F1-intermediate-era',
        "test": "F16BasicConstraintsTests::test_intermediate_era_excluded_refused",
    },
    {
        "id": "F17-key-usage",
        "old": b'        if not self._own_cert.is_ca:\n            raise BubCertError(\n                "CA\'s own certificate is not a CA cert; refusing to sign (F17 key usage)"\n            )',
        "new": b'        if False:  # MUT-F17\n            raise BubCertError(\n                "CA\'s own certificate is not a CA cert; refusing to sign (F17 key usage)"\n            )',
        "test": "F17KeyUsageTests::test_non_ca_cert_cannot_issue",
    },
    {
        "id": "F18-suite-registered",
        "old": b'    suite = _ALG_SUITE_MAP.get(alg)\n    if suite is None:\n        raise BubCertError(f"no signature suite registered for algorithm: {alg!r}")',
        "new": b'    suite = _ALG_SUITE_MAP.get(alg)\n    if False:  # MUT-F18\n        raise BubCertError(f"no signature suite registered for algorithm: {alg!r}")',
        "test": "F18SuiteConsistencyTests::test_unregistered_alg_suite_refused",
    },
    {
        "id": "F20-crl-issuer-not-found",
        "old": b'        if issuer_for_crl is None:\n            raise BubCertError(\n                "CRL issuer does not match any CA cert in the chain (F20)"\n            )',
        "new": b'        if False:  # MUT-F20\n            raise BubCertError(\n                "CRL issuer does not match any CA cert in the chain (F20)"\n            )',
        "test": "F20RevocationTests::test_crl_from_unrelated_issuer_refused",
    },
    {
        "id": "F20-revoked-cert-refused",
        "old": b'        for c in chain:\n            if crl.is_revoked(c.cert_digest()):\n                raise BubCertError(f"certificate revoked: {c.subject_id!r} (F20)")',
        "new": b'        for c in chain:\n            if False:  # MUT-F20B\n                raise BubCertError(f"certificate revoked: {c.subject_id!r} (F20)")',
        "test": "F20RevocationTests::test_revoked_leaf_refused",
    },
    {
        "id": "F20-crl-era-binding",
        "old": b'        if crl.era != epoch:\n            raise BubCertError(\n                f"CRL era {crl.era} does not match current epoch {epoch} (F20)"\n            )',
        "new": b'        if False:  # MUT-F20-era\n            raise BubCertError(\n                f"CRL era {crl.era} does not match current epoch {epoch} (F20)"\n            )',
        "test": "F20RevocationTests::test_stale_crl_era_refused",
    },
    {
        "id": "M6-i10-import-guard",
        "old": b'try:  # I10: a toolchain without ML-DSA-65 must refuse, never degrade.\n    from cryptography.hazmat.primitives.asymmetric.mldsa import (\n        MLDSA65PrivateKey,\n        MLDSA65PublicKey,\n    )\n    HYBRID_PQC_AVAILABLE = True\nexcept (ImportError, AttributeError):  # pragma: no cover - toolchain guard\n    MLDSA65PrivateKey = None  # type: ignore[assignment]\n    MLDSA65PublicKey = None  # type: ignore[assignment]\n    HYBRID_PQC_AVAILABLE = False',
        "new": b'from cryptography.hazmat.primitives.asymmetric import mldsa  # MUT-M6\nfrom cryptography.hazmat.primitives.asymmetric.mldsa import (\n    MLDSA65PrivateKey,\n    MLDSA65PublicKey,\n)\nHYBRID_PQC_AVAILABLE = True',
        "test": "I10ImportGuardTests::test_bubble_pki_imports_without_mldsa_and_reports_unavailable",
    },
    {
        "id": "F21-max-era-span",
        "old": b'        span = era_end - era_start\n        if span > max_era_span:\n            raise BubCertError(\n                f"era span {span} exceeds max_era_span {max_era_span} (F21 short-lived cert policy)"\n            )',
        "new": b'        span = era_end - era_start\n        if False:  # MUT-F21\n            raise BubCertError(\n                f"era span {span} exceeds max_era_span {max_era_span} (F21 short-lived cert policy)"\n            )',
        "test": "F21ShortLivedTests::test_era_span_exceeded_refused_at_issue",
    },
    {
        "id": "G3-shredded-suite-refused",
        "old": b'    suite = registry.negotiate(era_start)\n    if suite.status == "shredded":\n        raise ResurrectionRefused(\n            f"suite {suite.suite_id!r} was shredded and cannot be used to issue (F22)"\n        )',
        "new": b'    suite = registry.negotiate(era_start)\n    if False:  # MUT-G3-shred\n        raise ResurrectionRefused(\n            f"suite {suite.suite_id!r} was shredded and cannot be used to issue (F22)"\n        )',
        "test": "F22ShreddedSuiteGuardTests::test_issue_under_shredded_suite_refused",
        "testfile": AGILITY_TESTFILE,
    },
    {
        "id": "G3-no-silent-fallback-on-negotiation-failure",
        "old": b'        if suite_registry is None:\n            alg = ALG\n        else:\n            shape = _negotiate_suite(suite_registry, era_start)\n            _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)\n            alg = shape[0]',
        "new": b'        if suite_registry is None:\n            alg = ALG\n        else:\n            try:  # MUT-G3-fallback\n                shape = _negotiate_suite(suite_registry, era_start)\n                _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)\n                alg = shape[0]\n            except Exception:\n                alg = ALG',
        "test": "RegistryWiredIssuanceTests::test_negotiation_failure_refuses_does_not_fall_back_to_default",
        "testfile": AGILITY_TESTFILE,
    },
    {
        "id": "G3-resolved-alg-not-hardcoded",
        "old": b'            shape = _negotiate_suite(suite_registry, era_start)\n            _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)\n            alg = shape[0]',
        "new": b'            shape = _negotiate_suite(suite_registry, era_start)\n            _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)\n            alg = ALG  # MUT-G3-ignore-resolved',
        "test": "RegistryWiredIssuanceTests::test_resolved_alg_genuinely_propagates_not_hardcoded",
        "testfile": AGILITY_TESTFILE,
    },
    {
        "id": "G3-key-shape-validated",
        "old": b'            shape = _negotiate_suite(suite_registry, era_start)\n            _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)\n            alg = shape[0]\n        issuer_digest = self._own_cert.cert_digest()',
        "new": b'            shape = _negotiate_suite(suite_registry, era_start)\n            pass  # MUT-G3-shape-check-disabled\n            alg = shape[0]\n        issuer_digest = self._own_cert.cert_digest()',
        "test": "RegistryWiredIssuanceTests::test_check_against_shape_mismatch_refused",
        "testfile": AGILITY_TESTFILE,
    },
    {
        "id": "F23-own-cert-ml-key-identity",
        "old": b'            if bytes(ml_pub) != bytes(own_ml):\n                raise BubCertError(\n                    "ML-DSA-65 signing half does not match own_cert signing key")',
        "new": b'            if False:  # MUT-F23\n                raise BubCertError(\n                    "ML-DSA-65 signing half does not match own_cert signing key")',
        "test": "F8KeyObjectTests::test_ca_refuses_own_cert_key_identity_mismatch",
    },
    {
        "id": "F23-own-cert-ed-key-identity",
        "old": b'            if bytes(ed_pub) != bytes(own_ed):\n                raise BubCertError(\n                    "Ed25519 signing half does not match own_cert classical key")',
        "new": b'            if False:  # MUT-F23B\n                raise BubCertError(\n                    "Ed25519 signing half does not match own_cert classical key")',
        "test": "F8KeyObjectTests::test_ca_refuses_own_cert_key_identity_mismatch",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("bubble_pki*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(node, testfile=TESTFILE):
    purge_pycache()
    target = testfile if not node else f"{testfile}::{node}"
    r = subprocess.run(
        [PY, "-m", "pytest", target, "-q"],
        cwd=str(ROOT), env=ENV, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    return r.returncode, (r.stdout + r.stderr)


def main():
    orig = SRC.read_bytes()
    results = []

    # Control: the unmutated files must be fully green, else nothing below means anything.
    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated PKI suite rc={rc} green={control_green}")
    rc_a, out_a = run_pytest("", AGILITY_TESTFILE)
    control_agility_green = rc_a == 0 and "failed" not in out_a.lower()
    print(f"[control] unmutated crypto-agility suite rc={rc_a} green={control_agility_green}")
    if not (control_green and control_agility_green):
        print(out[-2000:])
        print(out_a[-2000:])
        print("CONTROL FAILED — abort")
        return 2

    for m in MUTATIONS:
        cnt = orig.count(m["old"])
        if cnt != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED",
                            "count": cnt, "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={cnt})")
            continue
        mutated = orig.replace(m["old"], m["new"])
        SRC.write_bytes(mutated)
        try:
            rc, out = run_pytest(m["test"], m.get("testfile", TESTFILE))
        finally:
            SRC.write_bytes(orig)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")

    # Prove the restore is byte-identical, and the restored tree is green.
    restored = SRC.read_bytes() == orig
    rc, out = run_pytest("")
    restored_green = rc == 0 and "failed" not in out.lower()
    rc_a, out_a = run_pytest("", AGILITY_TESTFILE)
    restored_agility_green = rc_a == 0 and "failed" not in out_a.lower()
    print(f"[restore] byte-identical={restored} green={restored_green} "
          f"agility_green={restored_agility_green}")

    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")

    log = {
        "control_green": control_green,
        "control_agility_green": control_agility_green,
        "restored_identical": restored,
        "restored_green": restored_green,
        "restored_agility_green": restored_agility_green,
        "caught": caught, "total": total,
        "missed": missed, "results": results,
    }
    out_path = ROOT / "pki-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = (caught == total and restored and restored_green
          and restored_agility_green and control_green and control_agility_green)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
