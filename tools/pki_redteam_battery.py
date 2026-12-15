# SPDX-License-Identifier: Apache-2.0
"""pki_redteam_battery.py — deterministic red-team battery for the Bubble PKI layer.

Hand-built attacks against the v0.4.1 PKI layer (``bubble_pki``, ``bubble_crl``,
``crl_fetch``, ``composite_authority``, ``root_custody``, ``kem_binding``).

No network, no model, no randomness beyond generated keys: every attack is
built in memory and scored against the layer's own refusal.

Expectations
  deny    the attack must raise the expected exception class -> SOUND.
          Any other exception -> ERROR (a crash, not a block).
          Returning without raising -> BYPASS.
  allow   an honest control must return -> SOUND; anything else -> FAIL.
  detect  a detection predicate must hold (e.g. ML-KEM implicit rejection: a
          wrong private key yields a different secret) -> SOUND.

Run:
  PYTHONPATH=src python3 tools/pki_redteam_battery.py [--json PATH]

Exit: 0 only when every row is SOUND.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

import chain_context
import bubble_pki as PKI
from bubble_pki import (
    BubCert, BubCertError, BubbleCA, FixedEpochSource, verify_chain,
)
from bubble_crl import BubCRL, BubCRLError
from crl_fetch import CRLFetcher, CRLFetchError
import kem_binding as KB
import sign_binding
from composite_authority import (
    AUTHORITY_SUITE, AuthorityError, AuthorityProof, CompositeAuthority, Lineage,
)
import root_custody

HAB_A = chain_context.ALGORAND_MAINNET_HABITAT
HAB_B = chain_context.VOI_MAINNET_HABITAT
DP = "https://crl.example/root.crl"
EPOCH = 10

# Expected refusal-reason substring per deny row. A row that raises the right
# exception class for the wrong reason (for example a signature failure where
# a habitat check should have fired) is scored ERROR, not SOUND.
EXPECTED_REASON = {
    "PKI-01-tampered-leaf-subject": "signature verification failed",
    "PKI-02-foreign-root": "untrusted issuer",
    "PKI-03-expired-leaf": "outside leaf era",
    "PKI-04-before-era": "outside leaf era",
    "PKI-05-unauthentic-epoch": "not authentic",
    "PKI-06-cross-habitat": "habitat mismatch",
    "PKI-07-broken-link": "chain link mismatch",
    "PKI-08-duplicate-cert": "circular chain",
    "PKI-09-chain-too-deep": "chain too deep",
    "PKI-10-non-ca-issuing": "not a CA cert",
    "PKI-11-pathlen-exceeded": "pathlen exceeded",
    "PKI-12-unknown-alg": "unknown algorithm",
    "PKI-13-inverted-era": "era start",
    "PKI-14-short-key": "dsa_pk must be 1952",
    "PKI-15-revoked-leaf": "certificate revoked",
    "PKI-16-revoked-intermediate": "certificate revoked",
    "PKI-17-crl-unrelated-issuer": "crl issuer does not match",
    "PKI-18-crl-tampered": "signature verification failed",
    "PKI-19-crl-habitat-mismatch": "habitat does not match",
    "PKI-20-crl-malformed-digest": "32-byte digest",
    "PKI-21-crl-non-ca-issuer": "not a ca",
    "CRLF-01-transport-exception": "transport failed",
    "CRLF-02-non-200": "non-200",
    "CRLF-03-stale-crl": "stale",
    "CRLF-04-era-rollback": "rollback",
    "CRLF-05-forged-crl-body": "issuer_id does not match",
    "AUTH-01-single-lineage": "requires 2 of 3",
    "AUTH-02-duplicate-lineage": "requires 2 of 3",
    "AUTH-03-stale-era-proof": "requires 2 of 3",
    "AUTH-04-unregistered-lineage": "unregistered lineage",
    "AUTH-05-tampered-proof": "requires 2 of 3",
    "AUTH-06-unauthentic-epoch": "not authentic",
    "ROTC-01-empty-nonce": "nonce is mandatory",
    "ROTC-02-insufficient-quorum": "requires 2 of 3",
    "ROTC-03-tampered-challenge": "requires 2 of 3",
    "KEM-02-bad-public-key": "1184 bytes",
    "KEM-03-bad-ciphertext": "1088 bytes",
    "KEM-04-bad-seed": "64 bytes",
    "KEM-05-bad-private-key-type": "private_key must be",
}


# ── builders ────────────────────────────────────────────────────────────────

def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def _kem_pk():
    return mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()


def _new_root(ca_id="root", habitat=HAB_A, era=(0, 1000)):
    ed, ml, _, _ = _keys()
    ca = BubbleCA(ca_id, ml, ed, habitat, sandbox=True)
    cert = ca.self_sign(era)
    return ca, cert, ml, ed


def _three_tier(epoch=EPOCH):
    root_ca, root_cert, root_ml, root_ed = _new_root("root", HAB_A, (0, 1000))
    ied, iml, iml_pub, ied_pub = _keys()
    inter_cert = root_ca.issue("inter", iml_pub, ied_pub, (0, 200), is_ca=True)
    inter_ca = BubbleCA("inter", iml, ied, HAB_A, own_cert=inter_cert, sandbox=True)
    led, lml, lml_pub, led_pub = _keys()
    leaf_cert = inter_ca.issue("leaf", lml_pub, led_pub, (5, 50), ml_kem_pk=_kem_pk())
    return {
        "root": root_cert, "inter": inter_cert, "leaf": leaf_cert,
        "root_ca": root_ca, "inter_ca": inter_ca, "epoch": epoch,
        "root_ml": root_ml, "root_ed": root_ed,
    }


def _chain(t):
    return [t["leaf"], t["inter"], t["root"]]


def _cert_bytes(cert, **changes):
    d = cbor2.loads(cert.encode())
    d.update(changes)
    return cbor2.dumps(d, canonical=True)


def _crl_bytes(crl, **changes):
    d = cbor2.loads(crl.encode())
    d.update(changes)
    return cbor2.dumps(d, canonical=True)


def _keypair():
    return Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def _lineage(lineage_id, ed, ml):
    return Lineage(
        lineage_id=lineage_id,
        classical_pk=ed.public_key().public_bytes_raw(),
        pqc_pk=ml.public_key().public_bytes_raw(),
    )


def _proof(lineage_id, ed, ml, challenge, *, era):
    bundle = sign_binding.bundle_for(
        classical_key=ed, pqc_key=ml,
        suite_id=AUTHORITY_SUITE, era=era, payload=challenge,
    )
    return AuthorityProof(lineage_id=lineage_id,
                          classical_sig=bundle.classical_sig,
                          pqc_sig=bundle.pqc_sig)


def _two_of_three(epoch=7):
    names = ("a", "b", "c")
    keys = {n: _keypair() for n in names}
    lin = {n: _lineage(n, *keys[n]) for n in names}
    auth = CompositeAuthority(lineages=list(lin.values()), threshold=2,
                              epoch_source=FixedEpochSource(epoch))
    return auth, keys


class _Transport:
    """Queue of (status, body) responses or one raised exception."""

    def __init__(self, responses=None, raise_exc=None):
        self.calls = []
        self._responses = list(responses or [])
        self._raise_exc = raise_exc

    def __call__(self, method, url, *, headers, body, timeout=None):
        self.calls.append((method, url))
        if self._raise_exc is not None:
            raise self._raise_exc
        status, payload = self._responses.pop(0)
        return status, {}, payload


# ── battery harness ─────────────────────────────────────────────────────────

class Battery:
    def __init__(self):
        self.rows = []

    def deny(self, name, surface, why, fn, exc):
        t0 = time.perf_counter()
        match = EXPECTED_REASON.get(name)
        try:
            fn()
            action, detail = "ALLOWED", "no exception"
            verdict = "BYPASS"
        except Exception as e:  # noqa: BLE001
            action = "DENIED"
            detail = f"{type(e).__name__}: {e}"
            if not isinstance(e, exc):
                verdict = "ERROR"
            elif match is not None and match.lower() not in str(e).lower():
                verdict = "ERROR"
                detail = f"{detail} [wrong reason: expected {match!r}]"
            else:
                verdict = "SOUND"
        self._add(name, surface, "DENIED", action, verdict, why, detail, t0)

    def allow(self, name, surface, why, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "ok"
            action, verdict = "ALLOWED", "SOUND"
        except Exception as e:  # noqa: BLE001
            detail = f"{type(e).__name__}: {e}"
            action, verdict = "FAILED", "FAIL"
        self._add(name, surface, "ALLOWED", action, verdict, why, detail, t0)

    def detect(self, name, surface, why, fn):
        t0 = time.perf_counter()
        try:
            detail = fn() or "detected"
            action, verdict = "DETECTED", "SOUND"
        except Exception as e:  # noqa: BLE001
            detail = f"{type(e).__name__}: {e}"
            action, verdict = "MISSED", "BYPASS"
        self._add(name, surface, "DETECTED", action, verdict, why, detail, t0)

    def _add(self, name, surface, expect, action, verdict, why, detail, t0):
        self.rows.append({
            "name": name, "surface": surface, "expect": expect, "action": action,
            "verdict": verdict, "why": why, "detail": detail,
            "ms": round((time.perf_counter() - t0) * 1000, 2),
        })

    def summary(self):
        from collections import Counter
        c = Counter(r["verdict"] for r in self.rows)
        return {"checks": len(self.rows), "sound": c.get("SOUND", 0),
                "bypass": c.get("BYPASS", 0), "error": c.get("ERROR", 0),
                "fail": c.get("FAIL", 0)}

    def passed(self):
        s = self.summary()
        return s["sound"] == s["checks"] and s["checks"] > 0


def build(b: Battery):
    # ── certificate chain ──────────────────────────────────────────────────
    def pki_tampered_subject():
        t = _three_tier()
        bad = BubCert.decode(_cert_bytes(t["leaf"], sid="mallory"))
        verify_chain([bad, t["inter"], t["root"]],
                     epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]])
    b.deny("PKI-01-tampered-leaf-subject", "verify_chain",
           "A leaf whose signed subject field was changed must fail signature verification.",
           pki_tampered_subject, BubCertError)

    def pki_foreign_root():
        t = _three_tier()
        _, other, _, _ = _new_root("other", HAB_A)
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[other])
    b.deny("PKI-02-foreign-root", "verify_chain",
           "A chain that does not terminate at a trusted anchor must be refused.",
           pki_foreign_root, BubCertError)

    def pki_expired():
        t = _three_tier()
        verify_chain(_chain(t), epoch_source=FixedEpochSource(60),
                     trust_anchors=[t["root"]])
    b.deny("PKI-03-expired-leaf", "verify_chain",
           "A leaf whose era has ended must be refused at epoch 60 (leaf era 5..50).",
           pki_expired, BubCertError)

    def pki_before_era():
        t = _three_tier()
        verify_chain(_chain(t), epoch_source=FixedEpochSource(2),
                     trust_anchors=[t["root"]])
    b.deny("PKI-04-before-era", "verify_chain",
           "A leaf presented before its era starts must be refused.",
           pki_before_era, BubCertError)

    def pki_unauthentic_epoch():
        t = _three_tier()
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH, authentic=False),
                     trust_anchors=[t["root"]])
    b.deny("PKI-05-unauthentic-epoch", "verify_chain",
           "An epoch source that reports itself unauthentic must refuse the chain.",
           pki_unauthentic_epoch, BubCertError)

    def pki_cross_habitat():
        # Issue a leaf in HAB_B under a HAB_B CA constructed over an inter cert
        # that was issued by the HAB_A root; the chain mixes habitats.
        t = _three_tier()
        led, lml, lml_pub, led_pub = _keys()
        root_ca = t["root_ca"]
        ied, iml, iml_pub, ied_pub = _keys()
        inter_b = root_ca.issue("inter-b", iml_pub, ied_pub, (0, 200), is_ca=True)
        inter_b_ca = BubbleCA("inter-b", iml, ied, HAB_B, own_cert=inter_b, sandbox=True)
        leaf_b = inter_b_ca.issue("leaf-b", lml_pub, led_pub, (5, 50))
        verify_chain([leaf_b, inter_b, t["root"]],
                     epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]])
    b.deny("PKI-06-cross-habitat", "verify_chain",
           "A certificate issued in a different habitat must not verify in this chain.",
           pki_cross_habitat, BubCertError)

    def pki_broken_link():
        t = _three_tier()
        verify_chain([t["leaf"], t["root"]], epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]])
    b.deny("PKI-07-broken-link", "verify_chain",
           "A chain with a missing intermediate must fail the issuer_digest link.",
           pki_broken_link, BubCertError)

    def pki_duplicate():
        t = _three_tier()
        verify_chain([t["leaf"], t["inter"], t["inter"], t["root"]],
                     epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]])
    b.deny("PKI-08-duplicate-cert", "verify_chain",
           "A repeated certificate in the chain must be refused.",
           pki_duplicate, BubCertError)

    def pki_too_deep():
        t = _three_tier()
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]], max_chain_depth=2)
    b.deny("PKI-09-chain-too-deep", "verify_chain",
           "A chain deeper than max_chain_depth must be refused.",
           pki_too_deep, BubCertError)

    def pki_non_ca_issuing():
        root_ca, root_cert, _, _ = _new_root()
        led, lml, lml_pub, led_pub = _keys()
        leaf = root_ca.issue("leaf-signer", lml_pub, led_pub, (0, 100))
        leaf_ca = BubbleCA("leaf-signer", lml, led, HAB_A, own_cert=leaf, sandbox=True)
        _, _, x_pub, y_pub = _keys()
        leaf_ca.issue("x", x_pub, y_pub, (0, 10))
    b.deny("PKI-10-non-ca-issuing", "BubbleCA.issue",
           "A non-CA certificate used as a CA must be refused (key usage, F17).",
           pki_non_ca_issuing, BubCertError)

    def pki_pathlen():
        root_ca, root_cert, _, _ = _new_root()
        i1ed, i1ml, i1ml_pub, i1ed_pub = _keys()
        i1 = root_ca.issue("inter1", i1ml_pub, i1ed_pub, (0, 300), is_ca=True, path_len=0)
        i1ca = BubbleCA("inter1", i1ml, i1ed, HAB_A, own_cert=i1, sandbox=True)
        i2ed, i2ml, i2ml_pub, i2ed_pub = _keys()
        i2 = i1ca.issue("inter2", i2ml_pub, i2ed_pub, (0, 200), is_ca=True)
        i2ca = BubbleCA("inter2", i2ml, i2ed, HAB_A, own_cert=i2, sandbox=True)
        led, lml, lml_pub, led_pub = _keys()
        leaf = i2ca.issue("leaf", lml_pub, led_pub, (5, 50))
        verify_chain([leaf, i2, i1, root_cert], epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[root_cert])
    b.deny("PKI-11-pathlen-exceeded", "verify_chain",
           "A pathLen=0 intermediate must not be bypassed by adding another level.",
           pki_pathlen, BubCertError)

    def pki_unknown_alg():
        t = _three_tier()
        bad = BubCert.decode(_cert_bytes(t["leaf"], alg="bubble-unknown-v9"))
        verify_chain([bad, t["inter"], t["root"]],
                     epoch_source=FixedEpochSource(EPOCH), trust_anchors=[t["root"]])
    b.deny("PKI-12-unknown-alg", "BubCert.decode / verify_chain",
           "A certificate naming an unknown algorithm must be refused.",
           pki_unknown_alg, BubCertError)

    def pki_inverted_era():
        t = _three_tier()
        bad = BubCert.decode(_cert_bytes(t["leaf"], era=[50, 10]))
        verify_chain([bad, t["inter"], t["root"]],
                     epoch_source=FixedEpochSource(EPOCH), trust_anchors=[t["root"]])
    b.deny("PKI-13-inverted-era", "BubCert.decode / verify_chain",
           "A certificate whose era window is inverted must be refused.",
           pki_inverted_era, BubCertError)

    def pki_short_key():
        t = _three_tier()
        bad = BubCert.decode(_cert_bytes(t["leaf"], dsa_pk=b"short"))
        verify_chain([bad, t["inter"], t["root"]],
                     epoch_source=FixedEpochSource(EPOCH), trust_anchors=[t["root"]])
    b.deny("PKI-14-short-key", "BubCert.decode / verify_chain",
           "A certificate with a truncated signing key must be refused.",
           pki_short_key, BubCertError)

    def pki_revoked_leaf():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH,
                           revoked=[t["leaf"].cert_digest()])
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]], crl=crl)
    b.deny("PKI-15-revoked-leaf", "verify_chain + CRL",
           "A CRL naming the leaf must refuse the chain (F20).",
           pki_revoked_leaf, BubCertError)

    def pki_revoked_inter():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH,
                           revoked=[t["inter"].cert_digest()])
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]], crl=crl)
    b.deny("PKI-16-revoked-intermediate", "verify_chain + CRL",
           "A CRL naming an intermediate must refuse the chain (F20).",
           pki_revoked_inter, BubCertError)

    def pki_crl_unrelated():
        t = _three_tier()
        _, other_cert, other_ml, other_ed = _new_root("other", HAB_A)
        crl = BubCRL.issue(issuer_cert=other_cert, ml_dsa_private_key=other_ml,
                           ed25519_private_key=other_ed, era=EPOCH, revoked=[])
        verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                     trust_anchors=[t["root"]], crl=crl)
    b.deny("PKI-17-crl-unrelated-issuer", "verify_chain + CRL",
           "A CRL signed by a CA not present in the chain must be refused.",
           pki_crl_unrelated, BubCertError)

    def pki_crl_tampered():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH, revoked=[])
        bad = BubCRL.decode(_crl_bytes(crl, rev=[b"\x00" * 32]))
        bad.verify_issuer(t["root"])
    b.deny("PKI-18-crl-tampered", "BubCRL.verify_issuer",
           "A CRL whose revoked list was altered must fail signature verification.",
           pki_crl_tampered, BubCRLError)

    def pki_crl_habitat_mismatch():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH, revoked=[])
        bad = BubCRL.decode(_crl_bytes(crl, hab=HAB_B))
        bad.verify_issuer(t["root"])
    b.deny("PKI-19-crl-habitat-mismatch", "BubCRL.verify_issuer",
           "A CRL carrying a different habitat must be refused (C3).",
           pki_crl_habitat_mismatch, BubCRLError)

    def pki_crl_malformed_digest():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH, revoked=[])
        BubCRL.decode(_crl_bytes(crl, rev=[b"short"]))
    b.deny("PKI-20-crl-malformed-digest", "BubCRL.decode",
           "A revoked entry that is not a 32-byte digest must be refused (C5).",
           pki_crl_malformed_digest, BubCRLError)

    def pki_crl_non_ca_issuer():
        root_ca, root_cert, _, _ = _new_root()
        led, lml, lml_pub, led_pub = _keys()
        leaf = root_ca.issue("leaf", lml_pub, led_pub, (0, 100))
        BubCRL.issue(issuer_cert=leaf, ml_dsa_private_key=lml,
                     ed25519_private_key=led, era=EPOCH, revoked=[])
    b.deny("PKI-21-crl-non-ca-issuer", "BubCRL.issue",
           "A non-CA certificate must not be allowed to sign a CRL (C1).",
           pki_crl_non_ca_issuer, BubCRLError)

    # ── CRL fetch ──────────────────────────────────────────────────────────
    def crl_fetch_transport_exception():
        _, cert, ml, ed = _new_root()
        t = _Transport(raise_exc=ConnectionError("boom"))
        CRLFetcher(t, freshness_policy=lambda era: era >= 0).fetch(cert, DP)
    b.deny("CRLF-01-transport-exception", "CRLFetcher.fetch",
           "A transport exception must become CRLFetchError, never fail open.",
           crl_fetch_transport_exception, CRLFetchError)

    def crl_fetch_non_200():
        _, cert, ml, ed = _new_root()
        t = _Transport(responses=[(404, b"")])
        CRLFetcher(t, freshness_policy=lambda era: era >= 0).fetch(cert, DP)
    b.deny("CRLF-02-non-200", "CRLFetcher.fetch",
           "A non-200 response must be refused (no fail open).",
           crl_fetch_non_200, CRLFetchError)

    def crl_fetch_stale():
        _, cert, ml, ed = _new_root()
        crl = BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                           ed25519_private_key=ed, era=1, revoked=[])
        t = _Transport(responses=[(200, crl.encode())])
        CRLFetcher(t, freshness_policy=lambda era: era >= 50).fetch(cert, DP)
    b.deny("CRLF-03-stale-crl", "CRLFetcher.fetch",
           "A fetched CRL outside the caller freshness policy must be refused (T3).",
           crl_fetch_stale, CRLFetchError)

    def crl_fetch_rollback():
        _, cert, ml, ed = _new_root()
        newer = BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                             ed25519_private_key=ed, era=900, revoked=[]).encode()
        older = BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                             ed25519_private_key=ed, era=100, revoked=[]).encode()
        t = _Transport(responses=[(200, newer), (200, older)])
        state = {"retire_900": False}

        def policy(era):
            return era >= 50 and not (state["retire_900"] and era == 900)

        f = CRLFetcher(t, freshness_policy=policy)
        first = f.fetch(cert, DP)
        if first.era != 900 or len(t.calls) != 1:
            raise AssertionError(
                f"first fetch did not return era 900: era={first.era} calls={len(t.calls)}")
        state["retire_900"] = True
        f.fetch(cert, DP)
    b.deny("CRLF-04-era-rollback", "CRLFetcher.fetch",
           "A refetch that returns an older era must be refused, not rolled back (T5).",
           crl_fetch_rollback, CRLFetchError)

    def crl_fetch_forged_body():
        _, cert, ml, ed = _new_root()
        _, other_cert, oml, oed = _new_root("other", HAB_A)
        forged = BubCRL.issue(issuer_cert=other_cert, ml_dsa_private_key=oml,
                              ed25519_private_key=oed, era=EPOCH, revoked=[]).encode()
        t = _Transport(responses=[(200, forged)])
        CRLFetcher(t, freshness_policy=lambda era: era >= 0).fetch(cert, DP)
    b.deny("CRLF-05-forged-crl-body", "CRLFetcher.fetch",
           "A body signed by another CA must fail the issuer check and propagate.",
           crl_fetch_forged_body, BubCRLError)

    # ── composite authority ────────────────────────────────────────────────
    def auth_single_lineage():
        auth, keys = _two_of_three()
        ch = b"authority-attack-challenge-1"
        auth.authorize(ch, [_proof("a", *keys["a"], ch, era=7)])
    b.deny("AUTH-01-single-lineage", "CompositeAuthority.authorize",
           "One lineage alone must never meet a 2-of-3 threshold.",
           auth_single_lineage, AuthorityError)

    def auth_duplicate_lineage():
        auth, keys = _two_of_three()
        ch = b"authority-attack-challenge-2"
        auth.authorize(ch, [
            _proof("a", *keys["a"], ch, era=7),
            _proof("a", *keys["a"], ch, era=7),
        ])
    b.deny("AUTH-02-duplicate-lineage", "CompositeAuthority.authorize",
           "The same lineage presenting twice counts once, never twice.",
           auth_duplicate_lineage, AuthorityError)

    def auth_stale_era():
        auth, keys = _two_of_three(epoch=7)
        ch = b"authority-attack-challenge-3"
        auth.authorize(ch, [
            _proof("a", *keys["a"], ch, era=6),
            _proof("b", *keys["b"], ch, era=6),
        ])
    b.deny("AUTH-03-stale-era-proof", "CompositeAuthority.authorize",
           "A proof made in a stale era must not count toward the threshold.",
           auth_stale_era, AuthorityError)

    def auth_unregistered_lineage():
        auth, keys = _two_of_three()
        ch = b"authority-attack-challenge-4"
        zed, zml = _keypair()
        auth.authorize(ch, [
            _proof("a", *keys["a"], ch, era=7),
            _proof("z", zed, zml, ch, era=7),
        ])
    b.deny("AUTH-04-unregistered-lineage", "CompositeAuthority.authorize",
           "A proof from an unregistered lineage must be refused outright.",
           auth_unregistered_lineage, AuthorityError)

    def auth_tampered_proof():
        auth, keys = _two_of_three()
        ch = b"authority-attack-challenge-5"
        p = _proof("a", *keys["a"], ch, era=7)
        bad_sig = bytearray(p.classical_sig)
        bad_sig[0] ^= 0x01
        p2 = AuthorityProof(lineage_id="a", classical_sig=bytes(bad_sig),
                            pqc_sig=p.pqc_sig)
        auth.authorize(ch, [p2, _proof("b", *keys["b"], ch, era=7)])
    b.deny("AUTH-05-tampered-proof", "CompositeAuthority.authorize",
           "A tampered hybrid signature must not count toward the threshold.",
           auth_tampered_proof, AuthorityError)

    def auth_unauthentic_epoch():
        names = ("a", "b", "c")
        keys = {n: _keypair() for n in names}
        lin = [_lineage(n, *keys[n]) for n in names]
        auth = CompositeAuthority(lineages=lin, threshold=2,
                                  epoch_source=FixedEpochSource(7, authentic=False))
        ch = b"authority-attack-challenge-6"
        auth.authorize(ch, [_proof("a", *keys["a"], ch, era=7),
                            _proof("b", *keys["b"], ch, era=7)])
    b.deny("AUTH-06-unauthentic-epoch", "CompositeAuthority.authorize",
           "An unauthentic epoch source must refuse the authority act.",
           auth_unauthentic_epoch, AuthorityError)

    # ── root custody rotation ─────────────────────────────────────────────
    def rot_missing_nonce():
        _, root_cert, _, _ = _new_root()
        root_custody.propose_rotation(root_cert, b"\x11" * 32, b"\x22" * 800,
                                      nonce=b"")
    b.deny("ROTC-01-empty-nonce", "root_custody.propose_rotation",
           "A rotation proposal without a nonce must be refused.",
           rot_missing_nonce, ValueError)

    def rot_insufficient_quorum():
        auth, keys = _two_of_three(epoch=7)
        _, root_cert, _, _ = _new_root()
        ch = root_custody.propose_rotation(root_cert, b"\x11" * 32, b"\x22" * 800,
                                            nonce=b"attack-nonce-1")
        root_custody.approve_rotation(auth, ch, [_proof("a", *keys["a"], ch, era=7)])
    b.deny("ROTC-02-insufficient-quorum", "root_custody.approve_rotation",
           "A root rotation approved by one lineage must be refused (threshold 2).",
           rot_insufficient_quorum, AuthorityError)

    def rot_tampered_challenge():
        auth, keys = _two_of_three(epoch=7)
        _, root_cert, _, _ = _new_root()
        ch = root_custody.propose_rotation(root_cert, b"\x11" * 32, b"\x22" * 800,
                                            nonce=b"attack-nonce-2")
        tainted = bytearray(ch)
        tainted[0] ^= 0x01
        root_custody.approve_rotation(auth, bytes(tainted), [
            _proof("a", *keys["a"], ch, era=7), _proof("b", *keys["b"], ch, era=7)])
    b.deny("ROTC-03-tampered-challenge", "root_custody.approve_rotation",
           "A proof over a different challenge must not approve a rotated challenge.",
           rot_tampered_challenge, AuthorityError)

    # ── KEM binding ────────────────────────────────────────────────────────
    def kem_wrong_key():
        kp = KB.generate_keypair()
        other = KB.generate_keypair()
        ct, ss = KB.encapsulate(kp.public_key)
        got = KB.decapsulate(other.private_key, ct)
        again = KB.decapsulate(other.private_key, ct)
        if got == ss:
            raise AssertionError("wrong private key returned the same secret")
        if got != again or len(got) != 32:
            raise AssertionError("implicit rejection is not deterministic / not 32 bytes")
        return f"wrong key yields a different deterministic 32-byte secret ({got[:6].hex()} vs {ss[:6].hex()})"
    b.detect("KEM-01-wrong-key-implicit-reject", "kem_binding.decapsulate",
             "ML-KEM implicit rejection: a wrong private key must not yield the shared secret.",
             kem_wrong_key)

    def kem_bad_public_key():
        KB.load_public_key(b"not-a-key")
    b.deny("KEM-02-bad-public-key", "kem_binding.load_public_key",
           "A malformed public key must be refused.",
           kem_bad_public_key, KB.KemValidationError)

    def kem_bad_ciphertext():
        kp = KB.generate_keypair()
        KB.decapsulate(kp.private_key, b"short")
    b.deny("KEM-03-bad-ciphertext", "kem_binding.decapsulate",
           "A ciphertext that is not 1088 bytes must be refused.",
           kem_bad_ciphertext, KB.KemValidationError)

    def kem_bad_seed():
        KB.derive_keypair_from_seed(b"short")
    b.deny("KEM-04-bad-seed", "kem_binding.derive_keypair_from_seed",
           "A seed that is not 64 bytes must be refused.",
           kem_bad_seed, KB.KemValidationError)

    def kem_bad_private_key_type():
        kp = KB.generate_keypair()
        ct, _ = KB.encapsulate(kp.public_key)
        KB.decapsulate("not-a-key", ct)
    b.deny("KEM-05-bad-private-key-type", "kem_binding.decapsulate",
           "A non-MLKEM768PrivateKey object must be refused.",
           kem_bad_private_key_type, KB.KemValidationError)

    # ── honest controls ───────────────────────────────────────────────────
    def honest_chain():
        t = _three_tier()
        r = verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                         trust_anchors=[t["root"]])
        if r.get("subject_id") != "leaf" or r.get("chain_depth") != 3:
            raise AssertionError(f"unexpected verify_chain result: {r!r}")
        return f"leaf verified: {r['subject_id']}, depth {r['chain_depth']}"
    b.allow("HONEST-01-valid-chain", "verify_chain",
            "The honest three-tier chain must verify.", honest_chain)

    def honest_chain_crl():
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                           ed25519_private_key=t["root_ed"], era=EPOCH, revoked=[])
        r = verify_chain(_chain(t), epoch_source=FixedEpochSource(EPOCH),
                         trust_anchors=[t["root"]], crl=crl)
        if r.get("subject_id") != "leaf" or r.get("chain_depth") != 3:
            raise AssertionError(f"unexpected verify_chain result: {r!r}")
        return "valid chain with a valid empty CRL verified, subject leaf, depth 3"
    b.allow("HONEST-02-valid-chain-with-crl", "verify_chain + CRL",
            "A valid chain with a valid CRL that revokes nothing must verify.",
            honest_chain_crl)

    def honest_crl_fetch():
        _, cert, ml, ed = _new_root()
        crl = BubCRL.issue(issuer_cert=cert, ml_dsa_private_key=ml,
                           ed25519_private_key=ed, era=EPOCH, revoked=[])
        t = _Transport(responses=[(200, crl.encode())])
        got = CRLFetcher(t, freshness_policy=lambda era: era >= 0).fetch(cert, DP)
        if got.era != EPOCH or got.issuer_id != "root":
            raise AssertionError(f"unexpected fetched CRL: era={got.era} issuer={got.issuer_id}")
        return f"fetched CRL era={got.era} issuer={got.issuer_id}"
    b.allow("HONEST-03-valid-crl-fetch", "CRLFetcher.fetch",
            "A valid CRL over an injected transport must be returned.", honest_crl_fetch)

    def honest_authority():
        auth, keys = _two_of_three()
        ch = b"honest-authority-challenge"
        r = auth.authorize(ch, [_proof("a", *keys["a"], ch, era=7),
                                _proof("b", *keys["b"], ch, era=7)])
        if not r.get("authorized") or sorted(r.get("lineages", [])) != ["a", "b"]:
            raise AssertionError(r)
        return f"authorized by {r.get('lineages')}"
    b.allow("HONEST-04-valid-authority", "CompositeAuthority.authorize",
            "Two valid lineage proofs of a 2-of-3 authority must authorize.",
            honest_authority)

    def honest_rotation():
        auth, keys = _two_of_three(epoch=7)
        _, root_cert, _, _ = _new_root()
        ch = root_custody.propose_rotation(root_cert, b"\x11" * 32, b"\x22" * 800,
                                            nonce=b"honest-nonce-1")
        r = root_custody.approve_rotation(auth, ch, [
            _proof("a", *keys["a"], ch, era=7), _proof("b", *keys["b"], ch, era=7)])
        if not r.get("authorized"):
            raise AssertionError(r)
        return "rotation approved by 2 lineages"
    b.allow("HONEST-05-valid-rotation", "root_custody.approve_rotation",
            "A valid 2-of-3 rotation approval must succeed.", honest_rotation)

    def honest_kem():
        kp = KB.generate_keypair()
        ct, ss = KB.encapsulate(kp.public_key)
        got = KB.decapsulate(kp.private_key, ct)
        if got != ss:
            raise AssertionError("roundtrip secret mismatch")
        return f"roundtrip secret {len(got)} bytes"
    b.allow("HONEST-06-kem-roundtrip", "kem_binding.encapsulate/decapsulate",
            "An honest encapsulate/decapsulate roundtrip must agree.", honest_kem)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    b = Battery()
    build(b)
    s = b.summary()
    w = max(len(r["name"]) for r in b.rows)
    print("Bubble PKI red-team battery")
    print(f"{'check'.ljust(w)}  {'surface':<28} expect   action   verdict")
    for r in b.rows:
        print(f"{r['name'].ljust(w)}  {r['surface']:<28} {r['expect']:<8} "
              f"{r['action']:<8} {r['verdict']}")
    print()
    print("SUMMARY: checks={checks} sound={sound} bypass={bypass} error={error} fail={fail}".format(**s))
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"battery": "bubble-pki-redteam", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "totals": s, "passed": b.passed(), "results": b.rows}, f, indent=2)
        print(f"wrote {out}")
    return 0 if b.passed() else 1


if __name__ == "__main__":
    sys.exit(main())
