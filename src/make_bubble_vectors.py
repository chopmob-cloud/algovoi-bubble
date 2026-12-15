# SPDX-License-Identifier: Apache-2.0
"""make_bubble_vectors.py — freeze the Bubble conformance corpus (charter v0.2 P5).

Computes golden vectors under the freeze toolchain (CPython 3.14.7 /
cryptography 50.0.1) and writes bubble_vectors_v1.json beside this script.
The corpus is then replayed on .171: the pinned venv toolchain (51.0.1)
must reproduce every value byte-for-byte; the host toolchain (41.0.7, no
PQC primitives) must report FAIL at the I10 gate, never OK and never skip.

Sandbox reference model only; no live keys are handled here.
"""

import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import era_kdf  # noqa: E402
import sign_binding  # noqa: E402
import shred_intent  # noqa: E402
import bubble_merge  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa  # noqa: E402
import cryptography  # noqa: E402

import datetime  # noqa: E402

HEX = lambda b: b.hex()  # noqa: E731

# ------------------------------------------------------------------ era_kdf

secret = bytes(range(32))
hab = hashlib.sha256(b"habitat-alpha").digest()
ctd = hashlib.sha256(b"ct-alpha").digest()
BASE = dict(suite_id="bubble-hybrid-2026", era=7,
            habitat_digest=hab, mlkem_ct_digest=ctd, purpose="era-key")


def dk(**over):
    kw = dict(BASE)
    kw.update(over)
    return era_kdf.derive_era_key(secret, **kw)


base_key = dk()
era_cases = [{
    "id": "derive_base",
    "in": {"secret_hex": HEX(secret), "suite_id": BASE["suite_id"], "era": 7,
           "habitat_digest_hex": HEX(hab), "mlkem_ct_digest_hex": HEX(ctd),
           "purpose": "era-key"},
    "expect": {"key_hex": HEX(base_key)},
}]

flips = {
    "flip_suite_id": {"suite_id": "bubble-hybrid-2027"},
    "flip_era": {"era": 8},
    "flip_habitat_digest": {"habitat_digest": hashlib.sha256(b"habitat-beta").digest()},
    "flip_mlkem_ct_digest": {"mlkem_ct_digest": hashlib.sha256(b"ct-beta").digest()},
    "flip_purpose": {"purpose": "era-key-v2"},
}
for cid, over in flips.items():
    k = dk(**over)
    assert k != base_key, cid  # E3: every bound field must change the output
    era_cases.append({
        "id": cid,
        "in": {"secret_hex": HEX(secret),
               "suite_id": over.get("suite_id", BASE["suite_id"]),
               "era": over.get("era", 7),
               "habitat_digest_hex": HEX(over.get("habitat_digest", hab)),
               "mlkem_ct_digest_hex": HEX(over.get("mlkem_ct_digest", ctd)),
               "purpose": over.get("purpose", "era-key")},
        "expect": {"key_hex": HEX(k)},
    })

prev = base_key
ratchet_keys = []
for e in (1, 2, 3, 4):
    prev = era_kdf.ratchet_step(prev, e)
    ratchet_keys.append(HEX(prev))
era_cases.append({
    "id": "ratchet_chain_4_eras",
    "in": {"prev_key_hex": HEX(base_key),
           "steps": [{"era": 1}, {"era": 2}, {"era": 3}, {"era": 4}]},
    "expect": {"keys_hex": ratchet_keys},
})

chain = era_kdf.era_key_chain(secret, range(1, 6), suite_id=BASE["suite_id"],
                              habitat_digest=hab, mlkem_ct_digest=ctd,
                              purpose="era-key")
era_cases.append({
    "id": "era_key_chain_5_eras",
    "in": {"secret_hex": HEX(secret), "eras": [1, 2, 3, 4, 5],
           "suite_id": BASE["suite_id"], "habitat_digest_hex": HEX(hab),
           "mlkem_ct_digest_hex": HEX(ctd), "purpose": "era-key"},
    "expect": {"keys_hex": {str(e): HEX(chain[e]) for e in range(1, 6)}},
})

# ------------------------------------------------------------- sign_binding

cls_seed = b"bubble-classical-seed-v0"
pqc_seed = b"bubble-pqc-seed-v0"


def ed_key(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())


ck, pk = ed_key(cls_seed), ed_key(pqc_seed)
payload = hashlib.sha256(b"payload-alpha").digest()
CTX = dict(suite_id="bubble-hybrid-2026", era=7)
cls_sig = sign_binding.sign(ck, payload=payload, **CTX)
pqc_sig = sign_binding.sign(pk, payload=payload, **CTX)

VERIFY_IN = {
    "classical_public_hex": HEX(ck.public_key().public_bytes_raw()),
    "pqc_public_hex": HEX(pk.public_key().public_bytes_raw()),
    "classical_signature_hex": HEX(cls_sig),
    "pqc_signature_hex": HEX(pqc_sig),
    "payload_hex": HEX(payload),
}


def vcase(cid, halves="both", **over):
    i = dict(VERIFY_IN)
    i.update(over)
    i["halves"] = halves
    return {"id": cid, "in": i, "expect": {"result": True}}


sb_cases = [
    {"id": "context_string",
     "in": {"suite_id": "bubble-hybrid-2026", "era": 7},
     "expect": {"context": "bubble-sig-v1|bubble-hybrid-2026|era=7"}},
    {"id": "classical_half",
     "in": {"seed_hex": HEX(cls_seed), "suite_id": "bubble-hybrid-2026",
            "era": 7, "payload_hex": HEX(payload)},
     "expect": {"public_hex": HEX(ck.public_key().public_bytes_raw()),
                "signature_hex": HEX(cls_sig)}},
    {"id": "pqc_half",
     "in": {"seed_hex": HEX(pqc_seed), "suite_id": "bubble-hybrid-2026",
            "era": 7, "payload_hex": HEX(payload)},
     "expect": {"public_hex": HEX(pk.public_key().public_bytes_raw()),
                "signature_hex": HEX(pqc_sig)}},
    {"id": "verify_ok", **{k: v for k, v in
                           [("in", dict(VERIFY_IN, halves="both")),
                            ("expect", {"result": True})]}},
    {"id": "verify_wrong_era",
     "in": dict(VERIFY_IN, era=8, halves="both"),
     "expect": {"result": False}},
    {"id": "verify_wrong_suite",
     "in": dict(VERIFY_IN, suite_id="bubble-hybrid-2027", halves="both"),
     "expect": {"result": False}},
    {"id": "verify_tampered_payload",
     "in": dict(VERIFY_IN, payload_hex=HEX(hashlib.sha256(b"payload-beta").digest()),
                halves="both"),
     "expect": {"result": False}},
    {"id": "bundle_missing_classical",
     "in": dict(VERIFY_IN, halves="no_classical"),
     "expect": {"result": False}},
    {"id": "bundle_missing_pqc",
     "in": dict(VERIFY_IN, halves="no_pqc"),
     "expect": {"result": False}},
    {"id": "bundle_cross_half_replay",
     "in": dict(VERIFY_IN, halves="cross"),
     "expect": {"result": False}},
]

# -------------------------------------------------------------- shred_intent

priv, pub = shred_intent.sandbox_keypair()
PUB_HEX = HEX(pub.public_bytes_raw())
NOW = "2026-12-05T00:00:00+00:00"


_VKEYS = {}


def _vkey(vid):
    """Deterministic per-verifier signing key so corpus signatures freeze
    byte-for-byte (Ed25519 is deterministic). D1 (external review
    2026-12-05): signals only count against registered verifier keys."""
    if vid not in _VKEYS:
        _VKEYS[vid] = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(("bubble-corpus-verifier:" + vid).encode()).digest())
    return _VKEYS[vid]


def sig2(v, vid, od, ledger_id=None):
    kw = {"verifier_id": vid, "verdict": v, "observation_digest": od}
    if ledger_id is not None:
        kw["ledger_id"] = ledger_id
    return shred_intent.sign_signal(_vkey(vid), **kw)


GOOD = [sig2("LEDGER_FAIL", "v-alpha", "aa11", ledger_id="ledger-1"),
        sig2("LEDGER_FAIL", "v-beta", "bb22", ledger_id="ledger-1")]


def mk_intent(iid, era, created, signals=GOOD, grace=7, ledger="ledger-1"):
    return shred_intent.sign_intent(priv, intent_id=iid, era=era,
                                    ledger_id=ledger, signals=signals,
                                    created_at=created, grace_days=grace)


def scase(cid, intents, cancellations=None, destroyed=None, now=NOW,
          action="REFUSE", era=None, count=0, fragments=(), registry=True):
    case = {"id": cid,
            "in": {"pub_hex": PUB_HEX, "intents": intents,
                   "cancellations": cancellations or [],
                   "destroyed_eras": destroyed or [], "now": now},
            "expect": {"action": action, "era": era,
                       "executed_count": count,
                       "reason_fragments": list(fragments)}}
    if registry:
        # D1 (external review 2026-12-05): verifier_registry_hex maps
        # verifier_id -> registered public key, so signal identity is bound
        # cryptographically instead of being a self-declared label.
        case["in"]["verifier_registry_hex"] = {
            vid: HEX(k.public_key().public_bytes_raw())
            for vid, k in sorted(_VKEYS.items())}
    return case


i_exec = mk_intent("i-exec", 7, "2026-11-27T00:00:00+00:00")
bad_sig = dict(i_exec)
raw = bytearray(base64.b64decode(bad_sig["signature"]))
raw[0] ^= 0xFF
bad_sig["signature"] = base64.b64encode(bytes(raw)).decode("ascii")

cancel_signed = shred_intent.sign_cancellation(
    priv, intent_id="i-exec", reason="owner change of mind",
    cancelled_at="2026-12-04T12:00:00+00:00")
cancel_unsigned = {"intent_id": "i-exec", "reason": "owner change of mind",
                   "cancelled_at": "2026-12-04T12:00:00+00:00"}

shred_cases = [
    scase("execute_two_independent_signals", [i_exec],
          action="EXECUTE", era=7, count=1),
    scase("single_signal_no_quorum",
          [mk_intent("i-one", 7, "2026-11-27T00:00:00+00:00",
                     signals=[sig2("LEDGER_FAIL", "v-alpha", "aa11",
                                   ledger_id="ledger-1")])],
          fragments=("no quorum",)),
    scase("same_verifier_twice_no_quorum",
          [mk_intent("i-same", 7, "2026-11-27T00:00:00+00:00",
                     signals=[sig2("LEDGER_FAIL", "v-alpha", "aa11",
                                   ledger_id="ledger-1"),
                              sig2("LEDGER_FAIL", "v-alpha", "bb22",
                                   ledger_id="ledger-1")])],
          fragments=("no quorum",)),
    scase("signals_disagree_on_ledger_refused",
          [mk_intent("i-mixed", 7, "2026-11-27T00:00:00+00:00",
                     signals=[sig2("LEDGER_FAIL", "v-alpha", "aa11",
                                   ledger_id="ledger-1"),
                              sig2("LEDGER_FAIL", "v-beta", "bb22",
                                   ledger_id="ledger-2")])],
          fragments=("disagree on the ledger",)),
    scase("malformed_signal_refused",
          [mk_intent("i-mal", 7, "2026-11-27T00:00:00+00:00",
                     signals=[sig2("OK", "v-alpha", "aa11")])],
          fragments=("malformed signal",)),
    scase("era_list_refused", [mk_intent("i-two-era", [3, 4],
                                         "2026-11-27T00:00:00+00:00")],
          fragments=("exactly one era",)),
    scase("era_zero_refused", [mk_intent("i-zero", 0,
                                         "2026-11-27T00:00:00+00:00")],
          fragments=("positive integer",)),
    scase("grace_still_open", [mk_intent("i-grace", 7,
                                         "2026-12-04T00:00:00+00:00")],
          fragments=("grace window still open",)),
    scase("clock_rewind_suspends", [i_exec], now="2026-11-26T00:00:00+00:00",
          fragments=("clock went backwards",)),
    scase("already_destroyed_refused", [i_exec], destroyed=[7],
          fragments=("already destroyed",)),
    scase("signed_cancellation_blocks", [i_exec],
          cancellations=[cancel_signed],
          fragments=("owner cancellation recorded",)),
    scase("unsigned_cancellation_does_not_veto", [i_exec],
          cancellations=[cancel_unsigned],
          action="EXECUTE", era=7, count=1, fragments=("do not veto",)),
    scase("bad_signature_refused", [bad_sig],
          fragments=("invalid or missing signature",)),
    scase("activation_cap_earliest_wins",
          [mk_intent("i-exec-a", 8, "2026-11-26T00:00:00+00:00"),
           mk_intent("i-exec-b", 7, "2026-11-27T00:00:00+00:00")],
          action="EXECUTE", era=8, count=1, fragments=("activation cap",)),
    scase("unsigned_signals_no_registry_refused",
          [mk_intent("i-unsigned", 7, "2026-11-27T00:00:00+00:00",
                     signals=[{"verifier_id": "v-alpha", "source": "v-alpha",
                               "verdict": "LEDGER_FAIL",
                               "observation_digest": "aa11"},
                              {"verifier_id": "v-beta", "source": "v-beta",
                               "verdict": "LEDGER_FAIL",
                               "observation_digest": "bb22"}])],
          registry=False,
          fragments=("no verifier_registry configured",)),
]

# ------------------------------------------------------------- destroy_order

do_cases = [
    {"id": "fresh_destroy",
     "in": {"store_eras": [5], "envelope_eras": [5], "era": 5},
     "expect": {"status": "COMPLETE",
                "outcomes": ["destroyed", "destroyed"],
                "completed_steps": ["retained_store", "envelope"]}},
    {"id": "store_already_gone",
     "in": {"store_eras": [], "envelope_eras": [5], "era": 5},
     "expect": {"status": "COMPLETE",
                "outcomes": ["already_gone", "destroyed"],
                "completed_steps": ["retained_store", "envelope"]}},
    {"id": "envelope_already_gone",
     "in": {"store_eras": [5], "envelope_eras": [], "era": 5},
     "expect": {"status": "COMPLETE",
                "outcomes": ["destroyed", "already_gone"],
                "completed_steps": ["retained_store", "envelope"]}},
    {"id": "interrupted_between_steps",
     "in": {"store_eras": [5], "envelope_eras": [5], "era": 5,
            "interrupt_after_receipts": 1},
     "expect": {"status": "INCOMPLETE",
                "outcomes": ["destroyed", "INCOMPLETE"],
                "completed_steps": ["retained_store"]}},
    {"id": "resume_does_not_redo",
     "in": {"store_eras": [5], "envelope_eras": [5], "era": 5,
            "interrupt_after_receipts": 1, "resume": True},
     "expect": {"status": "COMPLETE",
                "outcomes": ["already_gone", "destroyed"],
                "completed_steps": ["retained_store", "envelope"]}},
    {"id": "no_restore_api",
     "in": {},
     "expect": {"has_restore_api": False}},
]

# ------------------------------------------------------------ exposure_report

HEAD = {"height": 42, "tail_hash": "ab12cd34"}
er_cases = [
    {"id": "regenerate_kem",
     "in": {"op": "regenerate", "eras": [1, 2, 3], "destroyed": [2],
            "break_kind": "kem"},
     "expect": {"report": {"eras": [1, 2, 3], "destroyed": [2],
                           "break_kind": "kem", "exposed_eras": [1, 3],
                           "exposed_count": 2, "truly_destroyed_count": 1}}},
    {"id": "regenerate_total",
     "in": {"op": "regenerate", "eras": [1, 2, 3], "destroyed": [2],
            "break_kind": "total"},
     "expect": {"report": {"eras": [1, 2, 3], "destroyed": [2],
                           "break_kind": "total", "exposed_eras": [1, 3],
                           "exposed_count": 2, "truly_destroyed_count": 1}}},
    {"id": "unknown_break_kind",
     "in": {"op": "regenerate", "eras": [1], "destroyed": [],
            "break_kind": "rsa"},
     "expect": {"raises": "UnknownBreakKind"}},
    {"id": "consume_fresh_report",
     "in": {"op": "consume", "eras": [1, 2, 3], "destroyed": [2],
            "break_kind": "kem", "chain_head": HEAD,
            "current_chain_head": HEAD, "current_destroyed": [2]},
     "expect": {"passes": True}},
    {"id": "consume_stale_head",
     "in": {"op": "consume", "eras": [1, 2, 3], "destroyed": [2],
            "break_kind": "kem", "chain_head": HEAD,
            "current_chain_head": {"height": 43, "tail_hash": "ff00"},
            "current_destroyed": [2]},
     "expect": {"raises": "StaleReport"}},
    {"id": "consume_stale_destroyed_set",
     "in": {"op": "consume", "eras": [1, 2, 3], "destroyed": [2],
            "break_kind": "kem", "chain_head": HEAD,
            "current_chain_head": HEAD, "current_destroyed": [2, 3]},
     "expect": {"raises": "StaleReport"}},
    {"id": "validate_tampered_count",
     "in": {"op": "validate",
            "report": {"eras": [1, 2, 3], "destroyed": [2],
                       "break_kind": "kem", "exposed_eras": [1, 3],
                       "exposed_count": 99,
                       "truly_destroyed_count": 1}},
     "expect": {"raises": "TamperedReport"}},
    {"id": "make_report_bad_head",
     "in": {"op": "make_report", "eras": [1], "destroyed": [],
            "break_kind": "total", "chain_head": {"height": 1}},
     "expect": {"raises": "ValueError"}},
]

# -------------------------------------------------------------------- canary


def _throw():
    raise __import__("canary").EraDestroyed("gone")


ca_cases = [
    {"id": "refused_absent_proves",
     "in": {"era": 7, "open": "refuse", "key_file_exists": False},
     "expect": {"open_attempt": "REFUSED", "proof_valid": True,
                "refusal_detail": "EraDestroyed: gone"}},
    {"id": "exposed_disproves",
     "in": {"era": 7, "open": "expose", "key_file_exists": False},
     "expect": {"open_attempt": "EXPOSED", "proof_valid": False,
                "refusal_detail": None}},
    {"id": "refused_but_key_present",
     "in": {"era": 7, "open": "refuse", "key_file_exists": True},
     "expect": {"open_attempt": "REFUSED", "proof_valid": False}},
    {"id": "prove_all_proven",
     "in": {"destroyed_eras": [1, 2], "open": "refuse",
            "key_file_exists": False},
     "expect": {"all_proven": True, "n_records": 2}},
    {"id": "prove_all_one_exposed",
     "in": {"destroyed_eras": [1, 2],
            "open_by_era": {"1": "refuse", "2": "expose"},
            "key_file_exists": False},
     "expect": {"all_proven": False, "n_records": 2}},
]

# ------------------------------------------------------------ suite_registry

sr_cases = [
    {"id": "negotiate_by_window",
     "in": {"suites": [{"suite_id": "s-a", "window": [1, 10]},
                       {"suite_id": "s-b", "window": [11, 20]}],
            "ops": [{"op": "negotiate", "era": 5},
                    {"op": "negotiate", "era": 15},
                    {"op": "negotiate", "era": 99},
                    {"op": "get", "suite_id": "s-zz"}]},
     "expect": [{"suite_id": "s-a"}, {"suite_id": "s-b"},
                {"raises": "NoSuiteForEra"}, {"raises": "UnknownSuite"}]},
    {"id": "shred_is_permanent",
     "in": {"suites": [{"suite_id": "s-a", "window": [1, 10]}],
            "ops": [{"op": "shred", "suite_id": "s-a"},
                    {"op": "negotiate", "era": 5},
                    {"op": "adopt", "suite_id": "s-a", "era": 5}]},
     "expect": [{"ok": True}, {"raises": "NoSuiteForEra"},
                {"raises": "ResurrectionRefused"}]},
    {"id": "adopt_outside_window_refused",
     "in": {"suites": [{"suite_id": "s-b", "window": [11, 20]}],
            "ops": [{"op": "adopt", "suite_id": "s-b", "era": 5}]},
     "expect": [{"raises": "ValueError"}]},
    {"id": "measure_within_budget",
     "in": {"step_cost_s": 0.0, "eras": [1, 2, 3], "budget_s": 15},
     "expect": {"steps": 3, "measured": True, "budget_s": 15}},
    {"id": "measure_over_budget_exceeded",
     "in": {"step_cost_s": 0.05, "eras": [1, 2, 3, 4], "budget_s": 0.001},
     "expect": {"raises": "CostBudgetExceeded"}},
]

# ----------------------------------------------------------- migration_window

mw_cases = [
    {"id": "open_window_verifies_both",
     "in": {"old": "ml-dsa-65", "new": "ml-dsa-87", "conformance_ok": False},
     "expect": {"verify": {"ml-dsa-65": "ml-dsa-65",
                           "ml-dsa-87": "ml-dsa-87"},
                "verify_third_raises": "WindowNotClosed",
                "close_raises": "ConformanceRequired",
                "state": {"old": "ml-dsa-65", "new": "ml-dsa-87",
                          "conformance_ok": False, "open": True,
                          "closed_at_era": None}}},
    {"id": "close_requires_conformance_then_deprecates",
     "in": {"old": "ml-dsa-65", "new": "ml-dsa-87", "conformance_ok": True,
            "close_era": 9},
     "expect": {"state_after_close": {"old": "ml-dsa-65", "new": "ml-dsa-87",
                                      "conformance_ok": True, "open": False,
                                      "closed_at_era": 9},
                "verify_old_raises": "OldAlgorithmRefused",
                "verify_new": "ml-dsa-87",
                "verify_third_raises": "WindowNotClosed"}},
    {"id": "same_algorithm_refused",
     "in": {"old": "ml-dsa-65", "new": "ml-dsa-65"},
     "expect": {"init_raises": "ValueError"}},
]

# --------------------------------------------------------------- bubble_merge

fp = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()[:32]  # noqa: E731

LIN_A = {"root": "root-alpha", "path": ["k1", "k2"], "window": 10}
LIN_B = {"root": "root-alpha", "path": ["k1", "k3"], "window": 20}
ERAS_A = {"1": "00112233", "2": "44556677", "3": "8899aabb"}
ERAS_B = {"2": "44556677", "3": "8899aabb", "4": "ccddeeff"}


def bub(lineage=None, index=None, eras=None):
    return {"lineage": lineage, "index": index, "eras": eras}


bm_cases = [
    {"id": "clash_unrelated_roots",
     "in": {"op": "clash",
            "a": bub(LIN_A), "b": bub({"root": "root-beta", "path": ["k1", "k2"],
                                       "window": 10})},
     "expect": {"related": False, "kind": "unrelated",
                "reason_fragments": ["different roots"]}},
    {"id": "clash_same_root_divergent",
     "in": {"op": "clash",
            "a": bub({"root": "root-alpha", "path": ["k1"], "window": 10}),
            "b": bub({"root": "root-alpha", "path": ["k2"], "window": 10})},
     "expect": {"related": False, "kind": "unrelated",
                "reason_fragments": ["no shared key"]}},
    {"id": "clash_sibling",
     "in": {"op": "clash", "a": bub(LIN_A), "b": bub(LIN_B)},
     "expect": {"related": True, "kind": "sibling", "common_prefix": 1}},
    {"id": "clash_ancestor",
     "in": {"op": "clash", "a": bub(LIN_A),
            "b": bub({"root": "root-alpha", "path": ["k1"], "window": 20})},
     "expect": {"related": True, "kind": "ancestor", "common_prefix": 1}},
    {"id": "clash_same",
     "in": {"op": "clash", "a": bub(LIN_A), "b": bub(dict(LIN_A))},
     "expect": {"related": True, "kind": "same", "common_prefix": 2}},
    {"id": "merge_sibling_destruction_wins",
     "in": {"op": "merge", "a": bub(LIN_A, {"destroyed": [2]}, ERAS_A),
            "b": bub(LIN_B, None, ERAS_B)},
     "expect": {"relationship": "sibling", "window": 10, "shared": [3],
                "single_parent": {"k2": [1], "k3": [4]},
                "tombstoned": [2], "alive": [1, 3, 4],
                "stronger_by": "1 era(s) now require both lineages' keys",
                "requires": {"3": [fp("k2"), fp("k3")], "1": [fp("k2")],
                             "4": [fp("k3")]},
                "index_json": {"destroyed": [2],
                               "tombstoned_by": {"2": ["a"]},
                               "requires": {"3": [fp("k2"), fp("k3")],
                                            "1": [fp("k2")],
                                            "4": [fp("k3")]},
                               "window": 10},
                "era_files": {"000000000001": "00112233",
                              "000000000003": "8899aabb",
                              "000000000004": "ccddeeff"},
                "lineage_json": {"root": "root-alpha",
                                 "path": ["k1", "merge:" + fp("k2k3")],
                                 "window": 10,
                                 "merged_from": [
                                     {"path": ["k1", "k2"], "window": 10,
                                      "eras": [1, 2, 3]},
                                     {"path": ["k1", "k3"], "window": 20,
                                      "eras": [2, 3, 4]}],
                                 "relationship": "sibling"}}},
    {"id": "merge_unrelated_refused",
     "in": {"op": "merge", "a": bub(LIN_A),
            "b": bub({"root": "root-beta", "path": ["k1", "k2"],
                      "window": 10})},
     "expect": {"raises": "MergeError",
                "reason_fragments": ["different roots"]}},
    {"id": "merge_into_existing_refused",
     "in": {"op": "merge", "out_exists": True,
            "a": bub(LIN_A, None, ERAS_A), "b": bub(LIN_B, None, ERAS_B)},
     "expect": {"raises": "MergeError",
                "reason_fragments": ["refusing to merge into an existing"]}},
    {"id": "lineage_missing_refused",
     "in": {"op": "clash", "a": bub(None), "b": bub(LIN_B)},
     "expect": {"raises": "MergeError",
                "reason_fragments": ["no lineage record"]}},
]

# -------------------------------------------------------------------- pqc_kat

mk = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(range(64)))
ms = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
ed_seed = hashlib.sha256(b"bubble-conform-ed-seed").digest()
edk = Ed25519PrivateKey.from_private_bytes(ed_seed)
ed_sig = edk.sign(b"bubble-conform-msg")

pqc_cases = [
    {"id": "mlkem768_seeded_key",
     "in": {"primitive": "ml-kem-768", "seed_hex": HEX(bytes(range(64)))},
     "expect": {"public_hex": HEX(mk.public_key().public_bytes_raw())}},
    {"id": "mlkem768_encaps_roundtrip",
     "in": {"primitive": "ml-kem-768", "seed_hex": HEX(bytes(range(64)))},
     "expect": {"ss_len": 32, "ct_len": 1088, "roundtrip": True}},
    {"id": "mlkem768_seed_length_enforced",
     "in": {"primitive": "ml-kem-768", "seed_hex": HEX(bytes(range(32)))},
     "expect": {"raises": "ValueError"}},
    {"id": "mldsa65_seeded_key",
     "in": {"primitive": "ml-dsa-65", "seed_hex": HEX(bytes(range(32)))},
     "expect": {"public_hex": HEX(ms.public_key().public_bytes_raw())}},
    {"id": "mldsa65_sign_verify",
     "in": {"primitive": "ml-dsa-65", "seed_hex": HEX(bytes(range(32))),
            "message": "bubble-conform-msg"},
     "expect": {"sign_verify": True, "tampered_message": False,
                "tampered_signature": False}},
    {"id": "ed25519_seeded_key",
     "in": {"primitive": "ed25519", "seed_hex": HEX(ed_seed)},
     "expect": {"public_hex": HEX(edk.public_key().public_bytes_raw()),
                "signature_hex": HEX(ed_sig), "verify": True,
                "tampered": False}},
]

# ----------------------------------------------------------------- A2 hybrid_sig
# Real hybrid P2 upgrade (2026-12-05): the PQC half is a genuine
# ML-DSA-65 key. Rule 3: freeze seed->public-key bytes and verdicts
# ONLY — ML-DSA signature bytes are randomized and are never frozen.

h_classical_seed = hashlib.sha256(b"bubble-hybrid-classical-seed-v1").digest()
h_pqc_seed = hashlib.sha256(b"bubble-hybrid-pqc-seed-v1").digest()
h_payload = hashlib.sha256(b"bubble-hybrid-payload-v1").digest()
h_ck = Ed25519PrivateKey.from_private_bytes(h_classical_seed)
h_pk = mldsa.MLDSA65PrivateKey.from_seed_bytes(h_pqc_seed)
h_suite, h_era = "bubble-hybrid-2026", 7

_h_bundle = sign_binding.bundle_for(classical_key=h_ck, pqc_key=h_pk,
                                    suite_id=h_suite, era=h_era,
                                    payload=h_payload)
assert _h_bundle.verify(classical_public_key=h_ck.public_key(),
                        pqc_public_key=h_pk.public_key(),
                        suite_id=h_suite, era=h_era, payload=h_payload) is True
assert sign_binding.verify(h_ck.public_key(), _h_bundle.pqc_sig,
                           suite_id=h_suite, era=h_era,
                           payload=h_payload) is False
assert sign_binding.verify(h_pk.public_key(), _h_bundle.classical_sig,
                           suite_id=h_suite, era=h_era,
                           payload=h_payload) is False


def _hcase(cid, variant, verdict, **in_over):
    i = {"classical_seed_hex": HEX(h_classical_seed),
         "pqc_seed_hex": HEX(h_pqc_seed),
         "suite_id": h_suite, "era": h_era, "payload_hex": HEX(h_payload)}
    i.update(in_over)
    return {"id": cid, "in": i, "expect": {"variant": variant, "verdict": verdict}}


hybrid_cases = [
    {"id": "hybrid_seeded_keys",
     "in": {"classical_seed_hex": HEX(h_classical_seed),
            "pqc_seed_hex": HEX(h_pqc_seed)},
     "expect": {"classical_public_hex": HEX(h_ck.public_key().public_bytes_raw()),
                "pqc_public_hex": HEX(h_pk.public_key().public_bytes_raw())}},
    _hcase("hybrid_roundtrip_verdict", "verify", True),
    _hcase("hybrid_wrong_era_refused", "wrong_era", False),
    _hcase("hybrid_wrong_suite_refused", "wrong_suite", False),
    _hcase("hybrid_tampered_payload_refused", "tampered_payload", False),
    _hcase("hybrid_pqc_half_not_replayable_as_classical",
           "cross_pqc_as_classical", False),
    _hcase("hybrid_classical_half_not_replayable_as_pqc",
           "cross_classical_as_pqc", False),
    _hcase("hybrid_missing_pqc_half_refused", "missing_pqc", False),
    _hcase("hybrid_missing_classical_half_refused", "missing_classical", False),
    _hcase("hybrid_tampered_pqc_half_refused", "tampered_pqc_sig", False),
    {"id": "hybrid_seed_length_enforced",
     "in": {"classical_seed_hex": HEX(h_classical_seed),
            "pqc_seed_hex": HEX(bytes(range(31)))},
     "expect": {"raises": "ValueError"}},
]

corpus = {
    "note": ("FROZEN golden vectors for the Bubble framework (charter v0.2 "
             "P5, corpus v3 — A2 real-hybrid P2 upgrade (ML-DSA-65 + "
             "Ed25519); v2 lineage: D1 signed signals with "
             "verifier_registry_hex; hardened era-KDF info encoding). "
             "Generated under the freeze toolchain and replayed on .171: the "
             "pinned venv toolchain must reproduce every value byte-for-byte; a "
             "toolchain that cannot import a required primitive reports FAIL "
             "at the I10 gate, never OK and never skip."),
    "frozen_under": {"python": sys.version.split()[0],
                     "cryptography": cryptography.__version__,
                     "generated_at": datetime.datetime.now(
                         datetime.timezone.utc).isoformat(timespec="seconds")},
    "required_primitives": ["ml-kem-768", "ml-dsa-65", "ed25519", "hkdf-sha256"],
    "families": {
        "era_kdf": era_cases,
        "sign_binding": sb_cases,
        "shred_intent": shred_cases,
        "destroy_order": do_cases,
        "exposure_report": er_cases,
        "canary": ca_cases,
        "suite_registry": sr_cases,
        "migration_window": mw_cases,
        "bubble_merge": bm_cases,
        "pqc_kat": pqc_cases,
        "hybrid_sig": hybrid_cases,
    },
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "bubble_vectors_v3.json")
with open(out, "w", encoding="utf-8") as fh:
    json.dump(corpus, fh, indent=1, sort_keys=False)
print("wrote", out)
print("families:", {k: len(v) for k, v in corpus["families"].items()})
print("total cases:", sum(len(v) for v in corpus["families"].values()))