# SPDX-License-Identifier: Apache-2.0
"""bubble_conform.py — Bubble conformance runner (charter v0.2 P5, I10 gate).

Replays the frozen corpus bubble_vectors_v3.json against the deployed
reference modules. Exits 0 only if every vector matches. Under I10 a run is
VALID only when all required primitives are present: a toolchain that cannot
import them reports FAIL (exit 2) — never OK, never skip.

Exit codes: 0 = gate OK and all vectors match; 1 = vector mismatch;
2 = I10 gate FAIL (missing/unusable primitive) or an unreadable corpus.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def _default_corpus() -> str:
    """Locate the corpus in either layout.

    The private flat tree keeps it beside this module under ``src/``; the
    published tree keeps it in ``vectors/`` one level up.  Returning the flat
    path unconditionally made the documented bare command fail with a
    FileNotFoundError in the published layout.
    """
    candidates = (
        os.path.join(HERE, "bubble_vectors_v3.json"),
        os.path.join(os.path.dirname(HERE), "vectors", "bubble_vectors_v3.json"),
    )
    for path in candidates:
        if os.path.isfile(path):
            return path
    return candidates[-1]

import era_kdf as EK  # noqa: E402
import sign_binding as SB  # noqa: E402
import shred_intent as SI  # noqa: E402
import destroy_order as DO  # noqa: E402
import exposure_report as ER  # noqa: E402
import canary as CA  # noqa: E402
import suite_registry as SR  # noqa: E402
import migration_window as MW  # noqa: E402
import bubble_merge as BM  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey, Ed25519PublicKey,
)

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
except ImportError:  # I10: host without PQC must reach the gate, not crash
    mlkem = None
    mldsa = None

import cryptography  # noqa: E402

H = bytes.fromhex


def _exc(exc):
    return type(exc).__name__


# ------------------------------------------------------------------ I10 gate


def check_gate(required):
    """Return (ok, missing). Never raises: every failure mode is a report."""
    missing = []
    if not required:
        return (False, ["no required_primitives declared"])
    for name in required:
        try:
            if name == "ml-kem-768":
                if mlkem is None:
                    raise ImportError("mlkem module absent")
                kp = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(range(64)))
                if len(kp.public_key().public_bytes_raw()) != 1184:
                    raise ValueError("ML-KEM-768 public key length wrong")
            elif name == "ml-dsa-65":
                if mldsa is None:
                    raise ImportError("mldsa module absent")
                sp = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
                if len(sp.public_key().public_bytes_raw()) != 1952:
                    raise ValueError("ML-DSA-65 public key length wrong")
            elif name == "ed25519":
                k = Ed25519PrivateKey.from_private_bytes(
                    hashlib.sha256(b"gate").digest())
                s = k.sign(b"gate")
                k.public_key().verify(s, b"gate")
            elif name == "hkdf-sha256":
                key = EK.derive_era_key(b"gate", suite_id="g", era=1,
                                        habitat_digest=b"h",
                                        mlkem_ct_digest=b"c", purpose="p")
                if len(key) != 32:
                    raise ValueError("HKDF-SHA256 output length wrong")
            else:
                missing.append(f"{name} (unknown primitive)")
                continue
        except Exception as exc:  # noqa: BLE001 — the gate reports, never raises
            missing.append(f"{name} ({_exc(exc)}: {exc})")
    return (not missing), missing


# ------------------------------------------------------------- family replays


def replay_era_kdf(case):
    i, e = case["in"], case["expect"]
    if "steps" in i:
        prev = H(i["prev_key_hex"])
        got = []
        for step in i["steps"]:
            prev = EK.ratchet_step(prev, step["era"],
                                   step.get("purpose", "era"))
            got.append(prev.hex())
        if got != e["keys_hex"]:
            return False, f"ratchet chain {got} != {e['keys_hex']}"
        return True, ""
    if "eras" in i and isinstance(e.get("keys_hex"), dict):
        chain = EK.era_key_chain(H(i["secret_hex"]),
                                 range(i["eras"][0], i["eras"][-1] + 1),
                                 suite_id=i["suite_id"],
                                 habitat_digest=H(i["habitat_digest_hex"]),
                                 mlkem_ct_digest=H(i["mlkem_ct_digest_hex"]),
                                 purpose=i["purpose"])
        got = {str(k): v.hex() for k, v in chain.items()}
        if got != e["keys_hex"]:
            return False, f"chain {got} != {e['keys_hex']}"
        return True, ""
    key = EK.derive_era_key(H(i["secret_hex"]), suite_id=i["suite_id"],
                            era=i["era"],
                            habitat_digest=H(i["habitat_digest_hex"]),
                            mlkem_ct_digest=H(i["mlkem_ct_digest_hex"]),
                            purpose=i["purpose"])
    if key.hex() != e["key_hex"]:
        return False, f"key {key.hex()} != {e['key_hex']}"
    return True, ""


def replay_sign_binding(case):
    i, e = case["in"], case["expect"]
    if case["id"] == "context_string":
        got = SB.context_string(suite_id=i["suite_id"], era=i["era"])
        if got != e["context"]:
            return False, f"context {got!r} != {e['context']!r}"
        return True, ""
    if "seed_hex" in i and "signature_hex" in e:
        key = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(H(i["seed_hex"])).digest())
        sig = SB.sign(key, suite_id=i["suite_id"], era=i["era"],
                      payload=H(i["payload_hex"]))
        pub_hex = key.public_key().public_bytes_raw().hex()
        if pub_hex != e["public_hex"]:
            return False, f"public {pub_hex} != {e['public_hex']}"
        if sig.hex() != e["signature_hex"]:
            return False, f"signature {sig.hex()} != {e['signature_hex']}"
        return True, ""
    # verification verdicts via SignatureBundle
    halves = i["halves"]
    cls = H(i["classical_signature_hex"]) if halves != "no_classical" else None
    if halves == "cross":
        cls = H(i["pqc_signature_hex"])
    pqc = H(i["pqc_signature_hex"]) if halves != "no_pqc" else None
    bundle = SB.SignatureBundle(cls, pqc)
    result = bundle.verify(
        classical_public_key=Ed25519PublicKey.from_public_bytes(
            H(i["classical_public_hex"])),
        pqc_public_key=Ed25519PublicKey.from_public_bytes(
            H(i["pqc_public_hex"])),
        suite_id=i.get("suite_id", "bubble-hybrid-2026"),
        era=i.get("era", 7),
        payload=H(i["payload_hex"]))
    if result != e["result"]:
        return False, f"verify {result} != {e['result']}"
    return True, ""


def replay_shred_intent(case):
    i, e = case["in"], case["expect"]
    pub = Ed25519PublicKey.from_public_bytes(H(i["pub_hex"]))
    reg = None
    if i.get("verifier_registry_hex"):
        # D1 (external review 2026-12-05): signals only count against
        # registered verifier keys; the corpus carries the registry.
        reg = {vid: Ed25519PublicKey.from_public_bytes(H(h))
               for vid, h in i["verifier_registry_hex"].items()}
    out = SI.evaluate(i["intents"], i["cancellations"],
                      set(i["destroyed_eras"]), i["now"], pub,
                      verifier_registry=reg)
    if out["action"] != e["action"]:
        return False, f"action {out['action']} != {e['action']}"
    if out["era"] != e["era"]:
        return False, f"era {out['era']} != {e['era']}"
    if out["executed_count"] != e["executed_count"]:
        return False, f"executed_count {out['executed_count']} != {e['executed_count']}"
    blob = " | ".join(out["reasons"])
    for frag in e["reason_fragments"]:
        if frag not in blob:
            return False, f"reason fragment {frag!r} not in {blob!r}"
    return True, ""


def replay_destroy_order(case):
    i, e = case["in"], case["expect"]
    if "has_restore_api" in e:
        got = DO.has_restore_api(sys.modules["destroy_order"])
        if got != e["has_restore_api"]:
            return False, f"has_restore_api {got} != {e['has_restore_api']}"
        return True, ""

    store = DO.Store()
    for era in i["store_eras"]:
        store.seal(era, b"k")
    envelope = DO.Envelope()
    for era in i["envelope_eras"]:
        envelope.seal(era, b"blob")

    def run_once(interrupt):
        cb = None
        if interrupt:
            count = [0]

            def cb(r):  # noqa: E301
                count[0] += 1
                if count[0] == i["interrupt_after_receipts"]:
                    raise RuntimeError("injected interruption")
        return DO.execute_destroy(store, envelope, i["era"], runner=cb)

    if i.get("resume"):
        run_once(True)   # interrupted pass: store destroyed, envelope intact
        first = run_once(False)  # resume must skip the completed step
    else:
        first = run_once("interrupt_after_receipts" in i)
    if first["status"] != e["status"]:
        return False, f"status {first['status']} != {e['status']}"
    got_outcomes = [r["outcome"] for r in first["receipts"]]
    if got_outcomes != e["outcomes"]:
        return False, f"outcomes {got_outcomes} != {e['outcomes']}"
    if first["completed_steps"] != e["completed_steps"]:
        return False, f"completed {first['completed_steps']} != {e['completed_steps']}"
    return True, ""


def replay_exposure_report(case):
    i, e = case["in"], case["expect"]
    op = i["op"]
    try:
        if op == "regenerate":
            got = ER.regenerate(eras=set(i["eras"]),
                                destroyed=set(i["destroyed"]),
                                break_kind=i["break_kind"])
        elif op == "make_report":
            got = ER.make_report(eras=set(i["eras"]),
                                 destroyed=set(i["destroyed"]),
                                 break_kind=i["break_kind"],
                                 chain_head=i["chain_head"])
        elif op == "consume":
            report = ER.make_report(eras=set(i["eras"]),
                                    destroyed=set(i["destroyed"]),
                                    break_kind=i["break_kind"],
                                    chain_head=i["chain_head"])
            ER.consume(report, current_chain_head=i["current_chain_head"],
                       current_destroyed=set(i["current_destroyed"]))
            got = {"passes": True}
        elif op == "validate":
            ER.validate(i["report"])
            got = {"passes": True}
        else:
            return False, f"unknown op {op!r}"
    except Exception as exc:  # noqa: BLE001
        want = e.get("raises")
        if want and _exc(exc) == want:
            return True, ""
        return False, f"raised {_exc(exc)} ({exc}), expected {want}"
    if "raises" in e:
        return False, f"expected {e['raises']} but call succeeded"
    if op == "regenerate" and got != e["report"]:
        return False, f"report {got} != {e['report']}"
    return True, ""


def replay_canary(case):
    i, e = case["in"], case["expect"]

    def make_open(behavior):
        if behavior == "refuse":
            def op():
                raise CA.EraDestroyed("gone")
            return op
        return lambda: b"plaintext"

    if "destroyed_eras" in i:
        per_era = i.get("open_by_era", {})
        records = CA.prove_all_destroyed_eras(
            destroyed_eras=i["destroyed_eras"],
            canary_for=lambda era: make_open(per_era.get(str(era), i.get("open", True))),
            key_file_exists=lambda era: (
                i["key_file_exists"].get(str(era), False)
                if isinstance(i["key_file_exists"], dict)
                else i["key_file_exists"]))
        if records["all_proven"] != e["all_proven"]:
            return False, f"all_proven {records['all_proven']} != {e['all_proven']}"
        if len(records["records"]) != e["n_records"]:
            return False, f"n_records {len(records['records'])} != {e['n_records']}"
        return True, ""

    record = CA.prove_erasure(era=i["era"], open_canary=make_open(i["open"]),
                              key_file_exists=i["key_file_exists"])
    if record["open_attempt"] != e["open_attempt"]:
        return False, f"open_attempt {record['open_attempt']} != {e['open_attempt']}"
    if record["proof_valid"] != e["proof_valid"]:
        return False, f"proof_valid {record['proof_valid']} != {e['proof_valid']}"
    if "refusal_detail" in e and record["refusal_detail"] != e["refusal_detail"]:
        return False, f"refusal_detail {record['refusal_detail']!r} != {e['refusal_detail']!r}"
    return True, ""


def replay_suite_registry(case):
    i, e = case["in"], case["expect"]
    if "ops" in i:
        reg = SR.Registry()
        for s in i["suites"]:
            reg.register(SR.Suite(s["suite_id"],
                                  step_cost_s=s.get("step_cost_s", 0.0),
                                  window=tuple(s["window"]) if s.get("window") else None))
        for op, expect in zip(i["ops"], e):
            try:
                kind = op["op"]
                if kind == "negotiate":
                    got = {"suite_id": reg.negotiate(op["era"]).suite_id}
                elif kind == "get":
                    got = {"suite_id": reg.get(op["suite_id"]).suite_id}
                elif kind == "shred":
                    reg.shred(op["suite_id"])
                    got = {"ok": True}
                elif kind == "adopt":
                    got = {"suite_id": reg.adopt(op["suite_id"], op["era"]).suite_id}
                else:
                    return False, f"unknown op {kind!r}"
            except Exception as exc:  # noqa: BLE001
                if "raises" in expect and _exc(exc) == expect["raises"]:
                    continue
                return False, f"op {op} raised {_exc(exc)} ({exc})"
            if "raises" in expect:
                return False, f"op {op} expected {expect['raises']} but succeeded ({got})"
            if got != expect:
                return False, f"op {op} got {got} != {expect}"
        return True, ""
    # measure_ratchet_cost path
    suite = SR.Suite("s-m", step_cost_s=i["step_cost_s"])
    try:
        out = SR.measure_ratchet_cost(suite, range(i["eras"][0], i["eras"][-1] + 1),
                                      budget_s=i["budget_s"])
    except Exception as exc:  # noqa: BLE001
        if "raises" in e and _exc(exc) == e["raises"]:
            return True, ""
        return False, f"raised {_exc(exc)} ({exc})"
    if "raises" in e:
        return False, f"expected {e['raises']} but measured {out}"
    for k, v in e.items():
        if out[k] != v:
            return False, f"{k} {out[k]} != {v}"
    return True, ""


def replay_migration_window(case):
    i, e = case["in"], case["expect"]
    try:
        w = MW.MigrationWindow(old=i["old"], new=i["new"],
                               conformance_ok=i.get("conformance_ok", False))
    except Exception as exc:  # noqa: BLE001
        if "init_raises" in e and _exc(exc) == e["init_raises"]:
            return True, ""
        return False, f"init raised {_exc(exc)} ({exc})"
    if "init_raises" in e:
        return False, f"expected {e['init_raises']} but window opened"
    if "close_raises" in e:
        try:
            w.close(era=9)
        except Exception as exc:  # noqa: BLE001
            if _exc(exc) != e["close_raises"]:
                return False, f"close raised {_exc(exc)} != {e['close_raises']}"
        else:
            return False, f"expected {e['close_raises']} but close succeeded"
    if "close_era" in i:
        w.close(era=i["close_era"])
    if "state" in e and w.state() != e["state"]:
        return False, f"state {w.state()} != {e['state']}"
    if "state_after_close" in e and w.state() != e["state_after_close"]:
        return False, f"state after close {w.state()} != {e['state_after_close']}"
    # positive verdicts, evaluated in the CURRENT state (post-close if applicable)
    checks = []
    if "verify" in e:
        checks.extend(e["verify"].items())
    if "verify_new" in e:
        checks.append(("ml-dsa-87", e["verify_new"]))
    for algo, want in checks:
        got = w.verify(algo)
        if got != want:
            return False, f"verify({algo}) = {got} != {want}"
    for label, algo in (("verify_third_raises", "ml-dsa-44"),
                        ("verify_old_raises", i["old"])):
        if label not in e:
            continue
        try:
            got = w.verify(algo)
        except Exception as exc:  # noqa: BLE001
            if _exc(exc) != e[label]:
                return False, f"{label}: raised {_exc(exc)} != {e[label]}"
            continue
        return False, f"{label}: expected {e[label]} but got {got}"
    return True, ""


def _merge_authority(a_dir: str, b_dir: str, case_id: str, out_dir: str):
    """Present a valid k-of-n approval for one merge vector.

    The corpus predates the authority gate and stays byte-frozen, so the
    harness supplies the approval a conforming merge must accept: two
    lineages sign the canonical merge challenge under a nonce derived from
    the vector id, in a fixed authentic era.  Returns
    (authority, proofs, nonce), or (None, (), None) when the hybrid toolchain
    is absent — the gate's primitive check fails the run before replay ever
    matters, and an ungated merge() refuses for want of approval.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
    except ImportError:
        return None, (), None
    from bubble_pki import FixedEpochSource
    from composite_authority import (AUTHORITY_SUITE, AuthorityProof,
                                     CompositeAuthority, Lineage)
    import sign_binding
    era = 7
    nonce = f"conform:{case_id}".encode("utf-8")
    names = ("conform-a", "conform-b")
    keys = [(Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())
            for _ in names]
    lineages = [Lineage(lineage_id=n,
                        classical_pk=ed.public_key().public_bytes_raw(),
                        pqc_pk=ml.public_key().public_bytes_raw())
                for n, (ed, ml) in zip(names, keys)]
    auth = CompositeAuthority(lineages=lineages, threshold=2,
                              epoch_source=FixedEpochSource(era))
    challenge = BM.merge_challenge(a_dir, b_dir, nonce, out_dir=out_dir)
    proofs = []
    for n, (ed, ml) in zip(names, keys):
        bundle = sign_binding.bundle_for(classical_key=ed, pqc_key=ml,
                                         suite_id=AUTHORITY_SUITE, era=era,
                                         payload=challenge)
        assert bundle.classical_sig is not None and bundle.pqc_sig is not None, \
            "bundle_for always produces both halves of the hybrid signature"
        proofs.append(AuthorityProof(lineage_id=n,
                                     classical_sig=bundle.classical_sig,
                                     pqc_sig=bundle.pqc_sig))
    return auth, proofs, nonce


def replay_bubble_merge(case):
    i, e = case["in"], case["expect"]
    tmp = tempfile.mkdtemp(prefix="bm-")
    dirs = {}
    for side in ("a", "b"):
        spec = i[side]
        d = os.path.join(tmp, side)
        os.makedirs(d)
        if spec.get("lineage"):
            with open(os.path.join(d, "lineage.json"), "w") as fh:
                json.dump(spec["lineage"], fh)
        if spec.get("index"):
            with open(os.path.join(d, "index.json"), "w") as fh:
                json.dump(spec["index"], fh)
        for name, hexstr in (spec.get("eras") or {}).items():
            with open(os.path.join(d, str(name)), "wb") as fh:
                fh.write(H(hexstr))
        dirs[side] = d
    out_dir = os.path.join(tmp, "out")
    if i.get("out_exists"):
        os.makedirs(out_dir)

    def do_clash():
        return BM.clash(dirs["a"], dirs["b"])

    def do_merge():
        rel = BM.clash(dirs["a"], dirs["b"])
        if not rel["related"]:
            # The refusal must come from merge() itself, ungated.
            return BM.merge(dirs["a"], dirs["b"], out_dir)
        auth, proofs, nonce = _merge_authority(dirs["a"], dirs["b"],
                                               case.get("id", "vector"), out_dir)
        if auth is None:
            return BM.merge(dirs["a"], dirs["b"], out_dir)
        return BM.merge(dirs["a"], dirs["b"], out_dir, authority=auth,
                        proofs=proofs, nonce=nonce)

    try:
        if i["op"] == "clash":
            got = do_clash()
        else:
            got = do_merge()
    except Exception as exc:  # noqa: BLE001
        if "raises" in e and _exc(exc) == e["raises"]:
            blob = str(exc)
            for frag in e.get("reason_fragments", []):
                if frag not in blob:
                    return False, f"fragment {frag!r} not in {blob!r}"
            return True, ""
        return False, f"raised {_exc(exc)} ({exc}), expected {e.get('raises')}"
    if "raises" in e:
        return False, f"expected {e['raises']} but call succeeded"
    if i["op"] == "clash":
        for k in ("related", "kind", "common_prefix"):
            if k in e and got.get(k) != e[k]:
                return False, f"{k} {got.get(k)} != {e[k]}"
        blob = got.get("reason", "")
        for frag in e.get("reason_fragments", []):
            if frag not in blob:
                return False, f"fragment {frag!r} not in {blob!r}"
        return True, ""
    # merge result checks (requires/index_json/lineage_json are checked via the files)
    for k, v in e.items():
        if k in ("era_files", "index_json", "lineage_json", "requires"):
            continue
        if got.get(k) != v:
            return False, f"{k} {got.get(k)} != {v}"
    if "requires" in e:
        with open(os.path.join(out_dir, "index.json")) as fh:
            idx = json.load(fh)
        if idx.get("requires") != e["requires"]:
            return False, f"requires {idx.get('requires')} != {e['requires']}"
    for name, hexstr in e.get("era_files", {}).items():
        path = os.path.join(out_dir, name)
        if not os.path.exists(path):
            return False, f"era file {name} missing in out_dir"
        with open(path, "rb") as fh:
            if fh.read().hex() != hexstr:
                return False, f"era file {name} content mismatch"
    if "index_json" in e:
        with open(os.path.join(out_dir, "index.json")) as fh:
            if json.load(fh) != e["index_json"]:
                return False, "index.json mismatch"
    if "lineage_json" in e:
        with open(os.path.join(out_dir, "lineage.json")) as fh:
            if json.load(fh) != e["lineage_json"]:
                return False, "lineage.json mismatch"
    return True, ""


def replay_pqc_kat(case):
    i, e = case["in"], case["expect"]
    prim = i["primitive"]
    seed = H(i["seed_hex"])
    if prim == "ml-kem-768":
        if mlkem is None:
            return False, "mlkem absent"
        try:
            kp = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        except Exception as exc:  # noqa: BLE001
            if "raises" in e and _exc(exc) == e["raises"]:
                return True, ""
            return False, f"raised {_exc(exc)} ({exc})"
        if "raises" in e:
            return False, f"expected {e['raises']} but key derived"
        if "public_hex" in e:
            got = kp.public_key().public_bytes_raw().hex()
            if got != e["public_hex"]:
                return False, f"public key {got[:32]}... != {e['public_hex'][:32]}..."
        if e.get("roundtrip"):
            ss, ct = kp.public_key().encapsulate()
            if len(ss) != e["ss_len"] or len(ct) != e["ct_len"]:
                return False, f"lengths ss={len(ss)} ct={len(ct)}"
            if kp.decapsulate(ct) != ss:
                return False, "roundtrip failed"
        return True, ""
    if prim == "ml-dsa-65":
        if mldsa is None:
            return False, "mldsa absent"
        sp = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        if "public_hex" in e:
            got = sp.public_key().public_bytes_raw().hex()
            if got != e["public_hex"]:
                return False, "public key mismatch"
        msg = i.get("message", "bubble-conform-msg").encode("utf-8")
        sig = sp.sign(msg)
        if e.get("sign_verify"):
            try:
                sp.public_key().verify(sig, msg)
            except Exception as exc:  # noqa: BLE001
                return False, f"sign/verify failed: {exc}"
        if e.get("tampered_message") is False:
            try:
                sp.public_key().verify(sig, msg + b"x")
            except Exception:  # noqa: BLE001
                pass
            else:
                return False, "tampered message accepted"
        if e.get("tampered_signature") is False:
            bad = bytearray(sig)
            bad[-1] ^= 0xFF
            try:
                sp.public_key().verify(bytes(bad), msg)
            except Exception:  # noqa: BLE001
                pass
            else:
                return False, "tampered signature accepted"
        return True, ""
    if prim == "ed25519":
        k = Ed25519PrivateKey.from_private_bytes(seed)
        if "public_hex" in e and k.public_key().public_bytes_raw().hex() != e["public_hex"]:
            return False, "public key mismatch"
        if "signature_hex" in e:
            sig = k.sign(b"bubble-conform-msg")
            if sig.hex() != e["signature_hex"]:
                return False, "signature bytes differ"
        msg = b"bubble-conform-msg"
        sig = k.sign(msg)
        if e.get("verify"):
            try:
                k.public_key().verify(sig, msg)
            except Exception as exc:  # noqa: BLE001
                return False, f"verify failed: {exc}"
        if e.get("tampered") is False:
            try:
                k.public_key().verify(sig, msg + b"x")
            except Exception:  # noqa: BLE001
                pass
            else:
                return False, "tampered message accepted"
        return True, ""
    return False, f"unknown primitive {prim!r}"


def replay_hybrid_sig(case):
    """A2 real hybrid P2: Ed25519 classical half + genuine ML-DSA-65 PQC
    half. Rule 3: only seed->public-key bytes and verdicts are frozen;
    ML-DSA signature bytes are randomized and recomputed at replay time
    through the real library API (sign_binding)."""
    i, e = case["in"], case["expect"]
    if mldsa is None:
        return False, "mldsa absent (I10 gate should have refused)"
    try:
        ck = Ed25519PrivateKey.from_private_bytes(H(i["classical_seed_hex"]))
    except Exception as exc:  # noqa: BLE001
        return False, f"classical key derivation: {_exc(exc)}"
    try:
        pk = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(i["pqc_seed_hex"]))
    except Exception as exc:  # noqa: BLE001
        if "raises" in e and _exc(exc) == e["raises"]:
            return True, ""
        return False, f"pqc key derivation: {_exc(exc)}"
    if "raises" in e:
        return False, f"expected {e['raises']} but keys were derived"
    if "classical_public_hex" in e and \
            ck.public_key().public_bytes_raw().hex() != e["classical_public_hex"]:
        return False, "classical public key bytes differ"
    if "pqc_public_hex" in e and \
            pk.public_key().public_bytes_raw().hex() != e["pqc_public_hex"]:
        return False, "pqc public key bytes differ"
    if "variant" not in e:
        return True, ""  # pure key-material case: seed -> public-key bytes
    variant = e["variant"]
    suite_id, era = i["suite_id"], i["era"]
    payload = H(i["payload_hex"])
    cp, pp = ck.public_key(), pk.public_key()
    bundle = SB.bundle_for(classical_key=ck, pqc_key=pk, suite_id=suite_id,
                           era=era, payload=payload)
    if variant == "verify":
        ok = bundle.verify(classical_public_key=cp, pqc_public_key=pp,
                           suite_id=suite_id, era=era, payload=payload)
    elif variant == "wrong_era":
        ok = bundle.verify(classical_public_key=cp, pqc_public_key=pp,
                           suite_id=suite_id, era=era + 1, payload=payload)
    elif variant == "wrong_suite":
        ok = bundle.verify(classical_public_key=cp, pqc_public_key=pp,
                           suite_id=suite_id + "-X", era=era, payload=payload)
    elif variant == "tampered_payload":
        ok = bundle.verify(classical_public_key=cp, pqc_public_key=pp,
                           suite_id=suite_id, era=era,
                           payload=bytes([payload[0] ^ 0xFF]) + payload[1:])
    elif variant == "cross_pqc_as_classical":
        ok = SB.verify(cp, bundle.pqc_sig, suite_id=suite_id, era=era,
                       payload=payload)
    elif variant == "cross_classical_as_pqc":
        ok = SB.verify(pp, bundle.classical_sig, suite_id=suite_id, era=era,
                       payload=payload)
    elif variant == "missing_pqc":
        ok = SB.SignatureBundle(bundle.classical_sig, None).verify(
            classical_public_key=cp, pqc_public_key=pp,
            suite_id=suite_id, era=era, payload=payload)
    elif variant == "missing_classical":
        ok = SB.SignatureBundle(None, bundle.pqc_sig).verify(
            classical_public_key=cp, pqc_public_key=pp,
            suite_id=suite_id, era=era, payload=payload)
    elif variant == "tampered_pqc_sig":
        bad = bundle.pqc_sig[:-1] + bytes([bundle.pqc_sig[-1] ^ 0xFF])
        ok = SB.verify(pp, bad, suite_id=suite_id, era=era, payload=payload)
    else:
        return False, f"unknown variant {variant!r}"
    want = bool(e.get("verdict", False))
    if bool(ok) is not want:
        return False, f"hybrid {variant}: verify -> {ok}, expected {want}"
    return True, ""


FAMILIES = {
    "era_kdf": replay_era_kdf,
    "sign_binding": replay_sign_binding,
    "shred_intent": replay_shred_intent,
    "destroy_order": replay_destroy_order,
    "exposure_report": replay_exposure_report,
    "canary": replay_canary,
    "suite_registry": replay_suite_registry,
    "migration_window": replay_migration_window,
    "bubble_merge": replay_bubble_merge,
    "pqc_kat": replay_pqc_kat,
    "hybrid_sig": replay_hybrid_sig,
}


# --------------------------------------------------------------------- driver


def run(corpus_path):
    """Return (exit_code, lines). Pure — no sys.exit, no stdout writes."""
    with open(corpus_path, encoding="utf-8") as fh:
        corpus = json.load(fh)
    lines = [f"libraries: python {sys.version.split()[0]}, "
             f"cryptography {cryptography.__version__}"]
    gate_ok, missing = check_gate(corpus.get("required_primitives", []))
    if not gate_ok:
        lines.append("I10 GATE: FAIL — missing/unusable: " + "; ".join(missing))
        lines.append("conformance run is INVALID: a suite that cannot import "
                     "PQC tests reports FAIL, not OK (charter I10)")
        return 2, lines
    lines.append("I10 GATE: OK — all required primitives present")
    families = corpus.get("families")
    if not isinstance(families, dict) or not families:
        lines.append("INVALID: corpus declares no families; refusing to report PASS")
        return 2, lines
    total = failed = 0
    for fam, cases in families.items():
        fn = FAMILIES.get(fam)
        if fn is None:
            lines.append(f"FAIL {fam}: no replay implementation")
            failed += len(cases)
            total += len(cases)
            continue
        for case in cases:
            total += 1
            try:
                ok, detail = fn(case)
            except Exception as exc:  # noqa: BLE001 — a replay crash is a FAIL
                ok, detail = False, f"replay crashed: {_exc(exc)} ({exc})"
            if ok:
                lines.append(f"PASS {fam}/{case['id']}")
            else:
                failed += 1
                lines.append(f"FAIL {fam}/{case['id']}: {detail}")
    if total == 0:
        lines.append("INVALID: corpus contains no vectors; refusing to report PASS")
        return 2, lines
    lines.append(f"vectors: {total - failed}/{total} matched")
    lines.append("overall: " + ("PASS" if failed == 0 else "FAIL"))
    return (0 if failed == 0 else 1), lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus",
                    default=_default_corpus())
    args = ap.parse_args(argv)
    try:
        rc, lines = run(args.corpus)
    except FileNotFoundError:
        print(f"corpus not found: {args.corpus}")
        print("pass --corpus <path> to point at bubble_vectors_v3.json")
        return 2
    print("\n".join(lines))
    return rc


if __name__ == "__main__":
    sys.exit(main())