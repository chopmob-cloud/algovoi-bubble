# SPDX-License-Identifier: Apache-2.0
"""mutation_harness.py — mutation-testing pass over the shipped modules.

Applies seeded single-point mutations IN PLACE, one at a time, over the shipped
modules, runs the covering test file(s) for each, and reports KILLED (suite fails,
rc != 0), SURVIVED (suite passes, rc == 0, no skips), or UNPROVEN (suite passed only
because a covering test skipped in this toolchain, e.g. liboqs absent for the falcon
lane). Every mutation is restored byte-identically in a finally block and the restore
is asserted.

Why in place and not a temp copy: several covering tests resolve data relative to
their own location (`vectors/`, `data/`, `Path(__file__).parent.parent`), so a
flattened temp copy makes them error out and the control run would report a broken
harness rather than a real result. Mutating the real tree and restoring keeps every
path valid.

Rules honoured:
- Control: the union of every covering suite must pass unmutated (rc == 0); if it
  does not, the harness is broken and exits rc=1 without judging mutants.
- Every mutation is a unique string replacement asserted to apply exactly once; a
  replacement that does not apply is a harness ERROR (rc=1), never a silent survivor.
- Restore is byte-identical and asserted; __pycache__ is purged before and after every
  mutant so a stale .pyc can never stand in for the mutated source.
- Survivors are reported honestly as findings; nothing is worked around.
- A mutant whose covering test skipped is reported UNPROVEN, never counted as killed
  and never as a clean pass: a skip means the guard was never exercised here.
- Sandbox only: no live wiring, no destructive capability.

Usage: python mutation_harness.py
Exit codes: 0 = control green and every mutant judged with no anchor errors;
            1 = the control run failed (nothing judged), OR a mutant anchor did not
            match exactly once (reported as an ERROR after the control run passed).
"""

import os
import re
import shutil
import subprocess
import sys
import time

import importlib

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
TESTS = os.path.join(HERE, "tests")

# Every test file any mutant relies on. The control run executes this whole set.
ALL_TESTS = [
    "tests/test_shred_intent.py",
    "tests/test_adversarial.py",
    "tests/test_grace_bounds.py",
    "tests/test_era_kdf.py",
    "tests/test_migration_window.py",
    "tests/test_rng_policy.py",
    "tests/test_canary.py",
    "tests/test_exposure_report.py",
    "tests/test_falcon_agility.py",
    "tests/test_bubble_conform.py",
    "tests/test_suite_registry.py",
    "tests/test_sign_binding.py",
    "tests/test_hybrid_sig.py",
    "tests/test_chain_context.py",
    "tests/test_scitt_binding.py",
    "tests/test_bubble_merge.py",
    "tests/test_destroy_order.py",
    "tests/test_suite_providers.py",
    "tests/test_bubble_hsm_pkcs11.py",
    "tests/test_x448_agility.py",
    "tests/test_shamir_split.py",
    "tests/test_era_verify.py",
    "tests/test_era_shred.py",
]

# (name, target_file_under_src, old, new, [covering test files])
MUTANTS = [
    ("M01-quorum-bypass", "shred_intent.py",
     "QUORUM_MIN_SIGNALS = 2", "QUORUM_MIN_SIGNALS = 1",
     ["tests/test_shred_intent.py", "tests/test_adversarial.py"]),
    ("M02-grace-default-zero", "shred_intent.py",
     "GRACE_DAYS_DEFAULT = 7", "GRACE_DAYS_DEFAULT = 0",
     ["tests/test_shred_intent.py", "tests/test_grace_bounds.py"]),
    ("M03-grace-cap-removed", "shred_intent.py",
     "MAX_GRACE_DAYS = 365", "MAX_GRACE_DAYS = 100000",
     ["tests/test_shred_intent.py", "tests/test_grace_bounds.py"]),
    ("M04-verdict-string-flip", "shred_intent.py",
     'FAIL_VERDICT = "LEDGER_FAIL"', 'FAIL_VERDICT = "LEDGER_OK"',
     ["tests/test_shred_intent.py"]),
    ("M05-intent-sig-bypass", "shred_intent.py",
     'if "signature" not in intent or not verify_intent(intent, pub):',
     'if "signature" not in intent:',
     ["tests/test_shred_intent.py"]),
    ("M06-registry-required-bypass", "shred_intent.py",
     "if signals and verifier_registry is None:",
     "if False and signals and verifier_registry is None:",
     ["tests/test_shred_intent.py"]),
    ("M07-key-binding-bypass", "shred_intent.py",
     "return vpub is not None and verify_signal(sig, vpub)",
     "return vpub is not None",
     ["tests/test_shred_intent.py"]),
    ("M08-ledger-mismatch-bypass", "shred_intent.py",
     "        if disagreeing:",
     "        if False and disagreeing:",
     ["tests/test_shred_intent.py"]),
    ("M09-clock-backwards-bypass", "shred_intent.py",
     "        if now_dt < created:",
     "        if False and now_dt < created:",
     ["tests/test_shred_intent.py"]),
    ("M10-cap-unenforced", "shred_intent.py",
     "winners = candidates[:max_eras_per_activation]",
     "winners = list(candidates)",
     ["tests/test_shred_intent.py"]),
    ("M11-double-destroy-bypass", "shred_intent.py",
     "        if era in destroyed_eras:",
     "        if False and era in destroyed_eras:",
     ["tests/test_shred_intent.py"]),
    ("M12-cancellation-bypass", "shred_intent.py",
     "        if iid in cancelled_ids:",
     "        if False and iid in cancelled_ids:",
     ["tests/test_shred_intent.py"]),
    ("M13-order-nondeterminism", "shred_intent.py",
     'candidates.sort(key=lambda ci: (ci[0], ci[1].get("intent_id", "")))',
     "candidates.reverse()",
     ["tests/test_shred_intent.py"]),
    ("EK02-type-guard-bypass", "era_kdf.py",
     'raise TypeError(\n            f"KDF info field must be str or bytes-like, got {type(x).__name__}")',
     'b = str(x).encode("utf-8")  # EK02: type guard removed',
     ["tests/test_era_kdf.py"]),
    ("EK04-size-guard-bypass", "era_kdf.py",
     "    if len(b) > MAX_FIELD_LEN:",
     "    if False and len(b) > MAX_FIELD_LEN:",
     ["tests/test_era_kdf.py"]),
    ("EK01-era-negative-accepted", "era_kdf.py",
     "    if era < 0:",
     "    if False:  # EK01: negative era accepted",
     ["tests/test_era_kdf.py"]),
    ("EK03-era-ceiling-bypass", "era_kdf.py",
     "    if era > MAX_ERA:",
     "    if False:  # EK03: era ceiling not enforced",
     ["tests/test_era_kdf.py"]),
    ("EK05-empty-habitat-digest-accepted", "era_kdf.py",
     "    if isinstance(habitat_digest, (str, bytes, bytearray, memoryview)) and len(habitat_digest) == 0:",
     "    if False:  # EK05: empty habitat digest accepted",
     ["tests/test_era_kdf.py"]),
    ("EK06-empty-mlkem-ct-digest-accepted", "era_kdf.py",
     "    if isinstance(mlkem_ct_digest, (str, bytes, bytearray, memoryview)) and len(mlkem_ct_digest) == 0:",
     "    if False:  # EK06: empty mlkem ct digest accepted",
     ["tests/test_era_kdf.py"]),
    ("MW01-conformance-gate-bypass", "migration_window.py",
     "        if not self.conformance_ok:",
     "        if False and not self.conformance_ok:",
     ["tests/test_migration_window.py"]),
    ("MW02-closed-window-constructor-bypass", "migration_window.py",
     "        if not open_window and not conformance_ok:",
     "        if False and not open_window and not conformance_ok:",
     ["tests/test_migration_window.py"]),
    ("RNG01-fail-open-degradation", "rng_policy.py",
     "    except Exception as e:  # fail closed: refusal, never degradation",
     "    except ZeroDivisionError as e:  # RNG01: a real failure escapes",
     ["tests/test_rng_policy.py"]),
    ("CANARY01-key-present-ignored", "canary.py",
     '                             and not record["key_file_present"])',
     '                             and True)  # CANARY01: key presence ignored',
     ["tests/test_canary.py"]),
    ("EXPOSURE01-tamper-unchecked", "exposure_report.py",
     "        if report.get(k) != v:",
     "        if False:  # EXPOSURE01: tampered number accepted",
     ["tests/test_exposure_report.py"]),
    ("FALCON01-verify-fail-open", "falcon_agility.py",
     "            return False  # fail closed: bad signature, bad type, bad length",
     "            return True  # FALCON01: bad signature accepted",
     ["tests/test_falcon_agility.py"]),
    ("CONFORM01-vector-tamper-unchecked", "bubble_conform.py",
     '        if pub_hex != e["public_hex"]:\n'
     '            return False, f"public {pub_hex} != {e[\'public_hex\']}"\n'
     '        if sig.hex() != e["signature_hex"]:',
     '        if pub_hex != e["public_hex"]:\n'
     '            return False, f"public {pub_hex} != {e[\'public_hex\']}"\n'
     '        if False:  # CONFORM01: tampered signature bytes accepted',
     ["tests/test_bubble_conform.py"]),
    ("REGISTRY01-resurrect-shredded", "suite_registry.py",
     '        if suite.status == "shredded":',
     "        if False:  # REGISTRY01: shredded suite adoptable",
     ["tests/test_suite_registry.py"]),
    ("SIGN01-verify-failure-open", "sign_binding.py",
     "        # FAILURE \u2014 never a crash, never a pass (external review 2026-12-05).\n        return False",
     "        # FAILURE \u2014 never a crash, never a pass (external review 2026-12-05).\n        return True  # SIGN01",
     ["tests/test_sign_binding.py", "tests/test_hybrid_sig.py"]),
    ("CHAINCTX01-short-hash-accepted", "chain_context.py",
     "    if len(raw) != 32:",
     "    if False:  # CHAINCTX01: short genesis hash accepted",
     ["tests/test_chain_context.py"]),
    ("CHAINCTX02-reserved-tag-accepted", "chain_context.py",
     "    if genesis_id in RESERVED_GENESIS_IDS:",
     "    if False:  # CHAINCTX02: reserved domain tag accepted",
     ["tests/test_chain_context.py"]),
    ("CHAINCTX03-u64-bound-bypass", "chain_context.py",
     "    if chain_id >= 2**64:",
     "    if False:  # CHAINCTX03: EIP-155 u64 bound not enforced",
     ["tests/test_chain_context.py"]),
    ("SCITT01-unknown-kind-accepted", "scitt_binding.py",
     "    if kind not in KINDS:",
     "    if False:  # SCITT01: unknown statement kind accepted",
     ["tests/test_scitt_binding.py"]),
    ("SCITT02-unknown-field-accepted", "scitt_binding.py",
     "    if unexpected:",
     "    if False:  # SCITT02: unknown statement field accepted",
     ["tests/test_scitt_binding.py"]),
    ("SCITT03-era-bound-unchecked", "scitt_binding.py",
     "    if era > MAX_ERA:",
     "    if False:  # SCITT03: era bound unchecked",
     ["tests/test_scitt_binding.py"]),
    ("SCITT04-habitat-digest-unchecked", "scitt_binding.py",
     "        if not _is_digest(habitat):",
     "        if False:  # SCITT04: habitat digest unchecked",
     ["tests/test_scitt_binding.py"]),
    ("SCITT05-verdict-vocabulary-unchecked", "scitt_binding.py",
     '        if extra["verdict"] not in _VERDICTS:',
     "        if False:  # SCITT05: verdict vocabulary unchecked",
     ["tests/test_scitt_binding.py"]),
    ("SCITT06-stale-index-accepted", "scitt_binding.py",
     "        if index != exp_index:",
     "        if False:  # SCITT06: stale/misbound index accepted",
     ["tests/test_scitt_binding.py"]),
    ("SCITT07-bind-outcome-unchecked", "scitt_binding.py",
     '        if extra["outcome"] not in _BIND_OUTCOMES:',
     "        if False:  # SCITT07: bind outcome vocabulary unchecked",
     ["tests/test_scitt_binding.py"]),
    ("MERGE01-unrelated-merge-accepted", "bubble_merge.py",
     '    if not rel["related"]:\n        raise MergeError(rel["reason"])',
     '    if False:  # MERGE01: unrelated merge no longer refused\n        raise MergeError(rel["reason"])',
     ["tests/test_bubble_merge.py"]),
    ("MERGE02-existing-out-dir-accepted", "bubble_merge.py",
     '    except OSError as exc:\n        if exc.errno not in (errno.ENOTDIR, errno.EEXIST, errno.ENOTEMPTY):\n            raise  # EXDEV, EACCES, ENOSPC, EIO ... are not "existing bubble"\n        raise MergeError(\n            f"refusing to merge into an existing bubble: {out_dir}") from exc',
     '    except OSError as exc:\n        if exc.errno not in (errno.ENOTDIR, errno.EEXIST, errno.ENOTEMPTY):\n            raise  # EXDEV, EACCES, ENOSPC, EIO ... are not "existing bubble"\n        raise  # MERGE02: merging into an existing bubble no longer refused',
     ["tests/test_bubble_merge.py"]),
    ("DES01-store-envelope-order-reversed", "destroy_order.py",
     "    return [STEP_STORE, STEP_ENVELOPE]",
     "    return [STEP_ENVELOPE, STEP_STORE]  # DES01: destroy order reversed",
     ["tests/test_destroy_order.py"]),
    ("DES02-interruption-reported-complete", "destroy_order.py",
     '"status": "INCOMPLETE"',
     '"status": "COMPLETE"',
     ["tests/test_destroy_order.py"]),
    ("SUITE01-keyless-seed-ignored", "suite_providers.py",
     "            if seed is not None:",
     "            if False:  # SUITE01: seed on a keyless suite silently ignored",
     ["tests/test_suite_providers.py"]),
    ("HSM01-mechanism-probe-unwrapped", "bubble_hsm_pkcs11.py",
     "        existing = self._get_objects({attribute.LABEL: label})\n        if existing:\n            raise KeyExists(f\"a PKCS#11 object already has label {label!r}\")\n\n        try:\n            mechanisms = set(self._token.slot.get_mechanisms())\n        except Exception as exc:\n            raise HsmUnavailable(\n                f\"could not read PKCS#11 mechanisms: {type(exc).__name__}: {exc}\"\n            ) from exc",
     "        existing = self._get_objects({attribute.LABEL: label})\n        if existing:\n            raise KeyExists(f\"a PKCS#11 object already has label {label!r}\")\n\n        try:\n            mechanisms = set(self._token.slot.get_mechanisms())\n        except Exception:\n            raise  # HSM01: mechanism probe error not wrapped",
     ["tests/test_bubble_hsm_pkcs11.py"]),
    ("HSM02-describe-failure-honesty", "bubble_hsm_pkcs11.py",
     "            destroyed = False\n            try:\n                self.destroy_key(label)\n                destroyed = True\n            except Exception:\n                pass\n            outcome = (\"the unverified key was destroyed rather than kept\"\n                       if destroyed else\n                       \"the unverified key could not be destroyed and \"\n                       \"remains on the token\")\n            raise HsmError(\n                f\"generated key {label!r} could not be described after \"",
     "            destroyed = False\n            try:\n                self.destroy_key(label)\n                destroyed = False  # HSM02: destroyed outcome not recorded\n            except Exception:\n                pass\n            outcome = (\"the unverified key was destroyed rather than kept\"\n                       if destroyed else\n                       \"the unverified key could not be destroyed and \"\n                       \"remains on the token\")\n            raise HsmError(\n                f\"generated key {label!r} could not be described after \"",
     ["tests/test_bubble_hsm_pkcs11.py"]),
    ("X44801-zero-shared-secret", "x448_agility.py",
     "    if not any(shared):\n",
     "    if False:  # X44801: all-zero shared secret not refused\n",
     ["tests/test_x448_agility.py"]),
    ("X44802-private-length-check", "x448_agility.py",
     "    if len(raw) != X448_PRIVATE_KEY_BYTES:\n        raise X448ValidationError(\n            f\"X448 private key must be exactly {X448_PRIVATE_KEY_BYTES} bytes\"\n        )\n",
     "    if False:  # X44802: private key length not checked\n        raise X448ValidationError(\"unreachable\")\n",
     ["tests/test_x448_agility.py"]),
    ("X44803-public-length-check", "x448_agility.py",
     "    if len(raw) != X448_PUBLIC_KEY_BYTES:\n        raise X448ValidationError(\n            f\"X448 public key must be exactly {X448_PUBLIC_KEY_BYTES} bytes\"\n        )\n",
     "    if False:  # X44803: public key length not checked\n        raise X448ValidationError(\"unreachable\")\n",
     ["tests/test_x448_agility.py"]),
    ("X44804-suite-binding-dropped", "x448_agility.py",
     "        info=suite_info,\n",
     '        info=b"hybrid-kdf",  # X44804: suite label no longer bound\n',
     ["tests/test_x448_agility.py"]),
    ("X44805-transcript-salt-dropped", "x448_agility.py",
     "        salt=t,",
     '        salt=b"",  # X44805: transcript no longer bound',
     ["tests/test_x448_agility.py"]),
    ("X44806-released-memoryview-unwrapped", "x448_agility.py",
     "        try:\n            return bytes(value)\n        except (ValueError, BufferError) as exc:\n            raise X448ValidationError(f\"{name} must be bytes\") from exc\n",
     "        return bytes(value)  # X44806: released-buffer error not wrapped\n",
     ["tests/test_x448_agility.py"]),
    ("X44807-surrogate-suite-unwrapped", "x448_agility.py",
     "    try:\n        suite_info = (suite + \" hybrid-kdf\").encode(\"utf-8\")\n    except UnicodeEncodeError as exc:\n        raise X448ValidationError(\"suite must be valid UTF-8\") from exc\n",
     "    suite_info = (suite + \" hybrid-kdf\").encode(\"utf-8\")  # X44807: surrogate suite not wrapped\n",
     ["tests/test_x448_agility.py"]),
    ("SHAMIR01-threshold-count-check", "shamir_split.py",
     "    if len(raw_list) < threshold:\n",
     "    if False:  # SHAMIR01: minimum shard count not enforced\n",
     ["tests/test_shamir_split.py"]),
    ("SHAMIR02-duplicate-x-check", "shamir_split.py",
     "        if x in seen:\n",
     "        if False:  # SHAMIR02: duplicate x-coordinate not refused\n",
     ["tests/test_shamir_split.py"]),
    ("SHAMIR03-zero-x-check", "shamir_split.py",
     "        if x == 0:\n",
     "        if False:  # SHAMIR03: x-coordinate 0 not refused\n",
     ["tests/test_shamir_split.py"]),
    ("SHAMIR04-commitment-always-true", "shamir_split.py",
     "    return hmac.compare_digest(commitment(shard), expected.lower())",
     "    return True  # SHAMIR04: commitment verification bypassed",
     ["tests/test_shamir_split.py"]),
    ("SHAMIR05-parameter-check-narrowed", "shamir_split.py",
     "    if not (1 <= threshold <= shares <= MAX_SHARES):",
     "    if not (1 <= shares <= MAX_SHARES):  # SHAMIR05: threshold bound dropped",
     ["tests/test_shamir_split.py"]),
    ("SHAMIR06-gf-inverse-wrong", "shamir_split.py",
     "    return _gf_pow(a, 254)",
     "    return _gf_pow(a, 253)  # SHAMIR06: wrong inverse exponent",
     ["tests/test_shamir_split.py"]),
    ("ERA01-format-check-bypass", "era_verify.py",
     "    if fmt != FORMAT:",
     "    if False:  # ERA01: seal format check bypassed",
     ["tests/test_era_verify.py"]),
    ("ERA02-digest-check-bypass", "era_verify.py",
     "    if actual != expected:",
     "    if False:  # ERA02: plaintext digest check bypassed",
     ["tests/test_era_verify.py"]),
    ("ERA03-shred-current-wrong", "era_verify.py",
     "    return store.prune(current=era + window + 1, vault_key=vault_key)",
     "    return store.prune(current=era, vault_key=vault_key)  # ERA03: prune threshold not reached",
     ["tests/test_era_verify.py"]),
    ("ERA04-destroy-check-always-true", "era_verify.py",
     '        ("era listed as destroyed", record["era"] in destroyed),',
     '        ("era listed as destroyed", True),  # ERA04: destroy check bypassed',
     ["tests/test_era_verify.py"]),
    ("ERA05-bool-era-accepted", "era_verify.py",
     "    if isinstance(value, bool) or not isinstance(value, int):",
     "    if not isinstance(value, int):  # ERA05: bool accepted as an era",
     ["tests/test_era_verify.py"]),
    ("SHRED01-derived-era-key", "epoch_store.py",
     "        key = os.urandom(32)\n        self.put(era, key, vault_key=vault_key)",
     "        key = hashlib.sha256(era.to_bytes(8, \"big\")).digest()\n        self.put(era, key, vault_key=vault_key)",
     ["tests/test_era_shred.py"]),
    ("SHRED03-vault-key-not-checked", "epoch_store.py",
     "                self.get(era, vault_key=vault_key)\n\n        destroyed_now",
     "                pass  # SHRED03\n\n        destroyed_now",
     ["tests/test_era_shred.py"]),
    ("SHRED04-no-tombstone", "epoch_store.py",
     "            self._destroyed.add(era)\n            self._pending.discard(era)",
     "            self._pending.discard(era)",
     ["tests/test_era_shred.py"]),
    ("SHRED05-custody-seals-derived", "era_custody.py",
     "        self._require_open()\n        raise CustodyValidationError(",
     "        return BL.seal(self.key_at(era), plaintext, epoch=era, habitat=habitat)\n        raise CustodyValidationError(",
     ["tests/test_era_shred.py"]),
]

# Mutants whose covering path only exists when an optional backend is present.
# The covering test early-returns and asserts the I10 refusal when the backend is
# absent, so the mutated guard is never exercised: the mutant is UNPROVEN there,
# never killed and never a clean pass. Value: (module, availability predicate).
ENV_GATED = {
    "FALCON01-verify-fail-open": ("falcon_agility", "falcon_enabled"),
}


def _tail(text, n=400):
    lines = [l for l in text.splitlines() if l.strip()]
    return " | ".join(lines[-3:])[:n]


def _purge_pycache():
    for base in (SRC, TESTS):
        for root, dirs, _ in os.walk(base):
            for d in list(dirs):
                if d == "__pycache__":
                    shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                    dirs.remove(d)


def _run(test_files):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONHASHSEED"] = "0"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t0 = time.time()
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *test_files],
        cwd=HERE, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=300)
    out = r.stdout + r.stderr
    m = re.search(r"(\d+) skipped", out)
    skipped = int(m.group(1)) if m else 0
    return r.returncode, time.time() - t0, out, skipped


def _restore(path, raw):
    """Restore original bytes and prove byte-identity."""
    open(path, "wb").write(raw)
    if open(path, "rb").read() != raw:
        raise RuntimeError("restore is not byte-identical for %s" % path)


def main():
    sys.path.insert(0, SRC)
    print("mutation_harness: module mutation pass (in-place, byte-identical restore)")
    print("host python: %s" % sys.version.split()[0])
    import cryptography
    print("cryptography: %s" % cryptography.__version__)

    # control: the whole covering set must pass unmutated
    _purge_pycache()
    rc, wall, out, _ = _run(ALL_TESTS)
    print("CONTROL rc=%d wall=%.3fs %s" % (rc, wall, _tail(out)))
    if rc != 0:
        print("HARNESS ERROR: control run failed — mutants not judged")
        return 1

    # Resolve each environment-gated mutant's availability on this surface.
    env_ok = {}
    for _name, (_mod, _pred) in ENV_GATED.items():
        try:
            env_ok[_name] = bool(getattr(importlib.import_module(_mod), _pred)())
        except Exception:
            env_ok[_name] = False
    for _name, _ok in env_ok.items():
        print("env-gate %s available=%s" % (_name, _ok))

    killed, survived, unproven, errors = [], [], [], []
    for name, target_file, old, new, test_files in MUTANTS:
        path = os.path.join(SRC, target_file)
        raw = None
        try:
            _purge_pycache()
            raw = open(path, "rb").read()
            text = raw.decode("utf-8")
            n = text.count(old)
            if n != 1:
                raise ValueError("replacement matched %d times" % n)
            open(path, "wb").write(text.replace(old, new).encode("utf-8"))
            rc, wall, out, nskip = _run(test_files)
            if rc != 0:
                verdict = "KILLED"
                killed.append(name)
            elif nskip > 0 or env_ok.get(name) is False:
                # Either the covering test(s) skipped in this toolchain, or the
                # mutant's path needs an optional backend that is absent here (so
                # the covering test early-returns on the refusal path). Either way
                # the guard was never exercised: unproven, never killed or passed.
                if env_ok.get(name) is False:
                    verdict = "UNPROVEN (backend absent)"
                else:
                    verdict = "UNPROVEN (skipped)"
                unproven.append(name)
            else:
                verdict = "SURVIVED"
                survived.append(name)
            print("%s %s rc=%d wall=%.3fs nskip=%d %s"
                  % (name, verdict, rc, wall, nskip, _tail(out)))
        except ValueError as e:
            errors.append("%s: %s" % (name, e))
            print("%s ERROR (%s)" % (name, e))
        except subprocess.TimeoutExpired:
            killed.append(name)
            print("%s KILLED (timeout >300s)" % name)
        finally:
            if raw is not None:
                _restore(path, raw)
            _purge_pycache()

    total = len(MUTANTS)
    score = 100.0 * len(killed) / total if total else 0.0
    print("---- summary ----")
    print("mutants=%d killed=%d survived=%d unproven=%d errors=%d score=%.1f%%"
          % (total, len(killed), len(survived), len(unproven), len(errors), score))
    if survived:
        print("SURVIVORS (documented findings, not worked around): %s" % ", ".join(survived))
    if unproven:
        print("UNPROVEN (covering test skipped in this toolchain; not counted as killed): %s"
              % ", ".join(unproven))
    if errors:
        print("ERRORS: %s" % "; ".join(errors))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
