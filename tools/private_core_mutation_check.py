# SPDX-License-Identifier: Apache-2.0
"""Mutation battery for the private operational core hardening guards.

Each mutant disables one security guard and the named tests must fail. A survived mutant means the
guard is not covered by the candidate tests and the gate fails.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "P01-residual-risk-add-guard",
        "sats_seal.py",
        '    if not _is_probability(residual_risk):\n        raise SealError("residual_risk must be a finite number in [0, 1]")',
        '    if False:\n        raise SealError("residual_risk must be a finite number in [0, 1]")',
        ["tests/test_seal.py"],
    ),
    (
        "P02-residual-risk-verify-guard",
        "sats_seal.py",
        '            if not _is_probability(residual):\n                block_ok = False\n                block_reasons.append(f"invalid residual_risk at index {idx}: must be in [0, 1]")\n            else:\n                residuals.append(float(residual))',
        '            if False:\n                block_ok = False\n                block_reasons.append(f"invalid residual_risk at index {idx}: must be in [0, 1]")\n            else:\n                try:\n                    residuals.append(float(residual))\n                except Exception:\n                    pass',
        ["tests/test_seal.py"],
    ),
    (
        "P03-reproduction-transcript-required-at-add",
        "sats_seal.py",
        '    if transcript_path is None:\n        raise ValueError("transcript_path is required for a reproduction block")',
        '    if False:\n        raise ValueError("transcript_path is required for a reproduction block")',
        ["tests/test_seal.py"],
    ),
    (
        "P04-duplicate-repro-host-count",
        "sats_seal.py",
        "                if (isinstance(orig_host, str) and orig_host.strip()\n                        and repro_host != orig_host and repro_host not in repro_hosts[repro_stage]):",
        "                if (isinstance(orig_host, str) and orig_host.strip()\n                        and repro_host not in repro_hosts[repro_stage]):",
        ["tests/test_repro.py", "tests/test_seal.py"],
    ),
    (
        "P05-repro-transcript-path-verify",
        "sats_seal.py",
        '            if transcript_path_stored is None:\n                block_ok = False\n                block_reasons.append(\n                    f"transcript_path missing in reproduction at index {idx}"\n                )\n            else:',
        '            if False:\n                block_ok = False\n                block_reasons.append(\n                    f"transcript_path missing in reproduction at index {idx}"\n                )\n            else:',
        ["tests/test_seal.py"],
    ),
    (
        "P06-pack-trust-anchor",
        "pack_verify.py",
        '    elif not isinstance(trusted_pub_path, str) or not trusted_pub_path:\n        findings.append(_finding("NO_TRUST_ANCHOR", "manifest.sig",\n                                 "caller must supply a trusted operator public key to verify the manifest"))',
        '    elif False:\n        findings.append(_finding("NO_TRUST_ANCHOR", "manifest.sig",\n                                 "caller must supply a trusted operator public key to verify the manifest"))',
        ["tests/test_pack_verify.py"],
    ),
    (
        "P07-pack-safe-join-realpath",
        "pack_verify.py",
        "    root_n = os.path.normcase(root)\n    real_n = os.path.normcase(real)\n    if not (real_n == root_n or real_n.startswith(root_n + os.sep)):\n        return None",
        "    root_n = os.path.normcase(root)\n    real_n = os.path.normcase(real)\n    if False:\n        return None",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P08-epoch-prune-auth",
        "epoch_store.py",
        "        for era in eras_to_prune:\n            if era in self._pending:\n                proof = self._pending_proofs.get(era)\n                if proof is None:\n                    raise StoreError(\"pending era has no completion proof\")\n                if not hmac.compare_digest(proof, _pending_proof(vault_key, era)):\n                    raise StoreError(\"invalid pending completion proof\")\n            else:\n                self.get(era, vault_key=vault_key)",
        "        for era in eras_to_prune:\n            pass",
        ["tests/test_epoch_store.py"]
    ),
    (
        "P09-epoch-vault-key-length",
        "epoch_store.py",
        '    if not isinstance(vault_key, (bytes, bytearray)) or len(vault_key) != 32:\n        raise StoreError("vault_key must be exactly 32 bytes")',
        '    if False:\n        raise StoreError("vault_key must be exactly 32 bytes")',
        ["tests/test_epoch_store.py"],
    ),
    (
        "P10-bubble-life-epoch-bound",
        "bubble_life.py",
        '    if epoch > MAX_EPOCH:\n        raise LifeError("epoch exceeds the supported maximum")\n    key = bytes(seed)\n    if epoch == 1:\n        return key',
        '    if False:\n        raise LifeError("epoch exceeds the supported maximum")\n    key = bytes(seed)\n    if epoch == 1:\n        return key',
        ["tests/test_bubble_life.py"],
    ),
    (
        "P11-exposure-bool-era",
        "exposure.py",
        '        if not isinstance(e.era, int) or isinstance(e.era, bool):\n            raise ExposureError(f"Era identifier must be int, got {type(e.era)}")',
        '        if not isinstance(e.era, int):\n            raise ExposureError(f"Era identifier must be int, got {type(e.era)}")',
        ["tests/test_exposure.py"],
    ),
    (
        "P12-gate-output-cap",
        "gate_run.py",
        '    if truncated:\n        body += "\\n[output truncated at %d bytes]\\n" % MAX_OUTPUT_BYTES',
        "    if False:\n        body += \"\\n[output truncated at %d bytes]\\n\" % MAX_OUTPUT_BYTES",
        ["tests/test_gate_run.py"],
    ),
    (
        "P13-pack-stage-log-required",
        "pack_verify.py",
        '            if not isinstance(rel, str) or not rel:\n                out.append(_finding("LEDGER_INVALID", "ledger.jsonl",\n                                    "stage block %s records no gate log" % idx))',
        '            if False:\n                out.append(_finding("LEDGER_INVALID", "ledger.jsonl",\n                                    "stage block %s records no gate log" % idx))',
        ["tests/test_pack_verify.py"],
    ),
    (
        "P14-bubblesign-legacy-default",
        "bubble_sign.py",
        "        if not verified and allow_legacy:",
        "        if not verified:",
        ["tests/test_bubble_sign.py"],
    ),
    (
        "P15-seal-strict-gate-rc",
        "sats_seal.py",
        "            if isinstance(gate_rc, bool) or not isinstance(gate_rc, int) or gate_rc != 0:\n                block_ok = False",
        "            if gate_rc != 0:\n                block_ok = False",
        ["tests/test_seal.py"],
    ),
    (
        "P16-pack-referenced-files-skipped",
        "pack_verify.py",
        "        if rel in referenced:\n            continue",
        "        if False:\n            continue",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P17-pack-unknown-kind-refused",
        "pack_verify.py",
        '        else:\n            out.append(_finding("LEDGER_INVALID", "ledger.jsonl",\n                                "block %s has unrecognised kind %r" % (idx, kind)))',
        "        else:\n            pass",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P18-canon-key-surrogates",
        "sats_canon.py",
        "        for key in obj:\n            _check_no_surrogates(key)\n            _check_no_surrogates(obj[key])",
        "        for key in obj:\n            _check_no_surrogates(obj[key])",
        ["tests/test_canon.py"],
    ),
    (
        "P19-ledger-key-verify-exception",
        "ledger_key.py",
        "        except Exception:\n            # A candidate that cannot complete verification is a candidate failure: keep searching\n            # the remaining keys. Structural ledger errors are reported by the caller as findings.\n            continue",
        "        except Exception as exc:\n            raise LedgerKeyError(str(exc))",
        ["tests/test_ledger_key.py"],
    ),
    (
        "P20-bubblesign-resolved-custody-path",
        "bubble_sign.py",
        "    return CU.load_signing_key(chosen, CU.default_work_tree())",
        "    CU.assert_operator_key(chosen)\n    return L.load_priv(chosen)",
        ["tests/test_bubble_sign.py"],
    ),
    (
        "P21-seal-min-reproductions-validation",
        "sats_seal.py",
        "    if isinstance(min_reproductions, bool) or not isinstance(min_reproductions, int) or min_reproductions < 1:\n        raise ValueError(\"min_reproductions must be a positive integer\")",
        "    if False:\n        raise ValueError(\"min_reproductions must be a positive integer\")",
        ["tests/test_seal.py"],
    ),
    (
        "P22-pack-repro-size-limit",
        "pack_verify.py",
        "                try:\n                    LIM.check_artefact_size(os.path.getsize(full))\n                except LIM.LimitError as exc:\n                    out.append(_finding(\"LIMIT\", rel, str(exc)))\n                else:\n                    actual = _sha(full)\n                    if actual is None:\n                        out.append(_finding(\"UNREADABLE\", rel,\n                                            \"cannot read transcript for block %s\" % idx))\n                    elif actual != recorded:",
        "                try:\n                    pass\n                except LIM.LimitError as exc:\n                    out.append(_finding(\"LIMIT\", rel, str(exc)))\n                else:\n                    actual = _sha(full)\n                    if actual is None:\n                        out.append(_finding(\"UNREADABLE\", rel,\n                                            \"cannot read transcript for block %s\" % idx))\n                    elif actual != recorded:",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P23-seal-prev-hash-format",
        "sats_seal.py",
        "        # Determine previous hash\n        prev_hash = _load_last_block_hash(ledger_path)\n        if not isinstance(prev_hash, str) or not re.fullmatch(r\"[0-9a-f]{128}\", prev_hash):\n            raise SealError(\"previous block_hash must be 128 lowercase hex characters\")",
        "        # Determine previous hash\n        prev_hash = _load_last_block_hash(ledger_path)\n        if False:\n            raise SealError(\"previous block_hash must be 128 lowercase hex characters\")",
        ["tests/test_seal.py"],
    ),
    (
        "P24-seal-stored-path-type",
        "sats_seal.py",
        "    if not isinstance(stored, str):\n        return None",
        "    if stored is None:\n        return None",
        ["tests/test_seal.py"],
    ),
    (
        "P25-pack-symlink-directory-walk",
        "pack_verify.py",
        "            if os.path.islink(full):\n                dirs.remove(d)\n                yield _walk_rel(pack, full), full",
        "            if False:\n                pass",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P26-epoch-prune-removes-file",
        "epoch_store.py",
        "                os.remove(path)",
        "                pass",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P27-custody-root-containment",
        "sats_custody.py",
        "    real_tree = os.path.realpath(os.path.abspath(work_tree))\n    prefix = real_tree if real_tree.endswith(os.sep) else real_tree + os.sep\n    # key inside tree?\n    if real_key == real_tree or real_key.startswith(prefix):",
        "    real_tree = os.path.realpath(work_tree.rstrip(os.sep))\n    prefix = real_tree + os.sep\n    # key inside tree?\n    if False:",
        ["tests/test_custody.py"],
    ),
    (
        "P28-gate-combined-output-cap",
        "gate_run.py",
        "    combined = stdout + stderr\n    truncated = len(combined) > MAX_OUTPUT_BYTES\n    body = combined[:MAX_OUTPUT_BYTES].decode(\"utf-8\", \"replace\")",
        "    truncated = len(stdout) > MAX_OUTPUT_BYTES or len(stderr) > MAX_OUTPUT_BYTES\n    body = (stdout[:MAX_OUTPUT_BYTES] + stderr[:MAX_OUTPUT_BYTES]).decode(\"utf-8\", \"replace\")",
        ["tests/test_gate_run.py"],
    ),
    (
        "P29-custody-pem-case-insensitive",
        "sats_custody.py",
        "_PEM_PRIVATE = re.compile(\n    rb\"-----BEGIN (?:[A-Z0-9 ]{1,\" + str(_PEM_PREFIX_MAX).encode(\"ascii\") + rb\"} )?PRIVATE KEY-----\",\n    re.IGNORECASE,\n)",
        "_PEM_PRIVATE = re.compile(\n    rb\"-----BEGIN (?:[A-Z0-9 ]{1,\" + str(_PEM_PREFIX_MAX).encode(\"ascii\") + rb\"} )?PRIVATE KEY-----\",\n)",
        ["tests/test_custody.py"],
    ),
    (
        "P30-canon-rejects-overflow-float",
        "sats_canon.py",
        "    def parse_float(text):\n        value = float(text)\n        if not math.isfinite(value):\n            raise CanonError(f\"non-finite number: {text}\")\n        return value\n",
        "    def parse_float(text):\n        return float(text)\n",
        ["tests/test_canon.py"],
    ),
    (
        "P31-limits-surrogate-encoding",
        "sats_limits.py",
        "        try:\n            seg_bytes = seg.encode(\"utf-8\")\n        except UnicodeEncodeError:\n            _raise()",
        "        seg_bytes = seg.encode(\"utf-8\")",
        ["tests/test_limits.py"],
    ),
    (
        "P32-gate-timeout-process-group",
        "gate_run.py",
        "            popen_kwargs[\"start_new_session\"] = True",
        "            popen_kwargs[\"start_new_session\"] = False",
        ["tests/test_gate_run.py"]
    ),
    (
        "P33-seal-reproduction-stage-type-guard",
        "sats_seal.py",
        "            if not isinstance(repro_stage, str) or repro_stage not in REQUIRED_STAGES:\n                block_ok = False\n                block_reasons.append(f\"invalid stage '{repro_stage}' in reproduction at index {idx}\")\n                expected_subject = None\n            else:\n                expected_subject = stage_blocks.get(repro_stage, {}).get(\"block_hash\")\n\n            subject_block = blk.get(\"subject_block\")",
        "            if repro_stage not in REQUIRED_STAGES:\n                block_ok = False\n                block_reasons.append(f\"invalid stage '{repro_stage}' in reproduction at index {idx}\")\n\n            subject_block = blk.get(\"subject_block\")\n            expected_subject = stage_blocks.get(repro_stage, {}).get(\"block_hash\")",
        ["tests/test_repro.py"],
    ),
    (
        "P34-seal-add-reproduction-missing-hash",
        "sats_seal.py",
        "                subject_block_hash = blk.get(\"block_hash\")\n                if not isinstance(subject_block_hash, str) or not re.fullmatch(r\"[0-9a-f]{128}\", subject_block_hash):\n                    raise SealError(\"stage block_hash must be 128 lowercase hex characters\")",
        "                subject_block_hash = blk[\"block_hash\"]",
        ["tests/test_repro.py"],
    ),
    (
        "P35-ledger-key-describe-duplicate-position",
        "ledger_key.py",
        "        idx = len(result[\"tried\"])",
        "        idx = result[\"tried\"].index(result[\"anchor\"]) + 1",
        ["tests/test_ledger_key.py"],
    ),
    (
        "P36-bubble-sign-framed-byte-count",
        "bubble_sign.py",
        "        \"bytes_signed\": len(framed),",
        "        \"bytes_signed\": len(manifest_bytes),",
        ["tests/test_bubble_sign.py"],
    ),
    (
        "P37-pack-furniture-containment",
        "pack_verify.py",
        "    manifest_path = _furniture_path(pack, \"manifest.json\")\n    if manifest_path is None:",
        "    manifest_path = os.path.join(pack, \"manifest.json\")\n    if manifest_path is None:",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P38-epoch-upper-bound",
        "epoch_store.py",
        "        if era >= (1 << 64):\n            raise StoreError(\"era must fit in an unsigned 64-bit integer\")",
        "        if False:\n            raise StoreError(\"era must fit in an unsigned 64-bit integer\")",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P39-seal-reproduction-transcript-digest",
        "sats_seal.py",
        "        if _sha256_hex(transcript_bytes) != transcript_sha256:\n            raise ValueError(\"transcript_sha256 does not match the transcript file\")",
        "        if False:\n            raise ValueError(\"transcript_sha256 does not match the transcript file\")",
        ["tests/test_repro.py"],
    ),
    (
        "P40-seal-write-keypair-private-mode",
        "sats_seal.py",
        "    _write_atomic(priv_path, priv_bytes, 0o600, \".key.priv.\")",
        "    _write_atomic(priv_path, priv_bytes, 0o644, \".key.priv.\")",
        ["tests/test_seal.py"],
    ),
    (
        "P41-pack-whitespace-only-ledger",
        "pack_verify.py",
        "        if not blocks:\n            return None, [_finding(\"LEDGER_INVALID\", \"ledger.jsonl\", \"ledger is empty\")]",
        "        if False:\n            return None, [_finding(\"LEDGER_INVALID\", \"ledger.jsonl\", \"ledger is empty\")]",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P42-pack-reproduction-verdict",
        "pack_verify.py",
        "            if verdict != \"PASS\":",
        "            if False:",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P43-custody-load-before-check",
        "sats_custody.py",
        "    report = assert_operator_key(key_path, work_tree, platform=platform)\n    resolved = report[\"path\"]",
        "    from sats_seal import load_priv_bytes\n    load_priv_bytes(b\"\", key_path)\n    report = assert_operator_key(key_path, work_tree, platform=platform)\n    resolved = report[\"path\"]",
        ["tests/test_custody.py"],
    ),
    (
        "P44-bubblesign-omits-custody",
        "bubble_sign.py",
        "    return CU.load_signing_key(chosen, CU.default_work_tree())",
        "    return L.load_priv(chosen)",
        ["tests/test_bubble_sign.py"],
    ),
    # P45 was removed as an equivalent mutant: its mutation duplicated an existing refusal path
    # and could not change any observable result, so the sequence resumes at P46.
    (
        "P46-gate-run-omits-cwd",
        "gate_run.py",
        "        proc = subprocess.Popen(argv, cwd=workdir, stdout=subprocess.PIPE,\n                                stderr=subprocess.PIPE, shell=False, bufsize=0, **popen_kwargs)",
        "        proc = subprocess.Popen(argv, cwd=None, stdout=subprocess.PIPE,\n                                stderr=subprocess.PIPE, shell=False, bufsize=0, **popen_kwargs)",
        ["tests/test_gate_run.py"]
    ),
    (
        "P47-ledger-unreadable-check",
        "ledger_key.py",
        "    try:\n        with open(path, \"rb\") as fh:\n            if not fh.read(1):\n                raise LedgerKeyError(f\"ledger is empty: {path}\")\n    except OSError as exc:\n        raise LedgerKeyError(f\"cannot read ledger {path}: {exc}\") from exc",
        "    pass",
        ["tests/test_ledger_key.py"],
    ),
    (
        "P48-pack-sha-unreadable-raises",
        "pack_verify.py",
        "    except OSError:\n        return None\n    return h.hexdigest()",
        "    except OSError:\n        raise\n    return h.hexdigest()",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P49-pack-ledger-blocks-decode",
        "pack_verify.py",
        "    except (OSError, UnicodeDecodeError, LIM.LimitError):\n        return 0",
        "    except (OSError, LIM.LimitError):\n        return 0",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P50-pack-referenced-unused-paths",
        "pack_verify.py",
        "            if kind == \"stage\":\n                val = b.get(\"gate_log_path\")\n            elif kind == \"reproduction\":\n                val = b.get(\"transcript_path\")",
        "            if kind == \"stage\":\n                val = b.get(\"gate_log_path\")\n                extra = b.get(\"transcript_path\")\n                if isinstance(extra, str) and extra:\n                    referenced.add(extra.replace(\"\\\\\", \"/\"))\n            elif kind == \"reproduction\":\n                val = b.get(\"transcript_path\")",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P51-pack-walk-onerror-ignored",
        "pack_verify.py",
        "    for dirpath, dirs, names in os.walk(pack, onerror=_onerror):",
        "    for dirpath, dirs, names in os.walk(pack):",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P52-pack-repro-path-type",
        "pack_verify.py",
        "            if not isinstance(rel, str) or not rel:\n                out.append(_finding(\"LEDGER_INVALID\", \"ledger.jsonl\", \"reproduction block %s names no transcript\" % idx))",
        "            if not rel:\n                out.append(_finding(\"LEDGER_INVALID\", \"ledger.jsonl\", \"reproduction block %s names no transcript\" % idx))",
        ["tests/test_pack_verify.py"],
    ),
    (
        "P53-epoch-pending-proof-bypass",
        "epoch_store.py",
        "                if not hmac.compare_digest(proof, _pending_proof(vault_key, era)):\n                    raise StoreError(\"invalid pending completion proof\")",
        "                if False:\n                    raise StoreError(\"invalid pending completion proof\")",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P54-epoch-era-symlink-follow",
        "epoch_store.py",
        "    if not stat.S_ISREG(st.st_mode):\n        raise StoreError(\"era path must be a regular file\")\n    open_flags = flags | getattr(os, \"O_NOFOLLOW\", 0)\n    try:\n        fd = os.open(path, open_flags)\n    except OSError as exc:\n        raise StoreError(\"cannot open era file\") from exc\n    try:\n        fst = os.fstat(fd)\n        if not stat.S_ISREG(fst.st_mode):\n            raise StoreError(\"era path must be a regular file\")\n        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):\n            raise StoreError(\"era path changed while opening\")",
        "    open_flags = flags\n    try:\n        fd = os.open(path, open_flags)\n    except OSError as exc:\n        raise StoreError(\"cannot open era file\") from exc\n    try:\n        fst = os.fstat(fd)",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P55-life-aad-epoch-bounds",
        "bubble_life.py",
        "    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1 or epoch > MAX_EPOCH:\n        raise LifeError(\"epoch must be an integer in [1, MAX_EPOCH] for AAD\")",
        "    if not isinstance(epoch, int) or epoch < 1:\n        raise LifeError(\"epoch must be an integer in [1, MAX_EPOCH] for AAD\")",
        ["tests/test_bubble_life.py"],
    ),
    (
        "P56-gate-output-cap-disabled",
        "gate_run.py",
        "        while read_total < limit:\n            chunk = stream.read(min(65536, limit - read_total))\n            if not chunk:\n                break\n            read_total += len(chunk)",
        "        while read_total < limit:\n            chunk = stream.read(65536)\n            if not chunk:\n                break\n            read_total += len(chunk)",
        ["tests/test_gate_run.py"],
    ),
    (
        "P57-life-key-at-bytearray-copy",
        "bubble_life.py",
        "    key = bytes(seed)\n    if epoch == 1:\n        return key",
        "    key = seed\n    if epoch == 1:\n        return key",
        ["tests/test_bubble_life.py"],
    ),
    (
        "P58-gate-partial-capture",
        "gate_run.py",
        "            if capture is not None:\n                capture.add(chunk)",
        "            if False:\n                capture.add(chunk)",
        ["tests/test_gate_run.py"],
    ),
    (
        "P59-gate-close-stalled-readers",
        "gate_run.py",
        "        if reader.is_alive():\n            try:\n                stream.close()\n            except Exception:\n                pass\n            reader.join(timeout=1)",
        "        if False:\n            try:\n                stream.close()\n            except Exception:\n                pass\n            reader.join(timeout=1)",
        ["tests/test_gate_run.py"],
    ),
    (
        "P60-gate-valueerror-transcript",
        "gate_run.py",
        "    except (OSError, ValueError) as exc:\n        if proc is not None:",
        "    except OSError as exc:\n        if proc is not None:",
        ["tests/test_gate_run.py"],
    ),
    (
        "P61-seal-write-keypair-direct-write",
        "sats_seal.py",
        "    _write_atomic(priv_path, priv_bytes, 0o600, \".key.priv.\")",
        "    priv_path.write_bytes(priv_bytes)\n    if os.name == \"posix\":\n        os.chmod(priv_path, 0o600)",
        ["tests/test_seal.py"],
    ),
    (
        "P62-seal-add-stage-unlocked",
        "sats_seal.py",
        "    with _ledger_lock(ledger_path):\n        # Determine previous hash\n        prev_hash = _load_last_block_hash(ledger_path)",
        "    if True:\n        # Determine previous hash\n        prev_hash = _load_last_block_hash(ledger_path)",
        ["tests/test_seal.py"],
    ),
    (
        "P63-seal-add-reproduction-unlocked",
        "sats_seal.py",
        '    with _ledger_lock(ledger_path):\n        try:\n            LIM.check_ledger_size(os.path.getsize(ledger_path))\n        except LIM.LimitError as exc:\n            raise SealError(f"ledger refused: {exc}") from exc\n        # Read all blocks with the strict canonical parser, as verify() does.',
        '    if True:\n        try:\n            LIM.check_ledger_size(os.path.getsize(ledger_path))\n        except LIM.LimitError as exc:\n            raise SealError(f"ledger refused: {exc}") from exc\n        # Read all blocks with the strict canonical parser, as verify() does.',
        ["tests/test_repro.py"],
    ),
    (
        # P64 was removed as an equivalent mutant: the missing-root check duplicates os.walk's
        # onerror refusal, so flipping only that branch could not change any observable result.
        "P65-custody-load-skips-assert-entry",
        "sats_custody.py",
        "    report = assert_operator_key(key_path, work_tree, platform=platform)",
        "    report = check_key_custody(key_path, work_tree, platform=platform)",
        ["tests/test_custody.py"],
    ),
    (
        "P66-epoch-get-inclusive-window",
        "epoch_store.py",
        "            if era < current - self.window:\n                raise StoreError(\"era outside retained window\")",
        "            if era <= current - self.window:\n                raise StoreError(\"era outside retained window\")",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P67-epoch-prune-inclusive-window",
        "epoch_store.py",
        "            {era for era in self.eras() if era < threshold}\n            | {era for era in self._pending if era < threshold}",
        "            {era for era in self.eras() if era <= threshold}\n            | {era for era in self._pending if era <= threshold}",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P68-custody-scan-overlap-too-small",
        "sats_custody.py",
        "_SCAN_OVERLAP = 64",
        "_SCAN_OVERLAP = 4",
        ["tests/test_custody.py"],
    ),
    (
        "P69-custody-scan-ignores-unreadable-file",
        "sats_custody.py",
        "                scan_errors.append(f\"cannot read file during key scan: {fpath}: {exc}\")\n                continue",
        "                continue",
        ["tests/test_custody.py"],
    ),
    (
        "P70-life-policy-ordering-bypass",
        "bubble_life.py",
        "            if self.destroy_after_days < self.stale_after_days:\n                raise LifeError(\"destroy_after_days must be >= stale_after_days\")",
        "            if False:\n                raise LifeError(\"destroy_after_days must be >= stale_after_days\")",
        ["tests/test_bubble_life.py"],
    ),
    (
        "P71-bubblesign-conflates-pubkey-load-error",
        "bubble_sign.py",
        "        reasons.append(f\"public key load failed: {exc}\")",
        "        reasons.append(f\"signature verification failed: {exc}\")",
        ["tests/test_bubble_sign.py"],
    ),
    (
        "P72-epoch-get-future-era",
        "epoch_store.py",
        "            if era > current:\n                raise StoreError(\"era is in the future\")",
        "            if False:\n                raise StoreError(\"era is in the future\")",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P73-sign-empty-key-path-fallback",
        "bubble_sign.py",
        "    chosen = operator_key_path() if path is None else path",
        "    chosen = path or operator_key_path()",
        ["tests/test_bubble_sign.py"],
    ),
    (
        "P74-gate-orphan-on-stalled-pipe",
        "gate_run.py",
        "        _join_readers(streams, readers, proc=proc)",
        "        _join_readers(streams, readers)",
        ["tests/test_gate_run.py"],
    ),
    (
        "P75-pack-empty-artifacts-guard",
        "pack_verify.py",
        '        if not arts:\n            raise ValueError("manifest artifacts must not be empty")',
        '        if False:\n            raise ValueError("manifest artifacts must not be empty")',
        ["tests/test_pack_verify.py"],
    ),
    (
        "P76-seal-load-hash-size-cap",
        "sats_seal.py",
        '        LIM.check_ledger_size(os.path.getsize(ledger_path))\n        with open(ledger_path, "r", encoding="utf-8") as f:',
        '        if False:\n            LIM.check_ledger_size(os.path.getsize(ledger_path))\n        with open(ledger_path, "r", encoding="utf-8") as f:',
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P77-seal-load-hash-block-count",
        "sats_seal.py",
        "                    count += 1\n                    LIM.check_block_count(count)",
        "                    count += 1\n                    if False:\n                        LIM.check_block_count(count)",
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P78-seal-reproduction-size-cap",
        "sats_seal.py",
        '        try:\n            LIM.check_ledger_size(os.path.getsize(ledger_path))\n        except LIM.LimitError as exc:\n            raise SealError(f"ledger refused: {exc}") from exc',
        '        try:\n            if False:\n                LIM.check_ledger_size(os.path.getsize(ledger_path))\n        except LIM.LimitError as exc:\n            raise SealError(f"ledger refused: {exc}") from exc',
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P79-seal-reproduction-block-count",
        "sats_seal.py",
        '                try:\n                    LIM.check_block_count(len(blocks) + 1)\n                except LIM.LimitError as exc:\n                    raise SealError(f"ledger refused at line {line_no}: {exc}") from exc',
        '                try:\n                    if False:\n                        LIM.check_block_count(len(blocks) + 1)\n                except LIM.LimitError as exc:\n                    raise SealError(f"ledger refused at line {line_no}: {exc}") from exc',
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P80-life-health-bool-days-idle",
        "bubble_life.py",
        '    if not isinstance(days_idle, int) or isinstance(days_idle, bool):\n        raise LifeError("days_idle must be an integer")',
        '    if not isinstance(days_idle, int):\n        raise LifeError("days_idle must be an integer")',
        ["tests/test_bubble_life.py"],
    ),
    (
        "P81-epoch-eras-canonical-names",
        "epoch_store.py",
        '            if name != f"{era:012d}":\n                continue',
        '            if False:\n                continue',
        ["tests/test_epoch_store.py"],
    ),
    (
        "P82-seal-append-size-cap",
        "sats_seal.py",
        '        LIM.check_ledger_size(existing_size + len((new_line + "\\n").encode("utf-8")))',
        '        if False:\n            LIM.check_ledger_size(existing_size + len((new_line + "\\n").encode("utf-8")))',
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P83-seal-append-block-cap",
        "sats_seal.py",
        "        LIM.check_block_count(existing_count + 1)",
        "        if False:\n            LIM.check_block_count(existing_count + 1)",
        ["tests/test_limits_wiring.py"],
    ),
    (
        "P84-epoch-put-reloads-index",
        "epoch_store.py",
        "        with _store_lock(self.root):\n            self._load_index()\n            self._put_locked(era, key, vault_key)",
        "        with _store_lock(self.root):\n            self._put_locked(era, key, vault_key)",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P85-epoch-get-reloads-index",
        "epoch_store.py",
        "        with _store_lock(self.root):\n            self._load_index()\n            return self._get_locked(era, vault_key=vault_key, current=current)",
        "        with _store_lock(self.root):\n            return self._get_locked(era, vault_key=vault_key, current=current)",
        ["tests/test_epoch_store.py"],
    ),
    (
        "P86-epoch-eras-reloads-index",
        "epoch_store.py",
        "        with _store_lock(self.root):\n            self._load_index()\n            return self._eras_locked()",
        "        with _store_lock(self.root):\n            return self._eras_locked()",
        ["tests/test_epoch_store.py"],
    ),
]


def _run_pytest(work: Path, env: dict, tests: list, timeout: int = 180):
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests],
        cwd=str(work), env=env, capture_output=True, text=True, timeout=timeout,
    )


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="private-core-mutants-"))
    try:
        shutil.copytree(ROOT / "src", work / "src")
        shutil.copytree(ROOT / "tests", work / "tests")
        for config_name in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini", "conftest.py"):
            config = ROOT / config_name
            if config.is_file():
                shutil.copy2(config, work / config_name)
        env = dict(os.environ)
        prior_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(work / "src") + (os.pathsep + prior_pythonpath if prior_pythonpath else "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        selections = sorted({tuple(tests) for _n, _r, _o, _w, tests in MUTANTS})
        for selection in selections:
            selected = list(selection)
            try:
                baseline = _run_pytest(work, env, selected, timeout=180)
            except subprocess.TimeoutExpired:
                print("BASELINE UNPROVEN timeout %s" % " ".join(selected))
                print("mutants=%d killed=0 survived=0 unproven=%d" % (len(MUTANTS), len(MUTANTS)))
                return 1
            if baseline.returncode != 0 or "passed" not in baseline.stdout:
                print("BASELINE FAILED rc=%d %s" % (baseline.returncode, " ".join(selected)))
                print((baseline.stdout + baseline.stderr)[-2000:])
                print("mutants=%d killed=0 survived=0 unproven=%d" % (len(MUTANTS), len(MUTANTS)))
                return 1
        print("BASELINE passed (%d selections)" % len(selections))

        killed = 0
        survived = []
        unproven = []
        for name, rel, old, new, tests in MUTANTS:
            target = work / "src" / rel
            try:
                original = target.read_text(encoding="utf-8")
            except FileNotFoundError:
                unproven.append((name, "target file absent"))
                print("%-40s UNPROVEN target file absent" % name)
                continue
            occurrences = original.count(old)
            if occurrences != 1:
                unproven.append((name, "anchor count %d" % occurrences))
                print("%-40s UNPROVEN anchor count %d" % (name, occurrences))
                continue
            proc = None
            try:
                mutated = original.replace(old, new, 1)
                if mutated == original:
                    unproven.append((name, "anchor no-op"))
                    print("%-40s UNPROVEN anchor no-op" % name)
                    continue
                try:
                    target.write_text(mutated, encoding="utf-8")
                except OSError as exc:
                    unproven.append((name, "write failed: %s" % type(exc).__name__))
                    print("%-40s UNPROVEN write failed %s" % (name, type(exc).__name__))
                    continue
                try:
                    compile(mutated, str(target), "exec")
                except SyntaxError:
                    unproven.append((name, "mutant does not compile"))
                    print("%-40s UNPROVEN mutant does not compile" % name)
                    continue
                try:
                    proc = _run_pytest(work, env, tests, timeout=180)
                except subprocess.TimeoutExpired:
                    unproven.append((name, "timeout"))
                    print("%-40s UNPROVEN timeout" % name)
                    continue
                except Exception as exc:
                    unproven.append((name, "runner error: %s" % type(exc).__name__))
                    print("%-40s UNPROVEN runner error %s" % (name, type(exc).__name__))
                    continue
            finally:
                try:
                    target.write_text(original, encoding="utf-8")
                    restored = target.read_text(encoding="utf-8")
                except OSError as exc:
                    print("RESTORE FAILED %s: %s" % (name, type(exc).__name__))
                    raise SystemExit(1) from exc
                if restored != original:
                    print("RESTORE FAILED %s" % name)
                    raise SystemExit(1)
            combined = (proc.stdout + proc.stderr).lower()
            if proc.returncode == 1 and "during collection" not in combined and "error collecting" not in combined:
                killed += 1
                print("%-40s KILLED" % name)
            elif proc.returncode == 0:
                survived.append(name)
                print("%-40s SURVIVED" % name)
            else:
                unproven.append((name, "pytest exit %d" % proc.returncode))
                print("%-40s UNPROVEN pytest exit %d" % (name, proc.returncode))
        print("mutants=%d killed=%d survived=%d unproven=%d"
              % (len(MUTANTS), killed, len(survived), len(unproven)))
        return 0 if killed + len(survived) + len(unproven) == len(MUTANTS) and not survived and not unproven else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
