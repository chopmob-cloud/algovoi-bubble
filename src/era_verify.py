# SPDX-License-Identifier: Apache-2.0
"""era_verify.py — the ERA front door.

A small, self-contained verifier that seals one message under an era key held
in an encrypted ``epoch_store.EpochStore``, opens it while the era is present,
shreds that era, and shows the same seal refused afterwards with the era
destroyed.  The default run needs no arguments and takes a reader through the
whole lifecycle, so the idea is visible in about sixty seconds.

The seal record is JSON: format, era, epoch, habitat hex, base64 blob and the
SHA-256 of the expected plaintext.  It carries no key material.  The era key
lives only in the era store; ``shred_era`` calls ``EpochStore.prune``, which
zero-overwrites and removes the era file and records the era as destroyed so
it cannot be resurrected.

Sandbox reference model only; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.  The demo
constants are public and must never be used for anything real.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import tempfile
from pathlib import Path

import bubble_life
import chain_context
import epoch_store

FORMAT = "bubble-era-seal-v1"

DEMO_ERA = 7
DEMO_SEED = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
DEMO_VAULT_KEY = hashlib.sha256(b"bubble-era-verify-demo-vault-key").digest()
DEMO_MESSAGE = b"this message is sealed under era 7 and dies when era 7 is shredded"
DEMO_HABITAT = chain_context.make_habitat_digest_evm(11155111, "sepolia")

_HEX = "0123456789abcdefABCDEF"


class EraVerifyError(ValueError):
    """Raised when a seal record or vault key file is malformed."""


def _is_hex(value: object, length: int | None = None) -> bool:
    return (
        isinstance(value, str)
        and len(value) > 0
        and len(value) % 2 == 0
        and (length is None or len(value) == length)
        and all(ch in _HEX for ch in value)
    )


def _check_era_value(name: str, value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EraVerifyError(f"{name} must be an integer")
    if value < 1 or value > bubble_life.MAX_EPOCH:
        raise EraVerifyError(f"{name} must be in [1, {bubble_life.MAX_EPOCH}]")
    return value


def _parse_record(record: dict) -> tuple[int, int, bytes, bytes, str]:
    if not isinstance(record, dict):
        raise EraVerifyError("seal record must be a JSON object")
    fmt = record.get("format")
    if fmt != FORMAT:
        raise EraVerifyError(f"unsupported seal format: {fmt!r}")
    era = _check_era_value("era", record.get("era"))
    epoch = _check_era_value("epoch", record.get("epoch"))

    habitat_hex = record.get("habitat")
    if not isinstance(habitat_hex, str) or not _is_hex(habitat_hex):
        raise EraVerifyError("habitat must be an even-length hex string")
    habitat = bytes.fromhex(habitat_hex)

    blob_b64 = record.get("blob")
    if not isinstance(blob_b64, str) or not blob_b64:
        raise EraVerifyError("blob must be a non-empty base64 string")
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EraVerifyError("blob must be valid base64") from exc
    if len(blob) < bubble_life.NONCE_BYTES + bubble_life.TAG_BYTES:
        raise EraVerifyError("blob is too short")

    expected = record.get("plaintext_sha256")
    if not isinstance(expected, str) or not _is_hex(expected, 64):
        raise EraVerifyError("plaintext_sha256 must be 64 hex characters")
    return era, epoch, habitat, blob, expected.lower()


def _vault_key(value) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise EraVerifyError("vault key must be exactly 32 bytes")
    return bytes(value)


def verify_seal(record: dict, store_root: str, *,
                vault_key: bytes = DEMO_VAULT_KEY, window: int = 1) -> dict:
    """Open a seal record with the era key in *store_root*.

    Returns a dict with ``status`` ``OPENED`` or ``REFUSED`` and a ``reason``.
    A destroyed era is refused by the store before any decryption is tried.
    """
    era, epoch, habitat, blob, expected = _parse_record(record)
    vault_key = _vault_key(vault_key)
    store = epoch_store.EpochStore(store_root, window=window)
    try:
        key = store.get(era, vault_key=vault_key, current=epoch)
    except epoch_store.StoreError as exc:
        return {"status": "REFUSED", "reason": str(exc), "era": era}
    try:
        plain = bubble_life.open_(key, blob, epoch=epoch, habitat=habitat)
    except bubble_life.LifeError as exc:
        return {"status": "REFUSED", "reason": str(exc), "era": era}
    actual = hashlib.sha256(plain).hexdigest()
    if actual != expected:
        return {"status": "REFUSED", "reason": "plaintext digest mismatch", "era": era}
    return {"status": "OPENED", "reason": "era key present and message recovered", "era": era}


def shred_era(store_root: str, era: int, *,
              vault_key: bytes = DEMO_VAULT_KEY, window: int = 1) -> list[int]:
    """Destroy *era* in the store; returns the eras destroyed by this call."""
    era = _check_era_value("era", era)
    vault_key = _vault_key(vault_key)
    store = epoch_store.EpochStore(store_root, window=window)
    return store.prune(current=era + window + 1, vault_key=vault_key)


def make_demo_seal(store_root: str, *, era: int = DEMO_ERA,
                   message: bytes = DEMO_MESSAGE,
                   vault_key: bytes = DEMO_VAULT_KEY) -> dict:
    """Create an era-store key, seal *message* under it and return the record."""
    era = _check_era_value("era", era)
    if not isinstance(message, (bytes, bytearray)) or not message:
        raise EraVerifyError("message must be non-empty bytes")
    vault_key = _vault_key(vault_key)
    key = bubble_life.key_at(DEMO_SEED, era)
    store = epoch_store.EpochStore(store_root, window=1)
    store.put(era, key, vault_key=vault_key)
    blob = bubble_life.seal(key, bytes(message), epoch=era, habitat=DEMO_HABITAT)
    return {
        "format": FORMAT,
        "era": era,
        "epoch": era,
        "habitat": DEMO_HABITAT.hex(),
        "blob": base64.b64encode(blob).decode("ascii"),
        "plaintext_sha256": hashlib.sha256(bytes(message)).hexdigest(),
    }


def run_demo(store_root: str) -> tuple[dict, dict, list[int], dict, list[tuple[str, bool]]]:
    """Run the whole seal -> open -> shred -> refuse lifecycle in *store_root*."""
    record = make_demo_seal(store_root)
    before = verify_seal(record, store_root)
    destroyed = shred_era(store_root, record["era"])
    after = verify_seal(record, store_root)
    checks = [
        ("message opened before shred", before["status"] == "OPENED"),
        ("era listed as destroyed", record["era"] in destroyed),
        ("message refused after shred", after["status"] == "REFUSED"),
        ("refusal names the destroyed era", "destroyed" in after["reason"].lower()),
    ]
    return record, before, destroyed, after, checks


def load_vault_key(path: str | Path) -> bytes:
    """Read a 64-character hex vault key from *path*."""
    raw = Path(path).read_text(encoding="utf-8").strip()
    if len(raw) != 64 or not all(ch in _HEX for ch in raw):
        raise EraVerifyError("vault key file must contain exactly 64 hex characters")
    return bytes.fromhex(raw)


def _print_report(record: dict, before: dict, destroyed: list[int], after: dict | None,
                  checks: list[tuple[str, bool]], as_json: bool) -> None:
    if as_json:
        print(json.dumps({
            "seal": {k: record[k] for k in ("format", "era", "epoch", "habitat", "plaintext_sha256")},
            "before": before,
            "destroyed": destroyed,
            "after": after,
            "checks": [{"label": label, "ok": ok} for label, ok in checks],
            "ok": all(ok for _, ok in checks),
        }, indent=2, sort_keys=True))
        return
    print("AlgoVoi Bubble ERA front door")
    print(f"era {record['era']}  epoch {record['epoch']}  habitat {record['habitat'][:16]}...")
    print(f"sealed message digest: {record['plaintext_sha256']}")
    print(f"before shred : {before['status']} ({before['reason']})")
    print(f"shred era {record['era']} : destroyed={destroyed}")
    if after is not None:
        print(f"after shred  : {after['status']} ({after['reason']})")
    for label, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    passed = sum(1 for _, ok in checks if ok)
    print(f"RESULT: {passed}/{len(checks)} checks passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bubble-verify",
        description="Show a Bubble seal open under its era key, then die when the era is shredded.",
    )
    parser.add_argument("seal", nargs="?", help="optional seal JSON file to verify")
    parser.add_argument("--store", help="era store directory (required with a seal file)")
    parser.add_argument("--vault-key-file", help="64-hex-character vault key file for the store")
    parser.add_argument("--shred", action="store_true",
                        help="shred the seal's era in the store, then verify again")
    parser.add_argument("--window", type=int, default=1,
                        help="era store retention window (default 1)")
    parser.add_argument("--json", dest="as_json", action="store_true",
                        help="print a machine-readable report")
    args = parser.parse_args(argv)
    if args.window < 1:
        parser.error("--window must be >= 1")

    try:
        if args.seal:
            if not args.store:
                parser.error("--store DIR is required with a seal file")
            record = json.loads(Path(args.seal).read_text(encoding="utf-8"))
            vault_key = (load_vault_key(args.vault_key_file)
                         if args.vault_key_file else DEMO_VAULT_KEY)
            before = verify_seal(record, args.store, vault_key=vault_key,
                                 window=args.window)
            destroyed: list[int] = []
            after = None
            if args.shred:
                destroyed = shred_era(args.store, before["era"], vault_key=vault_key,
                                      window=args.window)
                after = verify_seal(record, args.store, vault_key=vault_key,
                                    window=args.window)
                checks = [
                    ("message opened before shred", before["status"] == "OPENED"),
                    ("era listed as destroyed", before["era"] in destroyed),
                    ("message refused after shred", after["status"] == "REFUSED"),
                    ("refusal names the destroyed era", "destroyed" in after["reason"].lower()),
                ]
            else:
                checks = [("seal opened", before["status"] == "OPENED")]
            _print_report(record, before, destroyed, after, checks, args.as_json)
            return 0 if all(ok for _, ok in checks) else 1

        if args.shred:
            parser.error("--shred requires a seal file")
        with tempfile.TemporaryDirectory(prefix="bubble-era-verify-") as tmp:
            record, before, destroyed, after, checks = run_demo(tmp)
            _print_report(record, before, destroyed, after, checks, args.as_json)
            return 0 if all(ok for _, ok in checks) else 1
    except (EraVerifyError, epoch_store.StoreError, json.JSONDecodeError,
            OSError, UnicodeDecodeError) as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"REFUSED: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
