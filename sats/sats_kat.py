import sys
import hashlib
import os
import tempfile

import sats_canon as canon
import sats_domain as domain
import sats_limits as limits
import shards as shards
import shard_seal as seal_mod
import sats_seal as satseal

# Pinned literal vectors – must not be computed at import time
VECTORS = {
    "canon_simple": b'{"a": [2, 3], "b": 1}',
    "sha256_bubble": "df4ac416257333cf770e5b162da9c2a06b37e428d0a4035ec3a0f114df08d231",
    "domain_tag_manifest": b"manifest",
    "gf_57_83": 193,
    "shard_commitment_01abc": "1e18834c426d00e57788444cb3ccd62c771b420c095bb0c4e040a8c122c4570d",
    "limit_path_len": 260,
    "limit_depth": 32,
    # H3 moved the default derivation to 2**16 and made the envelope state its own cost. Both
    # parameters are pinned, plus the version byte, so a silent retreat to the old envelope fails here.
    "kdf_n": 65536,
    "kdf_legacy_n": 16384,
    "envelope_version": 2,
    "shard_algo": "AES-256-GCM",
}


def _compute_shard_algo() -> str:
    """
    Seal a tiny payload using a freshly generated keypair and return the algorithm name.
    This is executed on every run() call to ensure live binding.
    """
    with tempfile.TemporaryDirectory() as td:
        priv_path = os.path.join(td, "priv.pem")
        # write_keypair writes a private key (and a public key) to the given path
        priv_path, _ = satseal.write_keypair(priv_path)
        with open(priv_path, "rb") as f:
            priv_bytes = f.read()
        # Use minimal valid parameters: n=2, k=2, non‑empty passphrase.
        sealed = seal_mod.seal(priv_bytes, "test-passphrase", 2, 2)
        return sealed.get("algo", "")


def run() -> dict:
    """
    Execute the known‑answer test, recomputing each primitive on the fly.
    Returns a dict with overall status, per‑check details and a list of failed names.
    """
    checks = []
    failed = []

    # Compute actual values lazily
    actuals = {
        "canon_simple": canon.canonical_bytes({"a": [2, 3], "b": 1}),
        "sha256_bubble": hashlib.sha256(b"bubble").hexdigest(),
        "domain_tag_manifest": domain.tag_for("manifest"),
        "gf_57_83": shards._gf_mul(0x57, 0x83),
        "shard_commitment_01abc": shards.shard_commitment(b"\x01abc"),
        "limit_path_len": limits.MAX_PATH_LEN,
        "limit_depth": limits.MAX_DEPTH,
        "kdf_n": seal_mod.KDF_N,
        "kdf_legacy_n": seal_mod.LEGACY_KDF_N,
        "envelope_version": seal_mod.KDF_VERSION,
        "shard_algo": _compute_shard_algo(),
    }

    for name, expected in VECTORS.items():
        actual = actuals.get(name)
        ok = expected == actual
        if not ok:
            failed.append(name)
        checks.append(
            {
                "name": name,
                "expected": expected,
                "actual": actual,
                "ok": ok,
            }
        )

    overall_ok = len(failed) == 0
    return {"ok": overall_ok, "checks": checks, "failed": failed}


def main(argv=None) -> int:
    """
    Command‑line entry point.
    Returns 0 if all checks pass, 1 otherwise.
    Supports an optional '--quiet' flag to suppress output.
    """
    if argv is None:
        argv = sys.argv[1:]

    quiet = "--quiet" in argv

    result = run()
    if not quiet:
        if result["ok"]:
            print("All KAT checks passed.")
        else:
            print("KAT failures:")
            for name in result["failed"]:
                print(f"  - {name}")

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
