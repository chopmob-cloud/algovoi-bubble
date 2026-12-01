import os
import json
import hashlib
import re
from datetime import datetime
from typing import Dict, List

import sats_custody as custody
import sats_canon as canon
import sats_domain as domain
import sats_seal as seal
import sats_seal as L  # alias for convenience (load_pub, load_priv, etc.)

DOMAIN = "root"


class RotationError(ValueError):
    """Raised when a key rotation cannot be performed."""
    pass


def _fingerprint_pub(pub_path: str) -> str:
    """Return SHA‑256 hex digest of the DER SubjectPublicKeyInfo of a PEM public key."""
    pub = L.load_pub(pub_path)
    der = pub.public_bytes(
        encoding=L.ser.Encoding.DER,
        format=L.ser.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def rotate_key(rootdir: str, old_priv_path: str, out_dir: str, new_keydir: str) -> dict:
    """
    Perform a real key rotation.

    Parameters
    ----------
    rootdir : str
        Directory containing the current root files.
    old_priv_path : str
        Path to the current private key.
    out_dir : str
        Destination directory for the new rotation artefacts.
    new_keydir : str
        Directory where the new keypair will be generated.

    Returns
    -------
    dict
        Information about the performed rotation.
    """
    # 1. Load current artefacts
    root_json_path = os.path.join(rootdir, "root.json")
    root_sig_path = os.path.join(rootdir, "root.sig")
    operator_pub_path = os.path.join(rootdir, "operator.pub.pem")

    try:
        root_bytes = open(root_json_path, "rb").read()
    except OSError as exc:
        raise RotationError(f"cannot read root.json: {exc}") from exc

    try:
        root_sig_hex = open(root_sig_path, "r", encoding="utf-8").read().strip()
        root_sig = bytes.fromhex(root_sig_hex)
    except Exception as exc:
        raise RotationError(f"cannot read/parse root.sig: {exc}") from exc

    # 2. Verify operator key matches the supplied private key
    custody.assert_operator_key(old_priv_path, work_tree=rootdir)

    # 3. Verify current root signature
    operator_pub = L.load_pub(operator_pub_path)
    if not domain.verify(operator_pub, DOMAIN, root_bytes, root_sig):
        raise RotationError("current root signature does not verify")

    # 4. Safety checks on output locations
    out_dir_abs = os.path.abspath(out_dir)
    rootdir_abs = os.path.abspath(rootdir)
    new_keydir_abs = os.path.abspath(new_keydir)

    if os.path.isdir(out_dir_abs) and os.listdir(out_dir_abs):
        raise RotationError("output directory exists and is not empty")

    # new private key must not land inside out_dir or rootdir
    if os.path.commonpath([new_keydir_abs, out_dir_abs]) == out_dir_abs:
        raise RotationError("new key directory would be inside the output directory")
    if os.path.commonpath([new_keydir_abs, rootdir_abs]) == rootdir_abs:
        raise RotationError("new key directory would be inside the root directory")

    # ensure the private key file does not already exist
    expected_priv = os.path.join(new_keydir_abs, "key.priv.pem")
    if os.path.exists(expected_priv):
        raise RotationError("new private key already exists")

    # 5. Generate new keypair
    new_priv_path, new_pub_path = seal.write_keypair(new_keydir_abs)

    # enforce 0600 permissions on the private key (POSIX)
    try:
        os.chmod(new_priv_path, 0o600)
    except Exception:
        pass  # ignore on platforms where chmod is not meaningful

    # 6. Build new root object
    old_root = json.loads(root_bytes.decode("utf-8"))
    new_root = dict(old_root)  # shallow copy

    old_version = int(old_root.get("version", 0))
    new_version = old_version + 1
    old_epoch = int(old_root.get("epoch", old_version))
    new_epoch = old_epoch + 1

    prev_fingerprint = _fingerprint_pub(operator_pub_path)
    new_pub_text = open(new_pub_path, "r", encoding="utf-8").read()

    new_root.update(
        {
            "version": new_version,
            "epoch": new_epoch,
            "prev_signer": prev_fingerprint,
            "pub_pem": new_pub_text,
            "rotated_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        }
    )

    # 7. Write artefacts to out_dir
    os.makedirs(out_dir_abs, exist_ok=True)

    # root.json (canonical)
    new_root_bytes = canon.canonical_bytes(new_root)
    with open(os.path.join(out_dir_abs, "root.json"), "wb") as fh:
        fh.write(new_root_bytes)

    # signatures
    new_priv = L.load_priv(new_priv_path)
    old_priv = L.load_priv(old_priv_path)

    new_sig = domain.sign(new_priv, DOMAIN, new_root_bytes).hex()
    old_sig = domain.sign(old_priv, DOMAIN, new_root_bytes).hex()

    with open(os.path.join(out_dir_abs, "root.sig"), "w", encoding="utf-8") as fh:
        fh.write(new_sig)

    with open(os.path.join(out_dir_abs, "root.prev.sig"), "w", encoding="utf-8") as fh:
        fh.write(old_sig)

    # operator public keys
    with open(os.path.join(out_dir_abs, "operator.pub.pem"), "w", encoding="utf-8") as fh:
        fh.write(new_pub_text)

    old_pub_text = open(operator_pub_path, "r", encoding="utf-8").read()
    with open(os.path.join(out_dir_abs, "operator.prev.pub.pem"), "w", encoding="utf-8") as fh:
        fh.write(old_pub_text)

    # 8. Return result dictionary
    result = {
        "ok": True,
        "version": new_version,
        "epoch": new_epoch,
        "signer": _fingerprint_pub(new_pub_path),
        "prev_signer": prev_fingerprint,
        "root_sha256": hashlib.sha256(new_root_bytes).hexdigest(),
        "out_dir": out_dir_abs,
        "new_priv": os.path.abspath(new_priv_path),
        "new_pub": os.path.abspath(new_pub_path),
    }
    return result


def verify_chain_of_custody(chain_dir: str) -> dict:
    """
    Verify a chain of custody produced by successive calls to ``rotate_key``.

    Returns a dict with keys:
        ok (bool), epochs (list[int]), versions (list[int]), reasons (list[str])
    """
    reasons: List[str] = []
    epochs: List[int] = []
    versions: List[int] = []

    if not os.path.isdir(chain_dir):
        return {"ok": False, "epochs": [], "versions": [], "reasons": ["chain directory missing"]}

    # discover version directories
    entries = []
    for name in os.listdir(chain_dir):
        m = re.fullmatch(r"v(\d+)", name)
        if m and os.path.isdir(os.path.join(chain_dir, name)):
            entries.append((int(m.group(1)), name))
    if not entries:
        return {"ok": False, "epochs": [], "versions": [], "reasons": ["no version directories found"]}

    entries.sort(key=lambda x: x[0])

    prev_pub = None
    prev_fingerprint = None
    prev_version = None
    prev_epoch = None

    for version_num, dirname in entries:
        dir_path = os.path.join(chain_dir, dirname)

        # required files
        root_json_path = os.path.join(dir_path, "root.json")
        root_sig_path = os.path.join(dir_path, "root.sig")
        operator_pub_path = os.path.join(dir_path, "operator.pub.pem")

        for p, desc in [(root_json_path, "root.json"), (root_sig_path, "root.sig"), (operator_pub_path, "operator.pub.pem")]:
            if not os.path.isfile(p):
                reasons.append(f"{dirname}: missing {desc}")

        # Load root.json
        try:
            root_bytes = open(root_json_path, "rb").read()
            root_obj = json.loads(root_bytes.decode("utf-8"))
        except Exception as exc:
            reasons.append(f"{dirname}: cannot read/parse root.json ({exc})")
            continue

        # Canonical check
        canonical = canon.canonical_bytes(root_obj)
        compact = json.dumps(root_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if root_bytes not in (canonical, compact):
            reasons.append(f"{dirname}: root.json not canonical")

        # Verify own signature
        try:
            sig_hex = open(root_sig_path, "r", encoding="utf-8").read().strip()
            sig = bytes.fromhex(sig_hex)
        except Exception as exc:
            reasons.append(f"{dirname}: cannot read/parse root.sig ({exc})")
            sig = None

        operator_pub = None
        try:
            operator_pub = L.load_pub(operator_pub_path)
        except Exception as exc:
            reasons.append(f"{dirname}: cannot load operator public key ({exc})")

        if operator_pub and sig:
            if not domain.verify(operator_pub, DOMAIN, root_bytes, sig):
                reasons.append(f"{dirname}: root.sig does not verify with its operator key")

        # version consistency
        if root_obj.get("version") != version_num:
            reasons.append(f"{dirname}: version field {root_obj.get('version')} does not match directory {version_num}")

        # epoch collection
        epoch_val = root_obj.get("epoch")
        if isinstance(epoch_val, int):
            epochs.append(epoch_val)
        else:
            reasons.append(f"{dirname}: epoch missing or not int")

        versions.append(version_num)

        # prev_signer checks (except first)
        if prev_pub is None:
            # first link must not have prev_signer
            if "prev_signer" in root_obj:
                reasons.append(f"{dirname}: first link must not contain prev_signer")
        else:
            # prev_signer must match previous fingerprint
            expected = prev_fingerprint
            actual = root_obj.get("prev_signer")
            if actual != expected:
                reasons.append(f"{dirname}: prev_signer mismatch (expected {expected}, got {actual})")

            # verify root.prev.sig with previous public key
            prev_sig_path = os.path.join(dir_path, "root.prev.sig")
            if not os.path.isfile(prev_sig_path):
                reasons.append(f"{dirname}: missing root.prev.sig")
            else:
                try:
                    prev_sig_hex = open(prev_sig_path, "r", encoding="utf-8").read().strip()
                    prev_sig = bytes.fromhex(prev_sig_hex)
                except Exception as exc:
                    reasons.append(f"{dirname}: cannot read/parse root.prev.sig ({exc})")
                    prev_sig = None

                if prev_sig and not domain.verify(prev_pub, DOMAIN, root_bytes, prev_sig):
                    reasons.append(f"{dirname}: root.prev.sig does not verify with previous operator key")

            # version and epoch increments
            if prev_version is not None and version_num != prev_version + 1:
                reasons.append(f"{dirname}: version not incremented by 1 (prev {prev_version})")
            if prev_epoch is not None and isinstance(epoch_val, int) and epoch_val != prev_epoch + 1:
                reasons.append(f"{dirname}: epoch not incremented by 1 (prev {prev_epoch})")

        # prepare for next iteration
        prev_pub = operator_pub
        prev_fingerprint = _fingerprint_pub(operator_pub_path) if operator_pub_path else None
        prev_version = version_num
        prev_epoch = epoch_val if isinstance(epoch_val, int) else None

    ok = len(reasons) == 0
    return {"ok": ok, "epochs": epochs, "versions": versions, "reasons": reasons}
