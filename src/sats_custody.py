# SPDX-License-Identifier: Apache-2.0
import os
import re

CUSTODY_MODE = 0o600

# A PEM private-key block header, with the optional algorithm prefix. The bare words "PRIVATE KEY"
# appear in prose, in this file, and in tests, so matching the phrase flags the scanner's own source
# and makes the check unusable as a precondition.
_PEM_PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", re.IGNORECASE)
_SCAN_CHUNK = 1 << 20
_SCAN_OVERLAP = 64

class CustodyError(ValueError):
    """Error raised when custody checks fail."""
    pass

def _ensure_str(val, name):
    if not isinstance(val, str):
        raise CustodyError(f"{name} must be a string")

def check_mode(mode: int) -> None:
    """Validate POSIX file mode for custody."""
    if not isinstance(mode, int) or isinstance(mode, bool):
        raise CustodyError("mode must be an integer")
    # reject any group/other bits
    if mode & 0o077:
        raise CustodyError("group or other permission bits set")
    # must be owner‑readable
    if not (mode & 0o400):
        raise CustodyError("owner read permission missing")
    # reject any execute bits
    if mode & 0o111:
        raise CustodyError("execute bits set")

def check_key_location(key_path: str, work_tree: str) -> str:
    """Ensure the key is not inside the work tree."""
    _ensure_str(key_path, "key_path")
    _ensure_str(work_tree, "work_tree")
    real_key = os.path.realpath(key_path)
    # abspath (not rstrip) preserves a filesystem root such as "/" or "C:\\".
    real_tree = os.path.realpath(os.path.abspath(work_tree))
    prefix = real_tree if real_tree.endswith(os.sep) else real_tree + os.sep
    # key inside tree?
    if real_key == real_tree or real_key.startswith(prefix):
        raise CustodyError("key resides inside the work tree")
    return real_key

def check_key_custody(key_path, work_tree, platform=None):
    """Run location and mode checks, returning a report."""
    if platform is None:
        platform = os.name
    # location check (always enforced)
    resolved = check_key_location(key_path, work_tree)
    if not os.path.isfile(resolved):
        raise CustodyError("key file does not exist")
    warnings = []
    st = os.stat(resolved)
    mode = st.st_mode & 0o777
    mode_str = oct(mode)
    if platform == "posix":
        # enforce mode
        check_mode(mode)
        return {
            "ok": True,
            "path": resolved,
            "mode_enforced": True,
            "mode": mode_str,
            "warnings": warnings,
        }
    else:
        # Windows / non‑POSIX: cannot verify ACLs
        warnings.append("Cannot verify file mode on non‑POSIX platform")
        return {
            "ok": True,
            "path": resolved,
            "mode_enforced": False,
            "mode": mode_str,
            "warnings": warnings,
        }

def scan_for_key_material(root: str):
    """Search for PEM private‑key blocks under *root*."""
    _ensure_str(root, "root")
    hits = []
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            hit = False
            try:
                with open(fpath, "rb") as fh:
                    carry = b""
                    while True:
                        chunk = fh.read(_SCAN_CHUNK)
                        if not chunk:
                            break
                        window = carry + chunk
                        if _PEM_PRIVATE.search(window):
                            hit = True
                            break
                        carry = window[-_SCAN_OVERLAP:]
            except Exception:
                continue  # unreadable files are ignored
            if hit:
                rel = os.path.relpath(fpath, root)
                hits.append(rel)
    return {"ok": not hits, "hits": hits}

def load_signing_key(key_path, work_tree, platform=None):
    """Load a private key after custody verification."""
    report = check_key_custody(key_path, work_tree, platform=platform)
    # If we reach here, custody is satisfied
    from sats_seal import load_priv
    return load_priv(report["path"])


# --------------------------------------------------------------------------- #
# Operator entry-point guard
# --------------------------------------------------------------------------- #

def default_work_tree() -> str:
    """The shipped tree: the directory this module lives in, one level up."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def assert_operator_key(priv_path: str, work_tree: str | None = None, platform: str | None = None) -> dict:
    """Refuse to sign with a key that is not in custody. The one choke point the entry points call."""
    return check_key_custody(priv_path, work_tree or default_work_tree(), platform=platform)
