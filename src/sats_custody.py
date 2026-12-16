# SPDX-License-Identifier: Apache-2.0
import os
import re
import stat
from typing import List

CUSTODY_MODE = 0o600

# A PEM private-key block header, with an optional bounded algorithm prefix. The bare words
# "PRIVATE KEY" appear in prose, in this file, and in tests, so matching the phrase flags the
# scanner's own source and makes the check unusable as a precondition. The prefix bound keeps the
# longest possible match (11 + 31 + 1 + 16 = 59 bytes) shorter than _SCAN_OVERLAP, so a header
# straddling a chunk boundary is never lost.
_PEM_PREFIX_MAX = 31
_PEM_PRIVATE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]{1," + str(_PEM_PREFIX_MAX).encode("ascii") + rb"} )?PRIVATE KEY-----",
    re.IGNORECASE,
)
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
    if not os.path.isdir(root):
        raise CustodyError("scan root is not a directory")
    hits = []
    scan_errors: List[str] = []

    def _on_walk_error(exc: OSError) -> None:
        scan_errors.append(str(exc))

    for dirpath, _, filenames in os.walk(root, onerror=_on_walk_error):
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
            except OSError as exc:
                scan_errors.append(f"cannot read file during key scan: {fpath}: {exc}")
                continue
            if hit:
                rel = os.path.relpath(fpath, root)
                hits.append(rel)
    if scan_errors:
        raise CustodyError("key scan incomplete: " + "; ".join(scan_errors))
    return {"ok": not hits, "hits": hits}

def load_signing_key(key_path, work_tree, platform=None):
    """Load a private key after custody verification, rechecking the opened descriptor."""
    report = assert_operator_key(key_path, work_tree, platform=platform)
    resolved = report["path"]
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(resolved, flags)
    except FileNotFoundError as exc:
        raise CustodyError("key file does not exist") from exc
    except OSError as exc:
        raise CustodyError(f"cannot open key file: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CustodyError("key path must be a regular file")
        if report.get("mode_enforced"):
            check_mode(st.st_mode & 0o777)
        size = st.st_size
        if size <= 0 or size > (1 << 20):
            raise CustodyError("key file size invalid")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            data = handle.read(size + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) != size:
        raise CustodyError("key file changed while being read")
    from sats_seal import load_priv_bytes
    return load_priv_bytes(data, resolved)


# --------------------------------------------------------------------------- #
# Operator entry-point guard
# --------------------------------------------------------------------------- #

def default_work_tree() -> str:
    """The shipped tree: the directory this module lives in, one level up."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def assert_operator_key(priv_path: str, work_tree: str | None = None, platform: str | None = None) -> dict:
    """Refuse a key that is not in custody. The shared custody choke point used by load_signing_key."""
    return check_key_custody(priv_path, work_tree or default_work_tree(), platform=platform)
