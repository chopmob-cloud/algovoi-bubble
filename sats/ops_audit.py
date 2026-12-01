import os
import re
import base64
from typing import List, Dict, Any

def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""

def _scan_python_file(root: str, rel: str, text: str,
                      listeners: List[Dict[str, Any]],
                      dangerous: List[Dict[str, Any]]) -> None:
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        # listener patterns
        if "socket.socket" in line:
            listeners.append({"file": rel, "line": i, "what": "socket.socket"})
        if ".bind(" in line:
            listeners.append({"file": rel, "line": i, "what": ".bind"})
        if ".listen(" in line:
            listeners.append({"file": rel, "line": i, "what": ".listen"})
        low = line.lower()
        if "http.server" in low:
            listeners.append({"file": rel, "line": i, "what": "http.server"})
        if "flask" in low:
            listeners.append({"file": rel, "line": i, "what": "flask"})
        if "fastapi" in low:
            listeners.append({"file": rel, "line": i, "what": "fastapi"})
        if "werkzeug" in low:
            listeners.append({"file": rel, "line": i, "what": "werkzeug"})
        if "uvicorn.run" in low:
            listeners.append({"file": rel, "line": i, "what": "uvicorn.run"})

        # dangerous calls
        if "eval(" in line:
            dangerous.append({"file": rel, "line": i, "what": "eval"})
        if "exec(" in line:
            dangerous.append({"file": rel, "line": i, "what": "exec"})
        if "pickle.loads" in line:
            dangerous.append({"file": rel, "line": i, "what": "pickle.loads"})
        if "marshal.loads" in line:
            dangerous.append({"file": rel, "line": i, "what": "marshal.loads"})


PEM_BEGIN = re.compile(r"-----BEGIN (?:EC |RSA )?PRIVATE KEY-----")
HEX_KEY = re.compile(r"\b[0-9a-fA-F]{96,}\b")
B64_RUN = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
KEYISH = re.compile(r"priv|secret", re.IGNORECASE)


def _scan_key_leak_file(root: str, rel: str, text: str,
                        leaks: List[Dict[str, Any]]) -> None:
    """Report private-key *material* only.

    Three forms: a PEM private-key block, a long hex run on a line that also says priv/secret,
    or a base64 run that decodes to DER (leading 0x30). Digests are 32 bytes (64 hex) and are
    deliberately below the hex threshold, so ledgers full of sha256 values report nothing.
    """
    covered = []  # (start, end) spans already reported, so one block is not double-counted

    for m in PEM_BEGIN.finditer(text):
        tail = text.find("-----END", m.end())
        block = text[m.start(): tail if tail != -1 else min(len(text), m.end() + 4000)]
        leaks.append({"file": rel, "match": block.strip()[:120]})
        covered.append((m.start(), tail if tail != -1 else m.end() + 4000))

    def _masked(pos: int) -> bool:
        return any(a <= pos < b for a, b in covered)

    for line in text.splitlines():
        if not KEYISH.search(line):
            continue
        for m in HEX_KEY.finditer(line):
            if not _masked(m.start()):
                leaks.append({"file": rel, "match": m.group(0)[:120]})

    for m in B64_RUN.finditer(text):
        if _masked(m.start()):
            continue
        chunk = m.group(0)
        try:
            decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True)
        except Exception:
            continue
        if decoded[:1] == b"\x30" and len(decoded) > 16:
            leaks.append({"file": rel, "match": chunk[:120]})


def _read_dependency(root: str) -> Dict[str, Any]:
    dep = {
        "pinned": False,
        "hashed": False,
        "pinned_version": None,
        "installed": None,
        "match": False,
    }
    lock_path = os.path.join(root, "requirements.lock")
    lock_text = _read_text(lock_path)
    if lock_text:
        for line in lock_text.splitlines():
            line = line.strip()
            m = re.match(r"^cryptography==([^ \t]+)", line)
            if m:
                dep["pinned"] = True
                dep["pinned_version"] = m.group(1)
                if "--hash=" in line:
                    dep["hashed"] = True
                break

    try:
        import cryptography
        dep["installed"] = cryptography.__version__
        if dep["pinned_version"] and dep["installed"] == dep["pinned_version"]:
            dep["match"] = True
    except Exception:
        dep["installed"] = None

    return dep


def audit(root: str) -> Dict[str, Any]:
    """
    Scan a directory tree for operational exposure risks.

    Returns a dictionary with keys:
        listeners, dangerous_calls, key_leaks, dependency, ok
    """
    listeners: List[Dict[str, Any]] = []
    dangerous_calls: List[Dict[str, Any]] = []
    key_leaks: List[Dict[str, Any]] = []

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            rel = os.path.relpath(fpath, root)

            # Python source files – skip self and test fixtures
            if fname.endswith(".py"):
                if fname == "ops_audit.py" or fname.startswith("test_"):
                    continue
                text = _read_text(fpath)
                if not text:
                    continue
                _scan_python_file(root, rel, text, listeners, dangerous_calls)
                continue

            # Files that may contain key material
            if any(fname.lower().endswith(ext) for ext in (".log", ".jsonl", ".md", ".txt", ".json")):
                text = _read_text(fpath)
                if not text:
                    continue
                _scan_key_leak_file(root, rel, text, key_leaks)

    dependency = _read_dependency(root)

    ok = (
        len(listeners) == 0
        and len(dangerous_calls) == 0
        and len(key_leaks) == 0
        and dependency.get("pinned")
        and dependency.get("hashed")
        and dependency.get("match")
    )

    return {
        "listeners": listeners,
        "dangerous_calls": dangerous_calls,
        "key_leaks": key_leaks,
        "dependency": dependency,
        "ok": ok,
    }
