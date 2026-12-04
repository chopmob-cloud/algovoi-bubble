"""Secret sweep over the staged tree, with a planted-secret control.

Prints every hit as file:line:pattern. The two fixture PEMs the delivery documents are
expected; anything else is a finding. The control plants a synthetic key, requires the
scanner to fire, then removes it -- a scanner that cannot find a planted secret is not
evidence of absence.
"""
import os
import re
import sys

TREE = sys.argv[1]
PATTERNS = {
    "pem-private-key": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "openssh-private-key": rb"-----BEGIN OPENSSH PRIVATE KEY-----",
    "aws-access-key": rb"AKIA[0-9A-Z]{16}",
    "github-pat": rb"ghp_[A-Za-z0-9]{36}",
    "github-fine-grained": rb"github_pat_[A-Za-z0-9_]{20,}",
    "slack-token": rb"xox[baprs]-[A-Za-z0-9-]{10,}",
    "openai-style-key": rb"sk-[A-Za-z0-9]{20,}",
    "mistral-style-key": rb"\b[A-Za-z0-9]{32}\b",  # noisy: reported separately, not a hit
}
SKIP_DIRS = {"__pycache__", ".git", "artefacts", "logs"}
# The 32-char bare-token pattern matches ordinary identifiers; it is counted, not reported.
NOISY = {"mistral-style-key"}


def scan(root):
    hits, files, noisy = [], 0, 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = os.path.join(dirpath, name)
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            files += 1
            for label, pat in PATTERNS.items():
                for m in re.finditer(pat, data):
                    if label in NOISY:
                        noisy += 1
                        continue
                    line = data[: m.start()].count(b"\n") + 1
                    hits.append((os.path.relpath(p, root), line, label))
    return hits, files, noisy


hits, files, noisy = scan(TREE)
print(f"files scanned: {files}")
print(f"bare-32-char tokens (noise, counted not reported): {noisy}")
print(f"secret hits: {len(hits)}")
for f, line, label in sorted(hits):
    print(f"  HIT {f}:{line} {label}")

# --- planted control ---
plant = os.path.join(TREE, "planted-secret-control.txt")
# Synthetic, not a real credential: a well-formed PEM header with an obvious dummy body.
open(plant, "wb").write(
    b"-----BEGIN RSA PRIVATE KEY-----\n"
    b"PLANTED-CONTROL-NOT-A-REAL-KEY-0000000000000000\n"
    b"-----END RSA PRIVATE KEY-----\n"
)
try:
    hits2, _, _ = scan(TREE)
    fired = any(f == "planted-secret-control.txt" for f, _, _ in hits2)
    print(f"CONTROL planted secret detected: {fired}")
    if not fired:
        print("CONTROL VOID -- scanner cannot find a planted secret")
        sys.exit(3)
finally:
    os.remove(plant)
hits3, _, _ = scan(TREE)
print(f"after removal, hits back to baseline: {len(hits3) == len(hits)}")
print(f"planted file removed: {not os.path.exists(plant)}")
