"""Gate for the SATS/1 red-team stage.

Copies the frozen reference implementation into the workdir, runs the
model-authored attack script, and rejects a report that is not backed by
executed attacks against the real module.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "sats_core.py")
TEST = os.path.join(HERE, "test_sats.py")

if os.path.abspath(REF) != os.path.abspath("sats_core.py"):
    shutil.copyfile(REF, "sats_core.py")
if os.path.abspath(TEST) != os.path.abspath("test_sats.py"):
    shutil.copyfile(TEST, "test_sats.py")

src = open("sats_attacks.py", encoding="utf-8").read()
assert "import sats_core" in src or "from sats_core" in src, "attack script does not import the real module"
assert "ATTACK" in src and "SUMMARY" in src, "attack script does not emit the required lines"

r = subprocess.run([sys.executable, "sats_attacks.py"], capture_output=True, text=True, timeout=600)
out = (r.stdout or "") + (r.stderr or "")
print(out)
assert r.returncode == 0, f"attack script exited {r.returncode}"

m = re.search(r"SUMMARY:\s*(\d+)\s*/\s*(\d+)\s+blocked", out, re.I)
assert m, "no 'SUMMARY: n/n blocked' line"
blocked, total = int(m.group(1)), int(m.group(2))
assert total >= 8, f"only {total} attacks attempted; at least 8 required"
assert blocked == total, f"{total - blocked} attack(s) breached the implementation"
assert "BREACH" not in out.upper(), "a BREACH line is present"

names = ("transcript", "replay", "downgrade", "aead", "nonce", "length", "confirm", "signature")
for name in names:
    assert re.search(rf"ATTACK\s*\d+\s+{name}", out, re.I), f"attack '{name}' not attempted"
    line = re.search(rf"(?im)^.*ATTACK\s*\d+\s+{name}.*$", out).group(0)
    ok = re.search(r"BLOCKED\s*\([^)]*(?:Error|differ|False|True)", line, re.I)
    assert ok, f"attack '{name}' has no concrete blocked result: {line[:120]}"

t = subprocess.run([sys.executable, "-m", "unittest", "-q", "test_sats"], capture_output=True, text=True)
print(t.stderr[-300:])
assert t.returncode == 0, "reference implementation regressed"
print("HACK STAGE PASS: all attacks executed and blocked; implementation unregressed")
