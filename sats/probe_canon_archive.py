"""Archive compatibility probe for the strict encoder.

Two different artefacts, two different rules:

- `ledger.jsonl` — each line is hash-chained: block_hash covers the canonical text of that line, and a
  later block covers its predecessor's hash. These lines can never be re-encoded, so `sats_canon.dumps`
  must reproduce them byte-for-byte.
- `manifest.json` — pretty-printed (`indent=2`) and signed as raw file bytes, so its JSON layout is free
  for new bubbles; old ones stay verifiable because verification reads the bytes on disk. This probe
  therefore reports manifests separately instead of demanding compact form.

Run from sats/ so `sats_canon` is importable. Exits 1 if any hash-chained line is not reproduced exactly.
"""
import glob
import sys

import sats_canon as C

ledgers = sorted(glob.glob("../archive/**/ledger.jsonl", recursive=True))
manifests = sorted(glob.glob("../archive/**/manifest.json", recursive=True))

checked = not_canonical = 0
problems = []
for path in ledgers:
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            text = line.rstrip("\n")
            if not text.strip():
                continue
            checked += 1
            try:
                parsed = C.loads(text)
            except C.CanonError as exc:
                not_canonical += 1
                problems.append(f"{path}:{lineno} refused: {exc}")
                continue
            if C.dumps(parsed) != text:
                not_canonical += 1
                if len(problems) < 3:
                    problems.append(f"{path}:{lineno} re-encodes differently: {text[:70]}")

print(f"ledger files: {len(ledgers)}   hash-chained lines checked: {checked}   not byte-identical: {not_canonical}")
for p in problems[:3]:
    print("  " + p)

for path in manifests:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        parsed = C.loads(text)
        verdict = "parses strictly"
        verdict += f", compact re-encode differs: {C.dumps(parsed) != text.strip()}"
    except C.CanonError:
        verdict = "indented form (expected: the signature covers the file bytes)"
    print(f"manifest {path}: {verdict}")

probes_false = {
    "leading space": ' {"a": 1}',
    "compact form": '{"a":1}',
    "key order swapped": '{"b": 2, "a": 1}',
    "trailing newline": '{"a": 1}\n',
}
probes_true = {
    "plain": '{"a": 1}',
    "escaped non-ascii": '{"a": "caf\\u00e9"}',
    "archive float": '{"residual_risk": 0.01}',
}
literal = '{"a": "caf\u00e9"}'

bad = 0
print("--- non-canonical variants (must be False):")
for name, text in probes_false.items():
    ok = C.roundtrips(text)
    bad += ok
    print(f"  {name}: roundtrips={ok}")
print("--- canonical forms (must be True):")
for name, text in probes_true.items():
    ok = C.roundtrips(text)
    bad += (not ok)
    print(f"  {name}: roundtrips={ok}")
print(f"--- literal non-ascii (must be False): roundtrips={C.roundtrips(literal)}")
bad += C.roundtrips(literal)

verdict = "OK" if not_canonical == 0 and bad == 0 else "FAILED"
print(f"PROBE {verdict}")
sys.exit(0 if verdict == "OK" else 1)
