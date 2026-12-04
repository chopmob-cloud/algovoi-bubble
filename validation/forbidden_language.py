#!/usr/bin/env python3
"""Deterministic forbidden-language gate for the public Bubble bundle.

The claims register (docs/claims.md, "Language that must not be used") bans a
fixed set of phrases. Two independent model lanes were asked to catch a planted
"under any compute" overclaim and neither did, so this check does not rely on a
model opinion: it scans the bytes.

A phrase is allowed ONLY inside an explicit renunciation context:
  * the claims register's "Language that must not be used" section,
  * the README's "Language this project does not use" section,
  * a line that negates it ("not a claim of ...", "does not", "never").

Exit 0 = clean, exit 1 = a banned phrase is asserted somewhere it should not be.
"""
import re
import sys
from pathlib import Path

BANNED = [
    "quantum-proof",
    "quantum proof",
    "unbreakable",
    "cannot be squashed",
    "harder to forge",
    "under any compute",
    "unbounded-compute",
    "k-of-n protects the key",
]

# Sections whose whole purpose is to renounce the wording.
RENU_SECTION = re.compile(
    r"^##\s+(Language that must not be used|Language this project does not use)",
    re.I | re.M,
)
NEGATION = re.compile(
    r"(not a claim|not a guarantee|does not|do not|never|must not|renounce|"
    r"forbidden|banned|retired|no claim|not against|it is not|\bis not\b|"
    r"no test here)",
    re.I,
)


def sections(text):
    """Yield (start, end, in_renunciation_section) for every line offset."""
    marks = [m.start() for m in RENU_SECTION.finditer(text)]
    heads = [m.start() for m in re.finditer(r"^##\s", text, re.M)]
    spans = []
    for s in marks:
        nxt = [h for h in heads if h > s]
        spans.append((s, nxt[0] if nxt else len(text)))
    return spans


def units(line):
    """Split a line into the spans a negation may legitimately excuse.

    A markdown table row is several independent assertions: a claim cell and a
    'what it does not cover' cell. A negation in the latter must NOT excuse an
    overclaim in the former, so each cell is judged on its own.
    """
    if line.lstrip().startswith("|"):
        return [c for c in line.split("|")]
    return [line]


def scan(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    spans = sections(text)
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        off = text.find(line)
        in_renu = any(a <= off < b for a, b in spans)
        if in_renu:
            continue
        for cell in units(line):
            for phrase in BANNED:
                if phrase.lower() not in cell.lower():
                    continue
                if NEGATION.search(cell):
                    continue
                # A quoted phrase discussed as language ("the \"unbreakable\" claim")
                # is a mention, not an assertion.
                if re.search(r'["\u201c]' + re.escape(phrase) + r'["\u201d]', cell, re.I) \
                        and re.search(r"language|wording|phrase|claim|says|said", cell, re.I):
                    continue
                hits.append((i, phrase, line.strip()[:160]))
    return hits


def main():
    root = Path(sys.argv[1])
    skip = {".proof", ".hermes", ".git", "validation-logs", "__pycache__", "media"}
    files = sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix in {".md", ".txt"}
        and not (set(p.relative_to(root).parts) & skip)
    )
    total = 0
    for p in files:
        hits = scan(p)
        for line, phrase, snippet in hits:
            print(f"BANNED {p.relative_to(root).as_posix()}:{line} [{phrase}] {snippet}")
            total += 1
    print(f"scanned {len(files)} text files; banned assertions: {total}")
    if total:
        print("FORBIDDEN LANGUAGE GATE: FAIL")
        return 1
    print("FORBIDDEN LANGUAGE GATE: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
