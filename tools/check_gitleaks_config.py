#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression check for the vendored gitleaks allowlist rewrite.

The 16 upstream gitleaks v8.24.3 sample keys in the gcp-api-key allowlist were
rewritten as `AIz[a]...` character-class regexes so GitHub secret scanning no
longer reads them as live google_api_key values.  This check guards that
rewrite without storing any literal key-shaped string in the repository:

  1. the gcp-api-key rule still carries exactly 16 allowlist regexes;
  2. the 16 upstream sample keys (decoded from a base64 fixture) match those
     regexes one-to-one;
  3. a planted key-shaped value matches none of them;
  4. .gitleaks.toml contains no literal Google-API-key-shaped string.

With --upstream PATH, it also checks that the fixture keys equal the literal
allowlist entries in a downloaded upstream gitleaks v8.24.3 config, so the
upstream provenance can be replayed from the pinned URL.

Standard library only; run from the repository root.  Exit 0 on success, 1 on
any failure.
"""
import argparse
import base64
import hashlib
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / ".gitleaks.toml"
FIXTURE = ROOT / "tests" / "fixtures" / "gitleaks_upstream_sample_keys.b64"
LITERAL_KEY_SHAPE = re.compile(r"AIza[0-9A-Za-z_\-]{35}")


def fail(message):
    print(f"FAIL: {message}")
    return 1


def _upstream_literals(path):
    text = path.read_text(encoding="utf-8")
    start = text.index('id = "gcp-api-key"')
    end = text.index("[[rules]]", start + 10)
    block = text[start:end]
    return [line.strip().rstrip(",").strip("'") for line in block.splitlines()
            if line.strip().startswith("'''AIza")]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Regression check for the vendored gitleaks allowlist rewrite.")
    parser.add_argument("--upstream", type=Path,
                        help="optional downloaded upstream gitleaks v8.24.3 config to check fixture provenance")
    args = parser.parse_args(argv)
    try:
        config_text = CONFIG.read_text(encoding="utf-8")
        config = tomllib.loads(config_text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return fail(f"cannot read {CONFIG.name}: {exc}")

    rules = [r for r in config.get("rules", []) if r.get("id") == "gcp-api-key"]
    if len(rules) != 1:
        return fail(f"expected exactly one gcp-api-key rule, found {len(rules)}")
    allowlists = rules[0].get("allowlists", [])
    regexes = [rx for entry in allowlists for rx in entry.get("regexes", [])]
    if len(regexes) != 16:
        return fail(f"expected 16 gcp-api-key allowlist regexes, found {len(regexes)}")
    for rx in regexes:
        if not isinstance(rx, str) or not rx.startswith("AIz[a]"):
            return fail(f"allowlist entry is not an AIz[a] character-class regex: {rx!r}")

    try:
        encoded = FIXTURE.read_text(encoding="utf-8").splitlines()
        keys = [base64.b64decode(line, validate=True).decode("ascii")
                for line in encoded if line.strip()]
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return fail(f"cannot read sample-key fixture: {exc}")
    if len(keys) != 16 or len(set(keys)) != 16:
        return fail(f"fixture must hold 16 distinct sample keys, found {len(keys)}")
    if any(len(k) != 39 or not k.startswith("AIza") for k in keys):
        return fail("fixture contains a value that is not a 39-character sample key")
    if args.upstream is not None:
        try:
            upstream = _upstream_literals(args.upstream)
        except (OSError, ValueError) as exc:
            return fail(f"cannot read upstream config {args.upstream}: {exc}")
        if len(upstream) != 16 or sorted(upstream) != sorted(keys):
            return fail(f"fixture does not match the upstream allowlist ({len(upstream)} entries read)")

    for key in keys:
        matches = [rx for rx in regexes if re.fullmatch(rx, key)]
        if len(matches) != 1:
            return fail(f"sample key matched {len(matches)} allowlist regexes, expected 1")
    for rx in regexes:
        if sum(1 for key in keys if re.fullmatch(rx, key)) != 1:
            return fail(f"allowlist regex does not match exactly one sample key: {rx!r}")

    planted = "AIza" + hashlib.sha256(b"algovoi-planted-gitleaks-control").hexdigest()[:35]
    if planted in keys:
        return fail("planted key collides with the sample-key fixture")
    if any(re.fullmatch(rx, planted) for rx in regexes):
        return fail("planted key is allowed by the gcp-api-key allowlist")
    if LITERAL_KEY_SHAPE.search(config_text):
        return fail(".gitleaks.toml contains a literal Google-API-key-shaped string")

    print("check_gitleaks_config: PASS "
          "(16 allowlist regexes; 16/16 sample keys matched one-to-one; "
          "planted key refused; no literal key shapes"
          + ("; fixture matches upstream config" if args.upstream is not None else "") + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
