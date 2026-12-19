# SPDX-License-Identifier: Apache-2.0
"""Packaged public conformance check for Bubble custody plugins."""
from __future__ import annotations

import argparse
import json
import os
import sys

import bubble_custody_plugins as BP


def _pairs(values: list[str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in values or []:
        if "=" not in item:
            raise SystemExit(f"expected key=value, got {item!r}")
        key, value = item.split("=", 1)
        result[key] = value
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin", required=True, help="allowlisted plugin name")
    parser.add_argument("--config", action="append", metavar="KEY=VALUE")
    parser.add_argument("--key", action="append", metavar="ALGORITHM=KEY_ID")
    parser.add_argument("--json", dest="as_json", action="store_true")
    args = parser.parse_args(argv)
    allowlist = tuple(
        item.strip()
        for item in os.environ.get(BP.ALLOWLIST_ENV, "").split(",")
        if item.strip()
    )
    try:
        plugin = BP.load_plugins(allowlist=allowlist).get(args.plugin)
    except BP.PluginError as exc:
        print(f"TCK refused: {type(exc).__name__}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - controlled CLI refusal
        print(f"TCK refused: {type(exc).__name__}", file=sys.stderr)
        return 1
    if plugin is None:
        print(
            f"plugin {args.plugin!r} is not loaded; install it and allowlist it "
            f"with {BP.ALLOWLIST_ENV}",
            file=sys.stderr,
        )
        return 1
    try:
        checks = BP.run_tck(
            plugin, config=_pairs(args.config), sample_keys=_pairs(args.key)
        )
    except BP.PluginError as exc:
        print(f"TCK refused: {type(exc).__name__}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - controlled CLI refusal
        print(f"TCK refused: {type(exc).__name__}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(checks, indent=2, sort_keys=True))
    else:
        for row in checks:
            state = "PASS" if row["passed"] else "SKIP"
            print(f"{state} {row['check']}: {row['detail']}")
    return 0 if all(row["passed"] for row in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
