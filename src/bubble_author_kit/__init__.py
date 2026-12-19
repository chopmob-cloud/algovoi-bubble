# SPDX-License-Identifier: Apache-2.0
"""Installed author kit for external Bubble custody provider plugins."""
from __future__ import annotations

import json
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent


def kit_paths() -> dict[str, str]:
    """Return the installed paths of the public author-kit files."""
    return {
        "api": str(KIT_ROOT / "CUSTODY-PLUGIN-API.md"),
        "schema": str(KIT_ROOT / "descriptor.schema.json"),
        "template": str(KIT_ROOT / "template_plugin.py"),
    }


def descriptor_schema() -> dict:
    return json.loads((KIT_ROOT / "descriptor.schema.json").read_text(encoding="utf-8"))


def main() -> int:
    for name, path in kit_paths().items():
        print(f"{name}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
