"""What a test needs from the checkout, expressed as a skip rather than a failure.

The suite tests two different things: the codec, which is portable, and *this checkout* - its docs, its
shipped keys, the orchestrator's `dispatch.py` one directory up, the plan document, and the supply audit
that reads whichever root it is given. On a worker there is no checkout, so those tests used to fail and
`worker_gate.py` had to exclude them by name. An exclusion list rots quietly; a skip announces itself in
the output and keeps the module importable.

`require_*()` install a `load_tests` hook that replaces the module's tests with a single skipped case,
so the run stays green and the reason appears in the transcript. Raising `SkipTest` at import time does
*not* work: the loader propagates it and the whole run dies with rc 1, which is the failure mode this
file exists to remove. `HAVE_*` exist for the modules where only some classes need the resource, so the
rest of the file keeps running on a worker.
"""

from __future__ import annotations

import inspect
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def has_docs() -> bool:
    docs = os.path.join(ROOT, "docs")
    return os.path.isdir(docs) and any(n.endswith(".md") for n in os.listdir(docs))


def has_keys() -> bool:
    keys = os.path.join(HERE, "keys")
    return os.path.isdir(keys) and bool(os.listdir(keys))


def has_dispatch() -> bool:
    return os.path.isfile(os.path.join(ROOT, "dispatch.py"))


def has_plan() -> bool:
    return os.path.isfile(os.path.join(HERE, "secure-transaction-plan.md"))


def has_release_artefacts() -> bool:
    return has_docs() and os.path.isfile(os.path.join(ROOT, "MANIFEST.md"))


def is_repo_root() -> bool:
    """True where this tree is the checkout the supply audit is written for, not a worker's copy."""
    return os.path.isfile(os.path.join(ROOT, "pve_deploy.py")) and has_docs()


HAVE_DOCS = has_docs()
HAVE_KEYS = has_keys()
HAVE_DISPATCH = has_dispatch()
HAVE_PLAN = has_plan()
HAVE_RELEASE_ARTEFACTS = has_release_artefacts()
IS_REPO_ROOT = is_repo_root()

NEEDS_DOCS = "needs the checkout's docs/, which the deploy does not carry"
NEEDS_KEYS = "needs sats/keys/, the shipped key material, which is host state"
NEEDS_DISPATCH = "needs dispatch.py one directory up, the orchestrator's tool"
NEEDS_PLAN = "needs the plan document that sits beside the checkout"
NEEDS_RELEASE = "needs the release artefacts (docs/, MANIFEST.md) to hash"
NEEDS_ROOT = "audits this checkout's root; a worker copy is a different tree"


def _skip_this_module(reason: str) -> None:
    """Install a `load_tests` hook in the *calling* module that records one skipped case."""
    target = None
    for frame_info in inspect.stack():
        if frame_info.frame.f_globals.get("__file__") != __file__:
            target = frame_info.frame.f_globals      # the first frame outside this file
            break
    if target is None:
        raise RuntimeError("require_*() must be called from a test module")
    target.pop("load_tests", None)

    def load_tests(loader, standard_tests, pattern):
        case = type("SkippedModule", (unittest.TestCase,),
                    {"test_skipped": lambda self: self.skipTest(reason)})
        return unittest.TestSuite([case("test_skipped")])

    target["load_tests"] = load_tests


def _require(condition: bool, reason: str) -> None:
    if not condition:
        _skip_this_module(reason)


def require_docs() -> None:
    _require(HAVE_DOCS, NEEDS_DOCS)


def require_keys() -> None:
    _require(HAVE_KEYS, NEEDS_KEYS)


def require_dispatch() -> None:
    _require(HAVE_DISPATCH, NEEDS_DISPATCH)


def require_plan() -> None:
    _require(HAVE_PLAN, NEEDS_PLAN)


def require_release_artefacts() -> None:
    _require(HAVE_RELEASE_ARTEFACTS, NEEDS_RELEASE)
