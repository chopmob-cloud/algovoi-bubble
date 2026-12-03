"""Gate: every .py file the docs name is either in the bundle or registered.

A reader who follows a filename out of a doc and finds nothing there has been told
something false, whether the sentence meant it or not. The estate shipped 34 such
names: modules that were planned and never built, tools that stayed on another host,
and a handful of files that were simply renamed on the way into sats/.

The rule this test enforces is deliberately the weakest one that keeps the docs
honest: a cited name must exist somewhere in the bundle, or `docs/REFERENCED-FILES.md`
must say what it is and where it lives. The registry is checked in both directions -
a row for a name nothing cites is also a failure, so it cannot rot into a dumping
ground for names that used to be mentioned.
"""

import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.join(ROOT, "docs")

import checkout  # noqa: E402

checkout.require_docs()   # a worker has no docs/, and that is not a codec failure
REGISTRY = os.path.join(DOCS, "REFERENCED-FILES.md")

# A python filename as written in prose, in backticks or bare.
PY_NAME = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*\.py)\b")
# A filename as written in prose, any extension, with or without a directory.
FILE_NAME = re.compile(r"\b([A-Za-z0-9_][A-Za-z0-9_./\-]*\.[A-Za-z0-9]{1,10})\b")
# | `name.ext` | location | note |  -- the registry cites json, txt, log and pem too.
# A .py-only pattern silently dropped every other row, so those claims were never
# parsed, never classified and never checked, with or without the foreign opt-in.
ROW = re.compile(r"^\|\s*`([A-Za-z0-9_][A-Za-z0-9_./\-]*\.[A-Za-z0-9]{1,10})`\s*\|\s*([^|]+?)\s*\|\s*(.*?)\s*\|\s*$")

# Where a name may live. Every registry row has to start with one of these, so a row
# cannot say "somewhere" and pass.
LOCATIONS = (
    "work/",
    "elsewhere in this bundle",
    "elsewhere on this host",
    "dot239",
    "/opt/",
    "cache/",
    "not built",
    "quoted",
    "key material",
)


def bundle_files(root: str = ROOT) -> set:
    """Every filename present anywhere in the bundle, by basename."""
    found = set()
    for _dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".proof")]
        found.update(names)
    return found


def cited_names(docs_dir: str = DOCS, pattern=PY_NAME, basenames: bool = False) -> dict:
    """name -> set of docs that cite it.

    The default pattern is the historical .py prose scan. Pass FILE_NAME with
    basenames=True to recognise every registered row, including non-.py names and
    names written with a directory prefix (`sats/verify.py` cites `verify.py`).
    """
    cited = {}
    for name in sorted(os.listdir(docs_dir)):
        if not name.endswith(".md") or name == "REFERENCED-FILES.md":
            continue
        with open(os.path.join(docs_dir, name), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for m in pattern.finditer(text):
            token = m.group(1)
            cited.setdefault(token, set()).add(name)
            if basenames:
                cited.setdefault(os.path.basename(token), set()).add(name)
    return cited


def registry_rows(registry: str = REGISTRY) -> dict:
    """name.py -> (location, note) from the registry table."""
    rows = {}
    if not os.path.isfile(registry):
        return rows
    with open(registry, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = ROW.match(line.rstrip("\n"))
            if m:
                rows[m.group(1)] = (m.group(2), m.group(3))
    return rows


def unregistered(cited: dict, present: set, rows: dict) -> dict:
    """Cited names that are neither in the bundle nor registered."""
    return {n: d for n, d in cited.items() if n not in present and n not in rows}


def dead_rows(cited: dict, rows: dict) -> list:
    """Registered names that nothing cites."""
    return sorted(set(rows) - set(cited))


# A path written in backticks inside a registry row.
QUOTED_PATH = re.compile(r"`([^`]*[/\\][^`]*)`")


def quoted_paths(rows: dict) -> dict:
    """name.py -> the host paths its row names, so the claim can be checked rather than read."""
    out = {}
    for name, (location, _note) in rows.items():
        out[name] = QUOTED_PATH.findall(location)
    return out


# A registry row may name a path on another machine. W1 (78e7169) made the suite
# host-portable -- "a test needing the checkout skips with a reason rather than
# failing" -- and wrote these rows from what was seen on the authoring host,
# "verified by ls before the rows were written". Asserting that another host's
# absolute paths exist here fails on every worker and in the clean room even though
# the rows are accurate. That is the defect this classification removes.
#
# The exemption is deliberately narrow: only an ABSOLUTE path OUTSIDE this checkout
# is foreign. Every relative path, and every absolute path inside the checkout, is
# still checked here, so a renamed or deleted bundle file is still caught.
FOREIGN_DISPOSITION = "elsewhere on this host"

# A Windows drive or UNC path. posixpath.isabs("C:/Users/...") is False, so on a Linux
# worker such a path looked RELATIVE and was checked against the checkout -- which is
# how this gate failed in the clean room after the first attempt at the fix. Absolute
# must mean absolute on either family, on any host.
WIN_ABS = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def is_absolute(path: str) -> bool:
    return os.path.isabs(path) or bool(WIN_ABS.match(path))


def is_inside(path: str, root: str) -> bool:
    """True when an absolute path lies within root."""
    p = os.path.expanduser(path.strip())
    if WIN_ABS.match(p) and os.name != "nt":
        return False        # a Windows path cannot lie inside a POSIX checkout
    p = os.path.normcase(os.path.abspath(p))
    r = os.path.normcase(os.path.abspath(root))
    return p == r or p.startswith(r + os.sep)


def split_claims(rows: dict, root: str = ROOT) -> tuple:
    """name -> paths, separated into (checkable here, about another host)."""
    local, foreign = {}, {}
    for name, (location, _note) in rows.items():
        for p in QUOTED_PATH.findall(location):
            q = os.path.expanduser(p.strip())
            if is_absolute(q) and not is_inside(q, root):
                foreign.setdefault(name, []).append(p)
            else:
                local.setdefault(name, []).append(p)
    return local, foreign


def undispositioned_foreign(rows: dict, root: str = ROOT) -> dict:
    """Foreign paths on rows that do not say they are about another host. Without
    this rule any row could claim the exemption, so it is what keeps split_claims
    honest."""
    bad = {}
    for name, (location, _note) in rows.items():
        if location.startswith(FOREIGN_DISPOSITION):
            continue
        for p in QUOTED_PATH.findall(location):
            q = os.path.expanduser(p.strip())
            if is_absolute(q) and not is_inside(q, root):
                bad.setdefault(name, []).append(p)
    return bad


def verify_foreign() -> bool:
    """Opt-in: also assert the rows that name another machine's paths.

    Set SATS_VERIFY_FOREIGN=1 on the host that owns those paths. Off by default so
    the suite runs anywhere; on there, the disposition is checkable again and cannot
    rot into prose.
    """
    return os.environ.get("SATS_VERIFY_FOREIGN") == "1"


def checked_claims(rows: dict, root: str = ROOT) -> dict:
    """The paths this run asserts: local always, foreign only under the opt-in."""
    local, foreign = split_claims(rows, root)
    if not verify_foreign():
        return local
    out = {name: list(paths) for name, paths in local.items()}
    for name, paths in foreign.items():
        out.setdefault(name, []).extend(paths)
    return out


class DocsReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cited = cited_names()
        self.cited_all = cited_names(pattern=FILE_NAME, basenames=True)
        self.present = bundle_files()
        self.rows = registry_rows()

    def test_every_cited_file_exists_or_is_registered(self) -> None:
        missing = unregistered(self.cited, self.present, self.rows)
        if missing:
            lines = [f"{n} (cited by {', '.join(sorted(docs))})" for n, docs in sorted(missing.items())]
            self.fail(
                "docs/ cites files that are neither in the bundle nor registered in "
                "docs/REFERENCED-FILES.md:\n  " + "\n  ".join(lines)
            )

    def test_registry_has_no_dead_rows(self) -> None:
        dead = dead_rows(self.cited_all, self.rows)
        self.assertEqual(dead, [], f"REFERENCED-FILES.md lists files nothing cites: {dead}")

    def test_registry_rows_say_where_the_file_is(self) -> None:
        bad = {
            name: location
            for name, (location, _note) in self.rows.items()
            if not any(location.startswith(prefix) or prefix in location for prefix in LOCATIONS)
        }
        self.assertEqual(
            bad, {},
            f"each row must start with one of {LOCATIONS}; these do not: {bad}",
        )

    def test_every_registry_row_carries_a_note(self) -> None:
        bare = sorted(name for name, (_loc, note) in self.rows.items() if not note.strip())
        self.assertEqual(bare, [], f"registry rows without a note: {bare}")

    def test_a_row_that_names_a_path_names_one_that_exists(self) -> None:
        """A disposition that says "it is at X" must be checkable, or it is just prose.

        Claims this checkout can verify are always asserted. A row dispositioned
        "elsewhere on this host" names a path on the machine that wrote it, so by
        default only its disposition is checked here; asserting its existence made
        the suite fail on every other host. SATS_VERIFY_FOREIGN=1 asserts those paths
        too on the host that owns them, so the guarantee is available where it can be
        met. TestRegistryPortability carries the controls that keep this narrow.
        """
        broken = {
            name: paths
            for name, paths in checked_claims(self.rows).items()
            for p in paths
            if not os.path.exists(os.path.expanduser(p.strip()))
        }
        self.assertEqual(broken, {}, f"registry rows name paths that do not exist: {broken}")

    def test_registry_parses_rows_that_are_not_python(self) -> None:
        """The registry cites json, txt, log and pem files too; a .py-only parser
        silently drops those rows, so their claims are never checked at all."""
        for name in ("level-topics.json", "dot239/evidence/gameplay-audit.json"):
            self.assertIn(name, self.rows,
                          f"registry row {name} was not parsed, so nothing checks it")

    def test_a_non_python_row_reaches_the_existence_check(self) -> None:
        d, docs, registry = self._fixture()
        missing = os.path.join(d, "data.json").replace("\\", "/")
        with open(registry, "a", encoding="utf-8") as fh:
            fh.write("| `data.json` | elsewhere in this bundle: `%s` | a json claim |\n"
                     % missing)
        rows = registry_rows(registry)
        self.assertIn("data.json", rows)
        local, _foreign = split_claims(rows, d)
        broken = {n: [p for p in ps if not os.path.exists(p)] for n, ps in local.items()}
        broken = {n: ps for n, ps in broken.items() if ps}
        self.assertEqual(broken, {"data.json": [missing]},
                         "a non-.py row naming a missing local path must be reported")

    # -- negative controls: the same checks, on a tree built to fail them ----------
    def _fixture(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        docs = os.path.join(d, "docs")
        os.makedirs(docs)
        with open(os.path.join(d, "present.py"), "w", encoding="utf-8") as fh:
            fh.write("# shipped\n")
        with open(os.path.join(docs, "a.md"), "w", encoding="utf-8") as fh:
            fh.write("Ships `present.py`, names `elsewhere.py` (registered) and `ghost.py`.\n")
        registry = os.path.join(docs, "REFERENCED-FILES.md")
        with open(registry, "w", encoding="utf-8") as fh:
            fh.write("| file | where it lives | what it is |\n|---|---|---|\n")
            fh.write("| `elsewhere.py` | not built | planned, never written |\n")
            fh.write("| `never_cited.py` | not built | a dead row |\n")
        return d, docs, registry

    def test_dangling_name_is_reported(self) -> None:
        d, docs, registry = self._fixture()
        missing = unregistered(cited_names(docs), bundle_files(d), registry_rows(registry))
        self.assertEqual(list(missing), ["ghost.py"], missing)

    def test_dead_registry_row_is_reported(self) -> None:
        d, docs, registry = self._fixture()
        self.assertEqual(dead_rows(cited_names(docs), registry_rows(registry)), ["never_cited.py"])

    def test_a_path_that_does_not_exist_is_reported(self) -> None:
        d, docs, registry = self._fixture()
        missing = os.path.join(d, "not_here.py").replace("\\", "/")
        with open(registry, "a", encoding="utf-8") as fh:
            fh.write("| `moved.py` | elsewhere in this bundle: `%s` | claims a path |\n"
                     % missing)
        rows = registry_rows(registry)
        self.assertEqual(quoted_paths(rows)["moved.py"], [missing])
        # A local claim, so the gate must report it. Dispositioned "elsewhere on this
        # host" this row would be a legitimate foreign claim and nothing would bite.
        local, _foreign = split_claims(rows, d)
        broken = {
            name: paths
            for name, paths in local.items()
            for p in paths
            if not os.path.exists(os.path.expanduser(p.strip()))
        }
        self.assertEqual(broken, {"moved.py": [missing]},
                         "a local claim that does not exist must be reported")


class TestRegistryPortability(unittest.TestCase):
    """A row may name a path on another machine; the gate must not fail here for it.

    W1 (78e7169) made the suite host-portable -- "a test needing the checkout skips
    with a reason rather than failing" -- and recorded these rows as seen on the
    authoring host, "verified by ls before the rows were written". Asserting that
    another host's absolute paths exist here broke that property on every worker and
    in the clean room, while the rows themselves were accurate.

    The exemption is only safe while it is narrow, so each rule below carries a
    fixture that must still be reported. Without those, a registry with no local
    claims would pass this gate vacuously.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def _row(self, name, location):
        return {name: (location, "a note")}

    def test_a_path_inside_the_checkout_is_a_local_claim(self):
        inside = os.path.join(self.root, "work", "here.py")
        local, foreign = split_claims(
            self._row("here.py", "elsewhere in this bundle: `%s`" % inside), self.root)
        self.assertEqual(local, {"here.py": [inside]})
        self.assertEqual(foreign, {})

    def test_a_relative_path_is_a_local_claim(self):
        local, foreign = split_claims(
            self._row("rel.py", "work/: `work/rel.py`"), self.root)
        self.assertEqual(local, {"rel.py": ["work/rel.py"]})
        self.assertEqual(foreign, {})

    def test_an_absolute_path_outside_the_checkout_is_a_foreign_claim(self):
        outside = os.path.join(self.root, "..", "elsewhere", "gone.py")
        local, foreign = split_claims(
            self._row("gone.py", "elsewhere on this host: `%s`" % outside), self.root)
        self.assertEqual(local, {})
        self.assertEqual(foreign, {"gone.py": [outside]})

    def test_a_missing_local_path_is_still_reported(self):
        """The exemption must not blunt the gate: a local claim that does not exist is
        a defect on any host, and this is the control that proves it still bites."""
        missing = os.path.join(self.root, "work", "not_here.py")
        rows = self._row("not_here.py", "elsewhere in this bundle: `%s`" % missing)
        local, _ = split_claims(rows, self.root)
        broken = {n: ps for n, ps in local.items()
                  for p in ps if not os.path.exists(os.path.expanduser(p.strip()))}
        self.assertEqual(broken, {"not_here.py": [missing]})

    def test_a_foreign_path_under_a_local_disposition_is_reported(self):
        """A foreign path is legitimate only on a row that says it is about another
        host. Smuggling one under a local disposition is the defect this catches."""
        outside = os.path.abspath(os.path.join(self.root, "..", "smuggled.py"))
        rows = self._row("smuggled.py", "work/: `%s`" % outside)
        self.assertEqual(
            undispositioned_foreign(rows, self.root),
            {"smuggled.py": [outside]})

    def test_a_dispositioned_foreign_path_is_not_reported(self):
        outside = os.path.abspath(os.path.join(self.root, "..", "declared.py"))
        rows = self._row("declared.py", "elsewhere on this host: `%s`" % outside)
        self.assertEqual(
            undispositioned_foreign(rows, self.root), {})

    def test_a_windows_drive_path_is_foreign_on_any_host(self):
        """The clean-room defect: posixpath.isabs("C:/...") is False, so a Linux worker
        treated another host's drive path as relative and failed the gate."""
        p = "C:/Users/admin/local/dot239/christine_library_gate.py"
        rows = self._row("christine_library_gate.py", "elsewhere on this host: `%s`" % p)
        local, foreign = split_claims(rows, self.root)
        self.assertEqual(local, {})
        self.assertEqual(foreign, {"christine_library_gate.py": [p]})
        self.assertEqual(undispositioned_foreign(rows, self.root), {})

    def test_a_windows_drive_path_under_a_local_disposition_is_reported(self):
        p = "C:/Users/admin/local/smuggled.py"
        rows = self._row("smuggled.py", "work/: `%s`" % p)
        self.assertEqual(undispositioned_foreign(rows, self.root), {"smuggled.py": [p]})

    def test_a_unc_path_is_foreign_on_any_host(self):
        p = "\\\\fileserver\\share\\tool.py"
        rows = self._row("tool.py", "elsewhere on this host: `%s`" % p)
        local, foreign = split_claims(rows, self.root)
        self.assertEqual(local, {})
        self.assertEqual(foreign, {"tool.py": [p]})

    def test_every_foreign_claim_in_the_real_registry_is_dispositioned(self):
        """The live registry must satisfy the rule, not just the fixtures."""
        rows = registry_rows()
        self.assertEqual(undispositioned_foreign(rows), {},
                         "a row names another host's path without saying so")

    def test_foreign_paths_are_not_asserted_by_default(self):
        # outside the fixture root, so it is a foreign claim and not a local one
        gone = (self.root + "-foreign/gone.py").replace("\\", "/")
        rows = self._row("gone.py", "elsewhere on this host: `%s`" % gone)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SATS_VERIFY_FOREIGN", None)
            self.assertFalse(verify_foreign())
            self.assertEqual(checked_claims(rows, self.root), {})
        local, foreign = split_claims(rows, self.root)
        self.assertEqual(local, {})
        self.assertEqual(foreign, {"gone.py": [gone]})

    def test_the_opt_in_asserts_a_foreign_path_that_is_missing(self):
        gone = (self.root + "-foreign/gone.py").replace("\\", "/")
        rows = self._row("gone.py", "elsewhere on this host: `%s`" % gone)
        with mock.patch.dict(os.environ, {"SATS_VERIFY_FOREIGN": "1"}):
            self.assertTrue(verify_foreign())
            checked = checked_claims(rows, self.root)
            broken = {}
            for n, ps in checked.items():
                miss = [p for p in ps if not os.path.exists(p)]
                if miss:
                    broken[n] = miss
        self.assertEqual(broken, {"gone.py": [gone]},
                         "with the opt-in on, a missing foreign path must be reported")

    def test_the_opt_in_keeps_a_foreign_path_that_exists(self):
        other = self.root + "-foreign"
        os.makedirs(other, exist_ok=True)
        self.addCleanup(shutil.rmtree, other, True)
        here = (other + "/here.py").replace("\\", "/")
        with open(here, "w", encoding="utf-8") as fh:
            fh.write("# owned by this host\n")
        rows = self._row("here.py", "elsewhere on this host: `%s`" % here)
        with mock.patch.dict(os.environ, {"SATS_VERIFY_FOREIGN": "1"}):
            checked = checked_claims(rows, self.root)
            broken = {}
            for n, ps in checked.items():
                miss = [p for p in ps if not os.path.exists(p)]
                if miss:
                    broken[n] = miss
        self.assertEqual(checked, {"here.py": [here]})
        self.assertEqual(broken, {})


if __name__ == "__main__":
    unittest.main()
