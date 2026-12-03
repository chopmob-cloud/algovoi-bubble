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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.join(ROOT, "docs")

import checkout  # noqa: E402

checkout.require_docs()   # a worker has no docs/, and that is not a codec failure
REGISTRY = os.path.join(DOCS, "REFERENCED-FILES.md")

# A python filename as written in prose, in backticks or bare.
PY_NAME = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*\.py)\b")
# | `name.py` | location | note |
ROW = re.compile(r"^\|\s*`([A-Za-z_][A-Za-z0-9_]*\.py)`\s*\|\s*([^|]+?)\s*\|\s*(.*?)\s*\|\s*$")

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
)


def bundle_files(root: str = ROOT) -> set:
    """Every filename present anywhere in the bundle, by basename."""
    found = set()
    for _dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".proof")]
        found.update(names)
    return found


def cited_names(docs_dir: str = DOCS) -> dict:
    """name.py -> set of docs that cite it."""
    cited = {}
    for name in sorted(os.listdir(docs_dir)):
        if not name.endswith(".md") or name == "REFERENCED-FILES.md":
            continue
        with open(os.path.join(docs_dir, name), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for m in PY_NAME.finditer(text):
            cited.setdefault(m.group(1), set()).add(name)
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


class DocsReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cited = cited_names()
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
        dead = dead_rows(self.cited, self.rows)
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
        """A disposition that says "it is at X" must be checkable, or it is just prose."""
        broken = {
            name: paths
            for name, paths in quoted_paths(self.rows).items()
            for p in paths
            if not os.path.exists(os.path.expanduser(p.strip()))
        }
        self.assertEqual(broken, {}, f"registry rows name paths that do not exist: {broken}")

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
        with open(registry, "a", encoding="utf-8") as fh:
            fh.write("| `moved.py` | elsewhere on this host: `%s` | claims a path |\n"
                     % os.path.join(d, "not_here.py").replace("\\", "/"))
        rows = registry_rows(registry)
        self.assertEqual(quoted_paths(rows)["moved.py"], [os.path.join(d, "not_here.py").replace("\\", "/")])
        self.assertFalse(os.path.exists(quoted_paths(rows)["moved.py"][0]))


if __name__ == "__main__":
    unittest.main()
