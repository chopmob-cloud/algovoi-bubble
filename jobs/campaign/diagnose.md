# Estate diagnostic (8020)

Produce `diagnose.py` so `test_diagnose.py` passes (12 tests). One editable file; stdlib only.

    class DiagnoseError(ValueError)
    inventory(root) -> {"modules": [...], "wired": [...], "inert": [...], "untested": [...], "tests": int}
    report(root) -> {"inventory": ..., "claims": int, "generated_by": str, "findings": [...]}

Definitions, and the gate builds a fixture with a known answer:

- `modules`: sorted `*.py` that are not tests;
- `wired`: imported by at least one non-test module;
- `inert`: imported only by tests — the honest state of most of what was built this week;
- `untested`: imported by nothing at all;
- the three buckets partition `modules` exactly, with no module in two buckets;
- `findings` names every inert and every untested module in words, not just counts.

Parse imports with `ast` (handle `import x`, `import x.y`, `from x import y`), never with string search.
A missing root raises `DiagnoseError`.

Acceptance: `python -W ignore -m unittest test_diagnose` -> `OK (12 tests)`.
