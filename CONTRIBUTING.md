# Contributing

Thanks for your interest in Bubble. This is a sandbox reference framework for a
post-quantum era-key composition. Contributions are welcome as issues and pull
requests; please read this first so a change lands cleanly.

## Ground rules

- **Prove the change.** Every change runs the full path: the suite
  (`PYTHONPATH=src python -m pytest tests/` or `python -m unittest discover -s tests`),
  the mutation harness (`python mutation_harness.py`), and the conformance and KAT
  gates. A change that only adds a passing test is not evidence; show the test fail
  before it passes.
- **Keep the figures derived.** The README and `docs/` quote measured numbers. If you
  change a test count, a vector count or a benchmark, re-derive the figure from a real
  run rather than editing it by hand.
- **One behaviour change per pull request.** Do not bundle unrelated refactors, and do
  not widen a fix into a rewrite.

## Running the checks

```bash
pip install -e .
python -m pytest tests/ -q          # the suite
python mutation_harness.py          # mutation harness, green control first
python -m bubble_conform            # conformance vectors
python -m bubble_kat kat/cavp       # NIST CAVP KAT
```

Python 3.12 or later, `cryptography` 50 or later. On a host without the PQC
primitives, the conformance gate reports FAIL (exit 2) by design, which is invariant
I10: a host without the primitive refuses rather than passing quietly.

## Scope

The operational modules (sealing, custody, ledger, envelope, rotation and pack
verification) are private and are not in this repository. Keep public changes inside
the shipped modules under `src/`, the tests under `tests/`, the vectors in
`vectors/`, and the documentation in `docs/`.

## Reporting a security issue

Do not open a public issue. See [`SECURITY.md`](SECURITY.md).
