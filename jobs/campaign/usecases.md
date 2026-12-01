# Use-case catalogue (8021)

Produce `usecases.py` so `test_usecases.py` passes (10 tests). One editable file.
`threat_model.py` is a read-only support file — import it and reuse `ASSETS`; do not edit it.

    SECTORS = {"education","payments","agent_marketplace","compliance","healthcare","industrial","research","media"}
    @dataclass(frozen=True) class UseCase: id, name, sector, actor, asset, standard_model_gap,
                                           control_modules (tuple), prerequisites (tuple),
                                           failure_mode, effort, status
    CASES: list[UseCase]        # >= 12, every sector covered
    coverage() -> {"sectors": {sector: pct}, "cases": int}
    ready() -> list[str]        # ids with status "ready", <= 5

The rule that makes this useful: a case qualifies only if ordinary encryption is the *wrong shape* for
the problem. So `standard_model_gap` must say what a single long-lived key gets wrong — permanence,
clock-trust, cross-tenant replay, deletion that is not erasure. If you cannot name the gap, drop the case.

- `asset` must be one of `threat_model.ASSETS`;
- `control_modules` names only modules that exist (`bubble_life.py`, `bubble_header.py`, `cadence.py`,
  `epoch_store.py`, `exposure.py`, `overlap_probe.py`, `shard_seal.py`, `threat_model.py`);
- every case states its own `failure_mode` — each of these has one;
- `effort` in {days, weeks, months}; `status` in {ready, partial, research}; at most five `ready`;
- banned language: unbreakable, quantum-proof, "cannot be broken", "impossible to crack".

Acceptance: `python -W ignore -m unittest test_usecases` -> `OK (10 tests)`.
