# Threat model (8020)

Produce `threat_model.py` so `test_threat_model.py` passes (13 tests). One editable file; stdlib only.

Deliver a *catalogue as data* for the bubble estate — not prose. Six adversaries, and only these:
`C1_ciphertext`, `C2_host`, `C3_device`, `ai`, `quantum`, `insider_agent`. Five assets, and only these:
`confidentiality`, `authority`, `evidence`, `availability`, `custody`.

    ASSETS: dict[str, str]        # asset -> one-line description
    ADVERSARIES: set[str]         # exactly the six above
    @dataclass(frozen=True) class Threat: id, name, stride, asset, adversary, prerequisite,
                                          control, module, test, residual
    CATALOGUE: list[Threat]       # >= 18 entries, >= 2 per STRIDE letter
    unverified_modules(threats, root) -> list[str]
    coverage() -> {"assets": {asset: pct}, "adversaries": {name: count}, "threats": int}

Requirements the gate enforces:

- every asset and every adversary appears at least once;
- every `module` is a real file in the estate — the controls that exist are:
  `bubble_life.py`, `bubble_header.py`, `cadence.py`, `epoch_store.py`, `exposure.py`,
  `overlap_probe.py`, `shard_seal.py`, `pack_bubble.py`, `sats_custody.py`, `nightly_pack.py`,
  `lifecycle_eval.py`. Do not invent a control.
- every `residual` is non-empty and is never "none": no control here eliminates its threat;
- `stride` is one of S/T/R/I/D/E.

Ground each threat in this system's real facts: the ratchet bounds the past but not the future (a held
seed derives every later era); habitat is computed, not attested; evidence must never be ratcheted;
destroyed eras stay secret only if no wrapped copy travelled inside the pack.

Acceptance: `python -W ignore -m unittest test_threat_model` -> `OK (13 tests)`.
