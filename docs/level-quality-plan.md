# Level quality plan — from "credits" to "plays"

Measured with `dot239/quality.py` (live browser, after Play):

| level | motion | colours | first beat | verdict |
|---|---|---|---|---|
| cyber-tetris | 0.79 % | 59 | 0.32 s | PASS |
| relay-rush | 1.02 % | 58 | 0.30 s | PASS |
| phishsim-01 | **0.00 %** | 57 | 0.30 s | FAIL |
| maze-01 | **0.00 %** | 61 | 0.30 s | FAIL |
| logic-01 | **0.00 %** | 55 | 0.30 s | FAIL |
| firewall-run | **0.00 %** | 73 | 0.30 s | FAIL |

Every failure is the same failure: **nothing moves**. Palettes are already fine (55–73
colour buckets), the first beat is instant, and all six credit correctly. They are forms.

Root cause is the contract, not the model: tasks specified ids, seams and credit, and the
gate only tested behaviour. Fixed going forward by `quality.py` + a design bar; the
backlog fix is below.

## Phase 1 — motion belongs in the kit (fixes 4 levels at once)

`levels/_kit/game-kit.js` v2 adds motion to the shared frame, so every kit-based level
inherits it and no level has to reinvent it:

- an injected `<style>` with `@keyframes`: a scanline sweep across `#game-board`, a slow
  pulse on the panel border while a question is open, options that stagger in, and a
  `hud` score transition;
- `Kit.motion(false)` to opt out (reduced-motion / tests);
- API unchanged — `mount/panel/hud/done/emit` keep their signatures.

Acceptance: the existing 7-check contract harness for `logic-01` still passes **with the
new kit**, and `quality.py logic-01` + `quality.py firewall-run` reach motion ≥ 0.05 %.

`phishsim-01` and `maze-01` predate the kit: either re-point them to it or add the same
three animations by hand. Small, one job each.

## Phase 2 — three capabilities, three libraries

Chosen for a static-served, no-build, single-file pipeline (both are MIT):

| capability | library | size | why this one |
|---|---|---|---|
| **terrain** | own helper in the kit (`Kit.terrain`) | ~0 | three.js `PlaneGeometry` + value-noise displacement, fog and a sky; no dependency, no build |
| **pathfinding / hunters** | **navcat** (pure JS, same algorithms as Recast) | 0.53 MB | no WASM, no MIME risk, single script; Recast itself is C++/WASM and needs a bundler or a .wasm sidecar |
| **rigid-body physics** | **Jolt** via `jolt-physics/wasm-compat` | 3.24 MB single JS (WASM base64 embedded) | one file, no sidecar; used by shipped AAA titles; lazy-loaded only for physics levels |

Recast Navigation proper stays in reserve: if a level needs bake-time navmesh quality that
`navcat` cannot give at runtime, that one level gets the WASM port. Nothing else does.

What each buys:

- **terrain** → the walkable levels stop being flat boxes: hills, cover, sightlines.
  First user: `maze-runner` levels (maze-01, safety-01, mixed-01).
- **navcat** → sentries and hunters that *path to you* instead of patrolling a line. This
  is the single biggest engagement upgrade available to the maze/relay archetypes.
- **Jolt** → a new archetype: **physics** (containment, malware-vault). Stack crates,
  topple a barricade, drop debris that actually collides.

## Phase 3 — rollout order

1. **Kit v2 (motion)** → all six live levels pass `quality.py`. *One build.*
2. **Terrain + navcat** in the kit → `maze-01` becomes a hunted terrain level. *One build,
   one level.*
3. **Jolt level** → `malware-vault` as the physics archetype. *One build.*
4. Then the 19 remaining conversions in batches of 3, each with: level brief (theme,
   palette, signature mechanic, 3–5 beats, one animation, one failure state, 4–6 min) →
   qwen38-3d build → contract gate → quality gate → live proof → publish.

## Rules that now hold

- A level ships only if **both** gates pass: `test_level_contract.js` (behaviour) and
  `quality.py` (motion, palette, first beat).
- Every task carries the design bar; "it credits" is no longer sufficient.
- One engine per batch, one level at a time, published and proven before the next.
- The model writes the code; the orchestrator writes the brief, the gate and the proof.
  When a level is poor, the first question is which part of the brief was missing.
