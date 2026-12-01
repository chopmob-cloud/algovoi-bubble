# Reference repos — what we borrow, and how

Our engine is: one host page (`ctf-maze/game.js`), one file per level
(`levels/<id>/game.js`, plain script, no build), one shared kit
(`levels/_kit/game-kit.js`), served statically from a Python host and mirrored on `.246`/`.193`.
The lane (qwen38-3d on `.239`) writes whole files from a prompt; the orchestrator writes the
contract, the harness and the proof.

So the useful repos are **single-file patterns and tiny vendorable libraries**, not engines.
Rule of thumb: if it needs a bundler, a build step or a server, we take the idea and not the code.

## For the lane (.239) — pattern sources to point at in prompts

| repo | licence | what the lane copies from it | levels / engines |
|---|---|---|---|
| **mrdoob/three.js** (`examples/`) | MIT | the catalogue is the point: `webgl_geometry_terrain`, `misc_controls_pointerlock`, `webgl_instancing_performance`, `webgl_postprocessing_outline` — each is a self-contained, correct pattern | terrain for maze-runner; instancing for the containment grid; outline for "the thing you can act on" |
| **pmndrs/ecctrl** | MIT | character controller feel: acceleration, damping, ground snap, camera follow (read it, don't vendor react-three-fiber) | any first-person level |
| **isaac-mason/navcat** | MIT | pure-JS Recast/Detour: `navMeshQuery.computePath`, crowd agents | hunted maze, sentries that path to the player (0.53 MB, vendorable) |
| **jrouwe/JoltPhysics.js** | MIT | rigid bodies on WASM; `wasm-compat` build is one file with the WASM embedded | containment / malware-vault (3.24 MB, lazy-loaded, one level only) |
| **gchq/CyberChef** | Apache-2.0 | the **recipe** UI: ordered operations, each removable, output feeding the next | decode-desk — build a chain (`base64 → hex → rot13`), shortest chain wins |
| **tabler/tabler-icons** | MIT | inline SVG paths for HUD icons (shield, clock, key, warning) — copy the `d=` strings, no dependency | HUD parity across all 25 levels |
| **argyleink/open-props** | MIT | the *idea* of a small token set (space, radius, shadow, easing) — we keep our own `--ctf-*` vars | UI parity: same spacing/easing in every level |
| **Kenney (CC0 packs)** | CC0 | sprites, icons, UI frames, sound — no attribution needed | title cards, cursors, HUD frames |

## For the orchestrator — build and proof tooling

| repo | licence | what it gives us |
|---|---|---|
| **microsoft/playwright** | Apache-2.0 | a real driver instead of hand-rolled CDP for the quality gate (screenshots, console traps, click+wait). Current `quality.py` uses raw CDP and works; Playwright removes the flaky bits (tab creation, login timing) |
| **eslint/eslint** + **prettier** | MIT | a mechanical style gate on every lane deliverable before it reaches me — cheap way to fail a bad file early |
| **segmentio/bytes** / `gzip -c | wc -c` | size budget per level (we ship over a school LAN; a 3 MB level is a decision, not an accident) |
| **GoogleChrome/lighthouse** | Apache-2.0 | only for the host page, not levels: first paint on a classroom Chromebook |
| **axe-core** (dequelabs/axe-core) | MPL-2.0 | catches contrast/label failures; our levels are used by students, several will use screen readers |

## Vendoring rules

1. **Kit and host:** anything vendored lands in `levels/_kit/vendor/` with a `LICENCE` file and
   a pinned version, and is loaded by `<script src>` or dynamic `import()` — never a bundler.
2. **Levels:** a level may use only the kit, the host, `three` (already present) and whatever
   its `level.json` declares in `vendor: []`. A level that needs something else is a design
   smell — say so in the brief instead of adding a dependency.
3. **Size budget:** 1.5 MB per level, 4 MB hard ceiling with an explicit note in the plan.
   Jolt is the only current exception and only for `malware-vault`.
4. **Licence hygiene:** MIT/Apache-2.0/CC0 only for vendored code. GPL (Xonotic, Cubyz-Java)
   is read-for-ideas only — never copied in.
5. **No full engines.** GDevelop, Reia, Godot, Phaser: read for structure, never adopt. Our
   level contract (one seam, one credit path, one harness) is worth more than any engine.

## What each remaining engine should be built from

- **decode-desk** (`mixed-04`, `safety-02`, `safety-05`) → CyberChef recipes + our kit panel.
- **evidence-chain** (`audit-avenue`, `cipher-cavern`) → three.js timeline scrub is overkill;
  build it as a DOM timeline with a pinned-line interaction, styled with the kit.
- **containment** (`malware-vault`) → Jolt `wasm-compat` + three.js instancing for the grid.
- **hunted maze** (`maze-01` upgrade) → navcat crowd + pointer-lock controller from the
  three.js example, terrain from `webgl_geometry_terrain`.
