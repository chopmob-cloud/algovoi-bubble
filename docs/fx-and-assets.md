# Sprites, effects and behaviours — what we now have, and where it came from

The levels are DOM + three.js, single file, no build step. So everything here is either a
tiny vendored script or a CC0 image, served from `levels/_kit/`.

## Vendored in the repo

| what | file | licence | size | use |
|---|---|---|---|---|
| **tween.js 25.0.0** | `levels/_kit/vendor/tween.umd.js` | MIT | 49 KB | JS-valued animation: camera shake, counters, colour fading, easing curves (`TWEEN.Easing.*`) |
| **Kenney explosion particles** | `levels/_kit/assets/particles/{burst,greyCloud1,greyCloud4}.png` | CC0 | 3.5 KB | hit / success / denial bursts |
| **Kenney UI** | `levels/_kit/assets/ui/{button_brown,banner_classic_curtain}.png` | CC0 | 5 KB | HUD frames, banners |
| **Kenney board icons** | `levels/_kit/assets/icons/{arrow_clockwise,arrow_counterclockwise,arrow_cross}.png` | CC0 | 1.7 KB | HUD icons (retry, reset, close) |
| **Kenney input prompts (1-bit)** | `levels/_kit/assets/keys/tile_000{0,1,2}.png` | CC0 | 0.5 KB | WASD / key hints on the controls line |

Provenance: `assets/manifest.json`, `assets/LICENCE-CC0.txt`, `vendor/LICENCE-tween.txt`.
Kenney packs are CC0 (public domain); no attribution required, kept for honesty.

## Reference repos — vetted, not vendored

| repo | licence | why not vendored | take from it |
|---|---|---|---|
| **shorepine/kenney** | CC0 | 136 MB tree | the source we pulled the sprites from; add packs by path |
| **bill2432/kenney-2d-mirror** | CC0 | zips, not files | quick whole-pack downloads (platformer, roguelike, foliage) |
| **tweenjs/tween.js** | MIT | vendored | the UMD build we ship |
| **davidhaz/party-js** | MIT | 25 KB, only if we want confetti everywhere | burst/confetti effects for `level_done` |
| **proton-engine** | MIT | 655 KB build — too heavy for a level | particle ideas only |
| **three-nebula** | MIT | heavy, three-only | 3D particle ideas for the Jolt/physics level |
| **xstate** | MIT | 40 KB+ and a whole mental model | read for FSM structure; we hand-roll a 40-line one |
| **behavior3js** | MIT | overkill | behaviour-tree vocabulary if sentries get smart |

Rule of thumb that has held all night: if it needs a bundler, a build step or over ~60 KB,
we take the idea and not the code.

## What the levels should gain, per engine

- **inbox-triage** — a particle burst on a correct tell, a shake + grey cloud on a wrong one,
  the message card sliding out; key prompts in the controls line.
- **consequence** — the consequence lands with a shake and a light change, not just text;
  a progress meter animated with `tween`.
- **decode-desk** — output lines typing in; a small "decoded" burst when a payload reads;
  tool buttons pressing in.
- **maze-runner** — footstep puffs, keycard pickup burst, sentry alert flash.
- **relay-rush** — packet sprites travelling the lanes (the explosion pack's burst frames
  work as a trail).
- **all** — `level_done` gets a single, earned burst; never confetti on every click.

## The contract for the lane

`game-kit.js` grows a `GameKit.fx` namespace; nothing else changes:

```js
GameKit.fx.tween(target, props, ms, ease)   // -> handle { stop() }
GameKit.fx.burst(el, opts)                  // particles from a CC0 sheet, self-removing
GameKit.fx.shake(el, ms, px)
GameKit.fx.sprite(el, {sheet, frames, fps}) // -> handle { stop() }
GameKit.fx.fsm(states)                      // -> { go(state), on(evt, fn), state }
GameKit.fx.on(evt, fn) / fx.emit(evt, data) // level-local event bus
```

No network, no storage, no new globals, ≤ 60 KB of new code, and `prefers-reduced-motion`
turns every effect off.

## Juicy, usable: what shipped, and what is still worth taking

### Shipped into the kit and used by 19 of the 25 levels

| capability | how | proof |
|---|---|---|
| success burst | `fx.burst(el, {count, spread, duration})` with Kenney particles | 10 particles at 120 ms, 0 by 1 s |
| miss feedback | `fx.shake(el)` + grey cloud burst | 4 particles, panel shakes, retry stays open |
| procedural sound | `fx.sound('correct'|'wrong'|'tick'|'complete')` via **ZzFX** (MIT, 1.2 kB, no audio files) | `fx.audio.plays` increments, no exceptions |
| number-key answers | `1..9` answers the first open card, `Esc` drops focus | key `1` submits, credits |
| key badges + big targets | `kbd` badge per option, 44 px min height, visible focus ring | 9 badges on a 3-card level |
| tween / sprite / fsm | `fx.tween`, `fx.sprite`, `fx.fsm` | 20/20 gate checks |
| reduced motion | every effect respects `prefers-reduced-motion` | gate asserts the check exists |

### Still worth taking (vetted, not yet used)

| repo | licence | why |
|---|---|---|
| **KilledByAPixel/ZzFX** | MIT | the synth we now ship; its demo page is a preset library — steal the good presets |
| **jsfxr / sfxr** | MIT | longer retro effects (explosions, power-ups) if a level needs more than a blip |
| **howler.js** | MIT | only if we ever ship real audio files; ZzFX covers blips with no files |
| **hotkeys-js** | MIT | richer shortcuts (`shift+1`, sequences) if the keyboard layer grows |
| **focus-trap** | MIT | needed the day a level gets a modal dialog |
| **party-js** | MIT | confetti for `level_done` — we do a burst instead, deliberately |
| **Vlambeer, "The Art of Screenshake"** | talk | the vocabulary: hit-stop, recoil, flash, sound-then-shake |
| **"Juice it or lose it"** (Jonasson & Purho) | talk | 10-minute proof that effects, not features, make a game feel alive |
| **Game Programming Patterns** (web book) | free | the FSM/game-loop vocabulary we hand-rolled in 40 lines |

### The usability rules that hold for every level

1. Everything answerable by mouse is answerable by keyboard (`1..9`, `Esc`, `Tab`).
2. Nothing is hover-only; focus is always visible.
3. Targets are at least 44 px tall.
4. A wrong answer says so in words and leaves the options open — it never closes the panel.
5. Effects never block input, never fire twice for one action, and switch off under reduced motion.
6. One earned sound and one burst on completion — not confetti per click.
