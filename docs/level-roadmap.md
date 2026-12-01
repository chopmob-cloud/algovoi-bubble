# Level roadmap: from 25 clones to 25 levels

Written 2026-11-26. Grounded in the live audit (`dot239/evidence/gameplay-audit.json`,
`level-topics.json`): **12 walk+quiz, 8 2D-arcade+quiz, 3 static logic boards, 2 real
games**. Every one of them is the same level with a different skin: walk (or shoot)
to three points, answer three multiple-choice questions, leave.

That is a *platform* problem, not a content problem. The maze engines (`maze`,
`pixel`, `mario`, `doom`, `minecraft`, `logic`) were built to carry terminals; the
only levels that feel different are the two that ship their own game and let the
engine do nothing (`3d-tetris`, `inbox-triage`).

## 1. What "independent" has to mean

A level is independent when all five of these are its own:

| | shared today | must be per level |
|---|---|---|
| mechanic | walk + press E | one of six archetypes (§3) |
| win condition | 3 terminals cleared | archetype-specific, still one challenge per scored step |
| engine | shared 3D/2D shell | a named level-owned engine (`relay-rush`, `rule-chain`, …) |
| interface | the maze HUD | the level's own board + the shared CTF chrome |
| art | one CSS theme | palette/typography per topic |

## 2. What "part of the CTF system" has to mean

Everything a student does still has to land in the same places it does now:

- **Grading** — `__ctfArena.submitAnswer(cid, answer)` for scenario tasks; a new
  `submitValue(cid, typed)` for decode/flag tasks. The server grades; the browser
  never holds an answer key (see the `/api/challenges` leak, below).
- **Scoring** — challenge points move through `/api/submit`; score-graded games use
  `/api/game-score` with a `target_score`. The HUD shows the student's total.
- **Progression** — the level chain stays; the completion panel offers *Continue*.
- **Capture** — "Logout · capture score" works from every level, game-over screens
  included.
- **Teacher visibility** — emit `/api/event` on level start, first keypress, solve and
  abandon, so a dashboard can see time-on-level and drop-off.
- **Safety rails** — the lead surface is a classroom: no free-text chat with a model,
  no untrusted links, no "hack a real host" mechanics.

## 3. Six archetypes (one per mechanic, not per skin)

| archetype | what the student does | fits the topic because |
|---|---|---|
| **Triage** | classify a stream of items against the clock | phishing, unsafe popups, file-type judgement |
| **Decode** | apply a transform until a message or key appears | base64/base32, patterns vs keys, converters |
| **Rule Chain** | order/edit rules and watch simulated traffic pass or fail | firewalls, sudoers, permissions, log reading |
| **Timing** | react in a window; misses cost | packet relays, containment under pressure |
| **Consequence** | choose in a narrative and live with the outcome | 2FA, audience, deletion, age/rights, secrets |
| **Evidence** | collect artefacts in order and build a chain | preservation, post-infection, audit trails |

Six is the *ceiling*, not a target: two levels may share an archetype if their content
demands it, but they must not share the level's whole shape.

## 4. Assignment (all 25, grounded in their live topics)

| level | topic (live) | archetype | engine | the mechanic |
|---|---|---|---|---|
| audit-avenue | command injection, reading logs | **Evidence** | `evidence-chain` | build a timeline from log fragments; wrong order fails |
| backup-bunker | group-writable dirs, kernel records | **Rule Chain** | `rule-chain` | set ownership/permissions until the write is denied |
| cipher-cavern | capability vs names, vim escapes | **Decode** | `decode-desk` | three layered transforms, one output |
| cyber-tetris | 3D WebGL game | **Timing** | `3d-tetris` ✅ | shipped |
| data-highway | judge by type, real route | **Triage** | `triage-desk` | file-type sorting under a deadline |
| doom-01 | sudoers escape | **Rule Chain** | `rule-chain` | edit the rule until the command is permitted |
| firewall-run | shadowed rule on a live chain | **Rule Chain** | `rule-chain` | reorder a rule chain; traffic must pass exactly once |
| least-privilege | decoding vs privilege | **Rule Chain** | `rule-chain` | grant the minimum that still works |
| logic-01 | gifts/secrets, webcam | **Consequence** | `consequence` | 3 scenes, each with a social price |
| malware-vault | containment after theft | **Timing** | `containment` | stop the spread before it reaches the core |
| mario-01 | claimed age, rights claim | **Consequence** | `consequence` | audience choices with visible fallout |
| maze-01 | a claim is only as good as its source | **Timing** | `maze-runner` ✅ | shipped: keycards under a patrolling sentry |
| minecraft-01 | profile as filters, incremental disclosure | **Consequence** | `consequence` | progressive disclosure puzzle |
| mixed-01 | second factor, code requests | **Consequence** | `consequence` | 2FA scene with a social engineer |
| mixed-02 | preserving evidence | **Evidence** | `evidence-chain` | freeze, capture, chain |
| mixed-03 | every action is a broadcast | **Consequence** | `consequence` | publish and watch who sees it |
| mixed-04 | base32, no key | **Decode** | `decode-desk` | same desk, different cipher |
| mixed-05 | audience settings, deletion limits | **Consequence** | `consequence` | set audience, then discover what survives |
| phishsim-01 | phishing tells | **Triage** | `inbox-triage` ✅ | shipped |
| relay-rush | incidental location in posts | **Timing** | `relay-rush` ⚠️ | built, credit wiring blocked |
| safety-01 | password reuse/strength | **Consequence** | `consequence` | reuse and watch the cascade |
| safety-02 | pattern vs key | **Decode** | `decode-desk` | recover the key, not the pattern |
| safety-03 | fake popups, prize phishing | **Triage** | `triage-desk` | popup/offer sorting |
| safety-04 | defaults favour the service | **Rule Chain** | `rule-chain` | flip defaults, observe consequences |
| safety-05 | converter, notation vs key | **Decode** | `decode-desk` | notation change, message unchanged |

Result: 4 already done, 3 more mechanics to build (`rule-chain`, `consequence`,
`decode-desk`), plus `evidence-chain`, `containment` and `triage-desk` — **six engines
cover 21 levels.** No level keeps the walk-to-terminal shape.

## 5. Build protocol (proven on maze-01 and phishsim)

1. **Contract first** — engine name, `window.<game>` seam (`tick`/`press`/`choose`/
   `getState`), exact ids, `__ctfArena` fields, win condition.
2. **Harness** — deterministic, no browser, no server, one runner that `await`s.
3. **Calibrate green against a reference implementation before dispatch.** Maze-runner
   cost three dispatches because the stub was unbuilt; relay-rush's calibration caught
   six stub defects before any dispatch.
4. **One dispatch, two attempts max**, then the orchestrator finishes it.
5. **Live proof** — enter, play, credit, capture a screenshot; `verify_publish.py` PASS
   on both endpoints.
6. **Record** — graph node, queue entry, roadmap row marked done.

## 6. Phase 0 before any of that: the kit

Games 4-25 should not re-implement the chrome. Add `levels/_kit/game-kit.js`, loaded by
the host before the level script, providing:

- `Kit.mount({ title, objective, controls })` — the board frame under the shared HUD
- `Kit.panel(challenge)` — question + option buttons wired to `submitAnswer`
- `Kit.hud(score, target)` — the level's own score line
- `Kit.done(total)` — the completion panel
- `Kit.emit(event, data)` — the `/api/event` telemetry hook

That cuts each new game to its *mechanic* — typically 300-450 lines instead of 700+.

## 7. Order and cost

| # | level | archetype | why now | est. |
|---|---|---|---|---|
| 1 | relay-rush | Timing | 90 % built; finish credit wiring | 1 h |
| 2 | logic-01 | Consequence | proves the dialogue archetype, 3 clean scenes | 2 h |
| 3 | firewall-run | Rule Chain | the archetype that unlocks 4 more levels | 3 h |
| 4 | mixed-04 | Decode | cheapest archetype, reusable across 4 levels | 2 h |
| 5 | audit-avenue | Evidence | newest mechanic, biggest "feels like CTF" win | 3 h |
| 6+ | the rest | — | recycle engines 1-6 | ~1.5 h each |

## 8. Definition of done (per level)

- harness green, **calibrated against a reference**
- live: mechanic works, answer credits, completion panel shows, capture works
- `verify_publish.py` PASS on `.246` and `.193`
- no console errors, readable at 900×620
- roadmap row updated, graph node written, screenshot in `dot239/evidence/`

## 9. Blocking defect to fix first

`/api/challenges` returns `interaction.choice` — the correct option — to the browser for
every scenario/quiz task. Any student can read the answer in devtools, which makes every
level's grading theatre. Strip it from the payload (the server grades by key it already
holds). Levels that *teach* (Consequence, Triage) depend on this being fixed.
