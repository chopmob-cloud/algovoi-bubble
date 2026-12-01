# .239 model lanes — the common path

One document, one way to call the models on 192.168.5.239. Both Hermes sessions
use this; if reality disagrees with it, fix the document in the same commit as
the fix.

Companion: `serving-contract.md` (topology + defect register D1–D10, owned by the
serving-contract lane). This file is the *client* half: how to ask, what to
expect, and how to tell a lane fault from a job fault.

---

## 1. The only endpoint

```
POST http://192.168.5.239:11434/v1/chat/completions      <- always this
```

- `:11440` (qwen3next) and `:11441` (qwen38-3d) are llama-server instances bound
  to `127.0.0.1`. A LAN probe to them timing out proves nothing.
- `/api/chat` is **broken (D9)**: it answers with the `/api/generate` schema
  (`{"response": "..."}`) instead of `{"message": {"content": "..."}}`. Any
  Ollama-shaped client therefore reads an empty reply. Don't use it; don't "fix"
  a client to parse it.
- Model names are `qwen38-3d` and `qwen3next`. Anything else falls back to
  qwen3next silently.

## 2. Which lane

| Work | Lane |
|---|---|
| Games, UI, browser code, application code | `qwen38-3d` (27B coder, 44–46 t/s) |
| Internal systems, data, tooling, glue, JSON extraction | `qwen3next` (80B-A3B, 122 t/s) |

If a job needs multi-step diagnosis, design, or a judgement about whether an
artifact is *right*, that is not a lane job — the orchestrator does it and the
lane emits code against a written contract.

## 3. The request

```json
{
  "model": "qwen38-3d",
  "messages": [{"role": "user", "content": "..."}],
  "temperature": 0.2,
  "max_tokens": 16384,
  "reasoning_budget": 3000,
  "stream": false
}
```

- `reasoning_budget` **does not switch thinking off** — measured 0/128/3000 all
  still emit ~2 KB of `reasoning_content` and land ~1000 completion tokens for a
  small task (tested 2026-11-26). It exists to stop the *server default* of 8192
  from eating a small `max_tokens`; keep it at 3000 for code jobs.
- Size `max_tokens` for the file, not for a snippet: a 400–700 line JS file needs
  12–16 K. Below ~8 K you get a truncated file and a confusing accept failure.
- Non-streaming only. A streamed response has no partial-file recovery anyway
  because the dispatcher needs whole `file:` blocks.
- Highest measured quality/cost point: small prompt (task text, not the harness
  source) + explicit interface + one file per job.

## 4. Pre-flight, every time

```bash
python dot239/smoke_239.py          # must not FAIL before a dispatch
```

It checks: contract/context per model, chat shape, tool-call JSON, strict JSON,
embeddings, coder lane, ASR, and tag honesty. `WARN` on `tags_honesty` (D1, the
front hardcodes `size: 0`) and on `coder_lane`/`chat` (D9) is currently expected.
A `FAIL` on `chat` means D9 is still open — dispatch still works, other clients
do not.

## 5. Telling a lane fault from a job fault

| Symptom | Most likely | Check |
|---|---|---|
| Times out with `prompt_tokens: None`, no files, GPU idle | **D8** model-front black hole: it accepts and never forwards, holding `__upstream_lock` on a CLOSE-WAIT socket | `sudo ss -tnp \| grep 11434` for CLOSE-WAIT with unread bytes; `curl :11441/slots` showing `is_processing:false, n_prompt_tokens_processed:0` |
| `content: ""`, `finish_reason: length`, small `max_tokens` | reasoning ate the budget | raise `max_tokens`; keep `reasoning_budget` |
| Empty reply from an Ollama client | **D9** | test `/v1/chat/completions` with the same prompt |
| Second request stalls while the first runs | **D10** `--parallel 1` | serialise dispatches; one job per lane |
| Model reports `size: 0` | **D1** shim | ignore sizes from the front |

Fix for D8 (safe, order matters): `sudo systemctl restart llama-qwen38-3d` and
`sudo systemctl restart model-front`, then confirm with a 12-token request before
re-dispatching. The restart is cheap; re-dispatching into the wedge is not
(it costs the full `timeout_s`, twice).

## 6. The dispatch loop

1. `dot239/jobs/<id>/task.md` — deliverable, exact public interface, behaviour,
   constraints, what NOT to do.
2. `dot239/jobs/<id>/test_*` — the harness. Deterministic, no network, no login.
3. `make_job.py --lane … --accept … --check-red` — a green red-check is a broken
   test; fix the test, don't dispatch.
4. Queue entry in `dot239/queue.json` (one `active`; `depends_on` the rest).
5. Record: graph node `dot239:job:<id>` + `task_state.py set`.
6. `dispatch.py` in the background with `notify=true`; monitor in ≤240 s slices.
7. On exit 0 **re-run the accept yourself** in the workdir. A green accept is
   necessary, not sufficient: exercise the artifact before calling it done.
8. Publish, then prove the published bytes (`md5sum` on every host) and prove it
   *runs* where it runs (see §7).
9. Record the verdict in the graph and close the queue entry.

Harness rules that were learned the hard way:

- Never `ok(a || b)` for motion/behaviour. State and pixels get separate
  assertions; `ok(moved || fell > 0)` passed a game that never repainted the
  falling piece.
- `canvas.toDataURL()` is blank for WebGL without `preserveDrawingBuffer`. Prove
  rendering with CDP `Page.captureScreenshot` + pixel diff, at two viewport sizes.
- A contract test must reject the *previous* artifact explicitly (the "Tetris"
  that was a maze re-skin passed a test that only looked for the word tetris).

## 7. Proving a published level

```bash
python dot239/level_inventory.py                 # structural: catalog vs level.json vs challenges
python dot239/level_visual_audit.py              # behavioural: login, enter, screenshot, motion
python dot239/verify_publish.py                  # is the running server actually the repo?
```

`verify_publish.py` is the deploy gate: it hashes every shipped asset, compares it
to the repo, and compares the endpoints to each other, then checks that the
process behind :8090 is running out of `/opt/ctf-maze`. It exits 1 on any
mismatch, so a deploy that silently did nothing cannot pass. Run it after every
deploy, before claiming a level is live.

The bed serves **one tree on vnode3**: `192.168.5.246:8090` and
`192.168.5.193:8090` are the same server (proven by writing a marker into
`/opt/ctf-maze/style.css` on vnode3 and reading it back from both URLs). One
deploy covers both; if `verify_publish.py` ever shows them disagreeing, the
assumption has broken and `.193` is a separate copy that needs its own push.
Note `ctf-maze.service` is enabled with `Restart=always` and the same
`WorkingDirectory`, so a reboot brings back the same tree — good — but the
deploy's ephemeral server and the unit cannot both hold :8090, which is why the
deploy stops the unit first.

`level_inventory.py` catches engine/catalog drift. `level_visual_audit.py` is the
one that catches "it loads but you're looking at a maze": it enters each level,
waits for `__ctfDbg`, and records colour coverage plus pixel motion between two
screenshots 1.5 s apart. It reads the lab test handle out of
`tests/e2e/visual_audit.py` at runtime so credentials stay out of chat and out of
this document.

## 8. Ownership

| Thing | Owner |
|---|---|
| `docs/serving-contract.md`, `state:active-task`, `smoke_239.py` | serving-contract lane |
| `dot239/queue.json` entries for dispatched product jobs | whoever dispatches; never rewrite another owner's entry |
| `dot239/jobs/<id>/` | the session that created it |
| This document | both; edit it when the lane changes |

One `active` job in the queue at a time, one job in flight per lane (D10).

## 9. Operating model (agreed after the 2026-11-26 game run)

Roles, from evidence rather than preference:

| | deepseek (orchestrator) | qwen38-3d (lane) |
|---|---|---|
| owns | diagnosis, the contract, the harness, judgement, publish, live proof | volume code inside **one file**, against a written interface |
| never | hand-writes the product | decides whether it is right |
| measured | harness bugs cost 3 re-dispatches in one job | 391-1060 lines in 245-676 s, 11-18k output, no API spend |

Rules that follow from that run:

1. **Only dispatch what a deterministic harness can judge.** No browser, no server,
   no login in an acceptance test. If it needs a browser, the orchestrator tests it.
2. **Calibrate the harness both ways before dispatching**: it must fail the current
   artifact *and* pass a known-good reference. A harness that has only ever been
   red is as unproven as one that has only ever been green.
3. **One dispatch per deliverable, two attempts max.** The third attempt is almost
   always a harness defect, and finishing the last 10% directly is cheaper than a
   cycle (measured: three of four PhishSim dispatches were harness bugs).
4. **Never re-dispatch to fix a behaviour the harness cannot observe.** Add the
   seam first (`getState().paused`, `isVisible()`, an explicit failure message that
   names the missing call), then retry.
5. **One level at a time**, live-proven before the next starts. Two games shipped
   this way; the third is not started until the second is green on both endpoints.
6. **Keep the orchestrator's context small**: trim tool output, use the memory
   graph instead of re-reading files, and never dump a whole dispatch log.

## 10. Handoff rule: decisions reach .239 only as jobs

Nothing gets built by hand. A decision is only real once it is a **job directory**:

```
dot239/jobs/<id>/task.md        what to build, exact ids and seams, what not to do
dot239/jobs/<id>/test_*.js      the harness (deterministic, no browser, no server)
dot239/jobs/<id>/job.json       built by make_job.py, tests embedded
```

and it is dispatched with `dispatch.py --lane qwen38-3d`. The sequence is fixed:

1. **Decide** — write the row in `dot239/docs/level-roadmap.md` (archetype, engine,
   mechanic, CTF hooks). No row, no build.
2. **Contract** — `task.md` states the engine name, the `window.<game>` seam, every
   element id the harness touches, and the `__ctfArena` fields it may read.
3. **Harness** — one runner that `await`s; red-checked by `make_job.py --check-red`;
   **calibrated green against a throwaway reference** before dispatch.
4. **Queue** — one `active` entry, `depends_on` the rest.
5. **Dispatch** — background, `notify=true`, one job per lane (D10).
6. **Judge** — the orchestrator re-runs accept, then proves it live and publishes.
7. **Record** — roadmap row marked done, graph node, evidence screenshot.

Anything the orchestrator fixes by hand after a failed dispatch must be written back
into `task.md` — otherwise the next build repeats the mistake.

Server/infra changes (the `interaction.choice` leak, `model_front.py`, the deploy
scripts) are **not** level jobs and stay with the orchestrator; everything that is a
level, a game, or a game-kit goes to the lane.

## 11. The six-stage pipeline (`dot239/pipeline.py`)

```
1 identify   python dot239/pipeline.py list          what needs changing (live engines)
2 plan       python dot239/pipeline.py plan          roadmap archetypes + build order
3 build      python dot239/pipeline.py build <job>   red-check, then dispatch to qwen38-3d
4 validate   python dot239/pipeline.py review <job>  .239 reviews artifact vs contract (JSON)
5 validate   python dot239/pipeline.py check <job>   deepseek re-runs the gate itself
6 publish    python dot239/pipeline.py publish <lvl>  deploy + verify_publish on both endpoints
```

Stages refuse out of order: `build` needs a red-checked harness, `review` needs a
workdir with a deliverable, `check` needs a clean review, `publish` needs a green check.
The reviewer is told to flag **checks that could pass without the behaviour existing** —
that is the failure mode that has cost the most time here.

Publishing a *level* is the last step on purpose: build and validate the game, prove the
credit path, and only then flip `level.json` to the new engine. Flipping early (relay-rush)
shipped a level that could be played but not scored.

## 12. Division of labour (owner, 2026-11-27)

- **Orchestrator (deepseek):** research, references, design briefs, contracts, gates,
  independent validation, publish, live proof. Never hand-writes a level or an engine.
- **Lane (.239, qwen38-3d):** builds the artifact **and writes its own tests**. A deliverable
  arrives with `node test_<thing>.js` (or equivalent) that the lane wrote and ran.
- **Validation stays independent.** The lane's own tests are not the gate: the orchestrator
  re-runs the contract harness and the live quality gate against the deployed level, plus a
  live credit proof. A lane that grades its own work does not decide the milestone.

Practical consequences:
- Every job prompt asks for two files: the artifact and the lane's test.
- `make_job` acceptance stays the *independent* harness (`level_contract.js`), not the lane's test.
- The lane's test is kept as evidence and run for information; a red lane test with a green
  independent gate is a finding about the lane, not a pass.
