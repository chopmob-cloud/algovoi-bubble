# .239 Serving Contract — Phase 0

Status: **PROPOSED — not applied.** Nothing on 192.168.5.239 has been changed.
Owner sign-off required before any item in "Changes to apply" is executed.
Author: default Hermes lane. Written 2026-11-26 (live verified 07:31–07:42Z).

---

## 1. Why this exists

.239 has stopped and started repeatedly. The measured cause is **not** model quality
or hardware. It is that .239 has no declared contract, so each piece of the estate
infers a different, partly-false answer to "what is this box serving right now".

The box is fast. Live evidence, 2026-11-26:

| Measurement | Value |
|---|---|
| GPU0 / GPU1 VRAM | 47.6 / 49.1 GB (97%), 24.4 / 49.1 GB |
| GPU util, clocks, temp, P-state | 0%, 210 MHz, 29-31 C, P8 |
| Load average | 0.27 |
| qwen38-3d generation | 44-46 t/s |
| qwen38-3d prompt eval | 2,270 t/s |
| qwen3next generation | 122 t/s |
| Service restarts since start | 0 across all five units |

Nothing is crashing. Zero `NRestarts` on `model-front`, `llama-qwen3next`,
`llama-qwen38-3d`, `ollama-embed`, `asr-whisper`. The churn is configuration change,
not instability.

## 2. Current live topology (verified, not assumed)

```
                 :11434  python3 /opt/modelfront/model_front.py   (ThreadingHTTPServer)
                   |            __upstream_lock(host) -- serialises per upstream
                   |
      +------------+-------------+
      |                          |
:11440 llama-server          :11441 llama-server
qwen3next                    qwen38-3d
Qwen3-Next-80B-A3B-Instruct  Qwen3.8-27B-3D-Coder
Q4_K_M, ctx 65536            Q4_K_M, ctx 131072
tensor-split 0.5,0.5         tensor-split 1.0,0.0
      |                          |
      +------ both GPUs ---------+      :11435 ollama-embed  (nomic-embed-text, real metadata)
                                        :18101 whisper ASR   (/health -> ok:true, small.en, cuda)

ollama.service              STOPPED (Nov 24 21:49, deliberate; 3 x 500s were
                                     aborted in-flight requests at shutdown)
```

`model_front` routes **correctly** by model name (`ROUTES`, model_front.py:35-45):
`qwen38-3d` -> `:11441`, anything unknown -> `:11440`. No mis-routing exists.

## 3. Known defects this contract must close

**D1 — Lies in the ollama-compatible surface.** `model_front.py:149-160` hardcodes
`/api/tags` and `/api/ps`: both models always present, `size: 0`, `size_vram: 0`,
`expires_at: 2319-01-01`. No client can distinguish "loaded and healthy" from
"hollow". `ollama ps` errors outright because the responder is not ollama.
Consequence: health checks built on ollama semantics read fiction.

**D2 — Continuous liveness poll that cannot tell healthy from hollow.** A host at
`10.10.10.250` calls `GET /api/tags` **every 2 seconds**, permanently — present in
the Nov 24 log, still returning 200 at 07:41Z today. It is measuring the lie in D1.

**D3 — Per-upstream serialisation in the shim.** `_upstream_lock()` /
`_upstream_slot()` mean one request at a time per upstream, by design in Python,
independent of llama-server's slot count. Combined with an uncapped generation
budget this is the "one turn owns the box for minutes" experience.

**D4 — Unbounded generation budget.** `budget_for()` grants large `max_tokens`.
Observed: a single 9,704-token turn (219 s) and a 4,123-token turn (91.6 s) on
qwen38-3d. At 46 t/s a 10k-token turn removes ~3.5 minutes from everyone else.

**D5 — Two models resident, competing for VRAM.** GPU0 sits at 97%. qwen3next is
tensor-split 0.5/0.5 and needs both cards; the coder model occupies ~21 GB of GPU1.
Headroom for KV growth on GPU0 is ~1.5 GB.

**D6 — Dispatch client can hang with zero observability.** `dispatch.py` writes no
output until an attempt completes, so `dispatch-<job>.log` stays 0 bytes for the
whole attempt. Observed live 07:31-07:42: worker blocked on an ESTABLISHED socket
to `:11434` with no upstream request in flight, no files written, 0.33 s CPU.

**D7 — Client-side socket leak.** Four `CLOSE_WAIT` sockets on this workstation
toward `:11434`/`:11436` from three PIDs. Remote closed; local never did.

**D8 — Coder lane black hole (LIVE, observed 07:46Z).** `model_front` holds a
half-closed socket to `:11441`:

```
CLOSE-WAIT 901767 0  127.0.0.1:50452 -> 127.0.0.1:11441  users:(("python3",pid=337372,fd=4))
```

**901,767 bytes unread**, since 07:37:26Z (llama-server released the slot at that
timestamp and never spoke again). Because `_upstream_lock(CODER)` is held for the
full request duration, every subsequent coder request blocks indefinitely: a
180 s probe returned nothing, and the in-flight `tetris-rebuild` dispatch worker
has been frozen on an ESTABLISHED socket to `:11434` since the same minute.
The qwen3next lane is unaffected (286-376 ms). **This is the "stops" event.**

**D9 — `/api/chat` returns the wrong schema.** Observed response:

```json
{"model":"qwen3next","response":"ready","thinking":"","done":true,
 "done_reason":"stop","context":[],"total_duration":0,"eval_count":2}
```

Ollama's `/api/chat` contract is `{"message":{"role","content"}, ...}`. The front
returns the `/api/generate` shape, so a conforming client reading
`message.content` gets an **empty string**. `context: []` also breaks multi-turn
clients that echo context back, and `total_duration: 0` / `eval_count: 2` are
fabricated. `/v1/chat/completions` is correct; only the ollama `/api/chat` route
is malformed.

**D10 — `--parallel 1`, documented.** `model_front.py:68` states it explicitly:
"llama-server runs with --parallel 1, so only one request can be in flight per
upstream." Confirms D3 at the server level too.

## 4. The contract

### 4.1 Residency
Exactly **one** chat model resident permanently:

| Field | Value |
|---|---|
| Model | `qwen3next` (Qwen3-Next-80B-A3B-Instruct, Q4_K_M) |
| Port | `:11440`, exposed only via `:11434` |
| Context | 65536 |
| Role | spine: tool calls, JSON, extraction, classification, persona turns |
| Expected load | LOW active compute (3B active params) — safe to hold 24/7 |

`qwen38-3d` is **demoted to on-demand**: loaded for a bounded job, unloaded after.
Never resident alongside qwen3next.

Rationale, not preference: a 3B-active MoE holds sub-1.5 s tool calls indefinitely
without cooking the cards; a second resident model costs 21 GB of GPU1 and 97% of
GPU0 for capability this box does not have anyway (see 4.4).

### 4.2 Declared capability ceiling
**qwen3next is a procedural engine, not a reasoning engine.** Evidence, same probe,
temperature 0:

| Task | Result |
|---|---|
| Tool call (`get_host_status` for vnode3) | correct name + args, 23 tokens, 1.5 s |
| Strict JSON extraction | valid JSON, 38 tokens, 0.9 s |
| SUID `find` -> root shell | `/usr/bin/find . -exec /bin/sh \; -quit` — **missing `-p`, wrong** |

It is fast and correct at procedure and confidently wrong at domain knowledge.
Therefore: **.239 is Christine's spine, not her brain surgeon.** Reasoning is a
tier, not a resident.

### 4.3 Truth surface
One health endpoint that asserts **behaviour**, never metadata:

- `GET /health/deep` on `:11434` runs a 1-token completion against `:11440`,
  a tool-call round trip, and a 1-word embedding against `:11435`, and returns
  per-dependency `{ok, latency_ms}`.
- `/api/tags` and `/api/ps` may keep returning the ollama shape for compatibility,
  but **no health decision may be based on them.** They are compatibility shims.
- Any consumer needing facts uses `/v1/models` (which correctly reports
  `n_ctx` 65536 / 131072).

### 4.4 Tier policy
| Work | Tier |
|---|---|
| Orchestration, judging, acceptance criteria, reconciliation, hard CTF/code | Cloud (DeepSeek) — **primary, not fallback** |
| Tool calls, JSON, extraction, classification, persona turns, content generation | .239 resident |
| Deep local reasoning | .239 on-demand qwen38-3d, bounded, one job at a time |

Local is the declared **degraded mode**: it must be able to run the loop at reduced
quality, and that is proven by test, not assumed. But it is not primary.

### 4.5 Change freeze
While a milestone is open: **no model swap, no port change, no unit edit on .239.**
Changes are batched and applied between milestones with the smoke test run before
and after.

## 5. Smoke test

`dot239/smoke_239.py` — read-only, asserts behaviour, exit code 0/1.

| Check | Assertion |
|---|---|
| `chat` | 200, non-empty, latency recorded |
| `tool_call` | a `tool_calls` entry with the exact function name |
| `json_strict` | output parses as JSON |
| `embed` | vector returned, dimension recorded |
| `coder_lane` | 200 from `:11441` via `:11434` |
| `asr` | `:18101/health` -> `ok: true` |
| `contract` | `/v1/models` reports n_ctx 65536 and 131072 |
| `tags_honesty` | records that `/api/tags` reports `size: 0` (known lie, D1) — reported, not failed |

## 6. Acceptance-gate rule (installed by this phase)

Both failed dispatch jobs were **harness defects, not product verdicts**:

| Job | Verdict recorded | What actually happened |
|---|---|---|
| `cyber-tetris-verify` | FAIL 3/3 (47 min) | asserted DOM ids injected at runtime — unfalsifiable |
| `phishsim` | FAIL 3/3 (56 min) | Selenium drove the **CTF Maze login form** (`#handle`, `#password`, `#level-select`) at `127.0.0.1:8090` with no server started; the worker's deliverable was a standalone `server.py` + `index.html`. 0 tests ran. |

Rule, effective now:

1. An acceptance gate must be **decidable**: it runs from a clean checkout, needs no
   pre-existing server, no browser login, and no network beyond localhost.
2. A gate that errors before any test executes is a **HARNESS ERROR**, not a product
   FAIL, and must not consume a retry.
3. A gate must assert observable behaviour (`__ctfDbg` state, HTTP status, rendered
   output), never metadata or runtime-injected identity.

Without this rule the queue converts harness bugs into "the worker failed, send the
tail back", which is how a 20-minute defect becomes a 56-minute FAIL repeated three
times.

## 7. Changes to apply (none executed yet)

Ordered, each independently revertible:

1. **Replace the 2 s `/api/tags` poll (D2)** with `smoke_239.py` on a 5-minute
   timer. Locate the consumer on `10.10.10.250` first — it is Christine's route
   health, and changing the probe without changing the consumer leaves a false
   signal.
2. **Add `/health/deep` to `model_front.py`** (D1/D3) — behaviour, not metadata.
3. **Cap generation in `budget_for()`** (D4): a declared ceiling per lane, so no
   single turn can hold an upstream for minutes. Needs a measured value, not a
   guess — take it from the tetris/lamina turn-length distribution.
4. **Demote qwen38-3d to on-demand** (D5): `llama-qwen38-3d.service` becomes
   `stop`-on-idle rather than resident; verify GPU0 headroom after.
5. **Unbuffer `dispatch.py` output** (D6): `PYTHONUNBUFFERED=1` or `flush=True`,
   so an in-flight attempt is observable.
6. **Close leaked sockets** (D7): identify the three holding PIDs and fix the
   client that does not close.

Items 1-2 are additive and reversible. Items 3-4 change behaviour and must be
measured before and after with the smoke test.

## 7. What is NOT claimed

- No VRAM, model, unit, port or config has been altered.
- qwen3next's reasoning quality has not been benchmarked beyond the three probes
  above; the SUID miss is one data point, not a curve.
- The `10.10.10.250` consumer has not yet been read, only observed from the
  server side.
