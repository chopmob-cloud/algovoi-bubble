# Full system map — .239 inference lane + Christine (.249)

Verified live 2026-11-28 16:35–16:55Z by direct probe. Every value below was read from
the running system in that window. Anything not measured is marked **unverified**.

- `.239` = `aiinf`, Ubuntu, 2× RTX 6000 Ada 48 GB. Reached over SSH (`ubuntu`, `aiinf_ed25519`).
- `.249` = Proxmox VM **8010 `devnet-ui`** on AI1. Reached via `qm guest exec 8010`.
- All LAN HTTP probes used an explicit no-proxy opener; the squid proxy on .196 will
  otherwise swallow 10.10.10.0/24 calls.

---

## 1. Inference lane — .239

### Hardware at sample time

| GPU | Model | VRAM used | Util |
|---|---|---|---|
| 0 | RTX 6000 Ada | 47 673 / 49 140 MiB | 0 % |
| 1 | RTX 6000 Ada | 24 443 / 49 140 MiB | 0 % |

### Engines (llama-server, direct)

| Port | Alias | Weights | ctx | tensor-split | parallel |
|---|---|---|---|---|---|
| 127.0.0.1:11440 | `qwen3next` | `Qwen3-Next-80B-A3B-Instruct-Q4_K_M.gguf` | 65 536 | 0.5,0.5 (both GPUs) | 1 |
| 127.0.0.1:11441 | `qwen38-3d` | `Qwen3.8-27B-3D-Coder.i1-Q4_K_M.gguf` | 131 072 | 1.0,0.0 (GPU0) | 1 |

Both run `--flash-attn on --jinja`, temp 0.2 / 0.25, top-p 0.95, min-p 0.02.

### Front doors (`/opt/modelfront/model_front.py`, Python, Ollama-compatible)

| Port | argv | Serves |
|---|---|---|
| 0.0.0.0:11434 | `11434 127.0.0.1:11440 10.10.10.251:11434,10.10.10.252:11434,127.0.0.1:11435` | `qwen3next` + aliases; embeddings failover list |
| 0.0.0.0:11436 | `11436 127.0.0.1:11441 10.10.10.251:11434,10.10.10.252:11434` | `qwen38-3d` + `qwen-3.8-27b` |

The front is **strict by design**: an unknown name returns an error, it does not silently
fall back. An omitted model means the resident default (`qwen3next`).

**Aliases that route to `qwen3next`** (`ALIASES_NEXT80`):
`gpt-oss:120b`, `gpt-oss-120b`, `gptoss:120b`, `llama3.2:3b`, `christine-learned`.
Coder aliases: `qwen38-3dcoder`, `qwen3.8-27b-3d-coder`, `qwen-3.8-27b`.

> **Measured consequence.** `POST :11434/api/chat {"model":"gpt-oss:120b"}` returns
> `{"model":"qwen3next", ...}`. Every service in the estate configured for "gpt-oss:120b"
> is in fact answered by **Qwen3-Next-80B-A3B**.

### Other .239 endpoints

| Port | What | Status |
|---|---|---|
| 18101 | whisper ASR (small.en) | listening |
| 127.0.0.1:11435 | embed fallback slot named in the front's argv | **not listening** (harmless: .251/.252 answer) |

Embeddings: the front's EMBED list is `10.10.10.251:11434, 10.10.10.252:11434`.
Both return **200** for `nomic-embed-text` (verified by direct POST).

---

## 2. Christine lane — .249 (VM 8010)

### Services that are actually running

`answersvc`, `brain`, `christine-student-gateway-v1`, `chr-labvm-broker`, `cyberchef`,
`d1-shim`, `devnet-ui`, `fail2ban`, `nginx`, `postgresql@17-main`, `qemu-guest-agent`,
`rerank-lb`, `tier0-validator`, `truth-gate`, `verify-service`.

### Ports

| Port | Bind | Process | Role |
|---|---|---|---|
| 80/443 | 0.0.0.0 | nginx | vhosts (`devnet-ui`, self-signed) |
| 7870 | 127.0.0.1 | python | Gradio student UI (`devnet-ui.service`) |
| 8037 | 127.0.0.1 | uvicorn | `answersvc` |
| 8091 | 127.0.0.1 | python | `chr_labvm_broker.py` |
| 8092 | 0.0.0.0 | python3 | `rerank_lb.py` |
| 8100 | 0.0.0.0 | python3 | **brain** — `/ask`, `/christine_chat`, `/agent`, `/agent_guarded`, `/cp/*` |
| 8104 | 127.0.0.1 | python3 | `d1_shim.py` — **upstream dead** (see findings) |
| 8108 | 127.0.0.1 | python | `truth-gate` (grounding judge) |
| 8109 | 127.0.0.1 | python | `verify-service` (cache-reuse relevance) |
| 8110 | 0.0.0.0 | http.server | CyberChef static |
| 8180 | 127.0.0.1 | uvicorn | `student_gateway_v1` |
| 5432 | 127.0.0.1 | postgres | DB `answers`, schema `brain` |

### Brain's effective model configuration

```
BRAIN_LB            = http://10.10.10.239:11434      -> front -> qwen3next (80B-A3B)
BRAIN_LB_LIST       = http://10.10.10.239:11434
BRAIN_GEN           = gpt-oss:120b                   -> alias -> qwen3next
BRAIN_GEN_LOCAL_FIRST = 1   (timeout 60)
BRAIN_EMBED_LB      = http://10.10.10.251:11434,http://10.10.10.252:11434   (both 200)
EMBED_MODEL         = nomic-embed-text
```

`/health`: `ok:true`, cache 131 868, chunks 46 310, `mode: local-first`,
`cloud_ladder_enabled: false`, `local_fallback.degraded: false`, 0 fallbacks today.

### Proven request path (live)

```
POST http://127.0.0.1:8100/ask   {"query": "..."}
 -> 200 in 1.657 s, cached:false
 -> embed (.251/.252 nomic) -> retrieve -> generate (.239 front -> qwen3next) -> memory
 -> keys: answer, cached, embed_ms, gen_ms, gen_tok_s, memory, ms, retrieve_ms, retrieved, sources
```

**Schema note:** `/ask` takes `{"query": ...}`. `{"question":...}` and `{"message":...}`
return **422**. `/christine_chat` takes `{"message": ...}`.

### Reference counts

Unit files contain **123** references to `http://192.168.5.239:11434` and **123** to
`http://10.10.10.239:11434`. One reference exists to `http://192.168.5.239:8098`
(`christine-report.service`, `AGENT_BROKER`) — that is a *different* service on .239,
not the retired d1-lb.

---

## 3. Judges

| Endpoint | Service | Contract | State |
|---|---|---|---|
| :8108 | truth-gate | `{verdict, confidence, unsupported_claims, supporting_sources, self_consistent, checker_model}` | live, 0.48 s, `D1_JUDGE_MODE=off` |
| :8109 | verify-service | `{p_relevant, reuse_ok, independent_check, provenance}` | live |
| :8098 | d1-lb | `{verdict, admit_p, invented_p, decided, threshold}` | **retired 2026-11-28** |
| :8104 | d1-shim | OpenAI chat -> d1 protocol | **enabled, upstream dead, returns 200 FAIL** |

truth-gate reports `checker_model: gpt-oss:120b`, which under the alias is **qwen3next**.

HITL store: `brain.hitl_queue` in DB **`answers`** (there is no `brain` database),
2 951 rows — 2 035 reviewed, 914 escalated, 2 open.

---

## 4. Findings

1. **Every "gpt-oss:120b" label in the estate is Qwen3-Next-80B-A3B.** Brain and truth-gate
   both name a model that is loaded nowhere; `.239:11434` resolves it through
   `ALIASES_NEXT80` to the NEXT80 route. Brain is now relabelled to `qwen3next` (below).
   Truth-gate cannot be relabelled without a policy change — see item 3.
2. **The d1 chain is retired and the shim now says so.** `d1-lb` is stopped/disabled and
   `d1-shim :8104` was returning HTTP 200 `FAIL` for every request. It now returns 400 for
   an unparseable prompt and 503 when its upstream is down; 200 is reserved for a verdict.
3. **truth-gate's model name is policy-locked.** `TRUTH_GATE_TARGETS` is the field that
   decides both the request model and the reported `checker_model`, and
   `local_permitted()` admits exactly one string: `"gpt-oss:120b"`. Naming any other model
   makes the gate drop its last target and fail every check. Renaming it is a one-line
   code change to an allowlist, i.e. a policy decision for the owner, not a config tidy-up.
4. **`.251`/`.252` do serve embeddings.** Both return 200 for `nomic-embed-text`, so the
   effective `BRAIN_EMBED_LB` is legitimate. Earlier guidance that their embedder was
   deleted is no longer true.
5. **`/ask` is healthy and local-first**: 1.657 s cache-miss, no cloud ladder, no fallbacks.

## 4a. Changes applied 2026-11-28 (17:33–17:45Z)

**:8104 d1-shim — silent FAIL removed.** `/opt/devnet/d1_shim.py` rewritten; backup of
the original at `/root/d1-shim-fix-20261128T173356Z/` with `RESTORE.md`.

| Request | Before | After (measured) |
|---|---|---|
| unparseable prompt | 200 `FAIL` | **400** `prompt_unparseable` |
| valid prompt, upstream down | 200 `FAIL`, `"shim error: …"` | **503** `judge_unavailable`, 0.007 s |
| upstream returns 502 | 200 `FAIL` | **503** `judge_unavailable` (`HTTPError 502`) |
| stub judge returns a verdict | 200 `PASS/FAIL` | **200** `decision=PASS score=0.93 truth=SUPPORTED` |

The success path was proven against a throwaway stub judge on `:8113` (shim on `:8111`);
the 502 path against a stub on `:8114` (shim on `:8112`); both test processes were killed
afterwards. The live service was still answering `200` on `/` after the tests.

**Brain — relabelled.** New last-loading drop-in
`brain.service.d/zzzzzzzzzzzzzzz-model-label-20261128.conf` sets `BRAIN_GEN=qwen3next`.
Backup at `/root/model-label-20261128T173452Z/`. `/health` now reports `gen: qwen3next`;
`/ask` returned 200 in 2.805 s cache-miss afterwards. Same route, same weights — only the
name is now true.

**truth-gate — deliberately unchanged.** See finding 3.

## 5. Unverified in this pass

- `tier0-validator`, `rerank-lb`, `chr-labvm-broker`, `student_gateway_v1` upstream chains.
- Whether the five qualification units would run correctly if started.
- GPU utilisation under sustained load (sample showed 0 %).
- The control-plane ledger (`/cp/task/*`) state.