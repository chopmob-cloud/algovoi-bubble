# Primitive Surface and Interoperability

> Sandbox/reference models only. No live wiring. No destructive capability granted.
> Compiled 2026-12-06. Authoritative for the VOI and Algorand integration path.

---

## Decision record: b2 (2026-12-06)

**Ruling: Falcon-512 via liboqs stays a venv-lane experiment. It is not promoted into the standard Bubble toolchain.**

Rationale: the standard toolchain already provides the security properties required for VOI and Algorand integration via ML-DSA-65 and ML-KEM-768 from the `cryptography` library. Adding liboqs as a mandatory dependency across all surfaces increases the C-library attack surface without strengthening the sandbox's security posture. The I10 refuse-not-degrade contract already handles surfaces where liboqs is absent correctly. Teams that explicitly need Falcon-512 and already run liboqs can opt in via `falcon_agility.py`; everyone else uses the standard suite.

---

## Standard toolchain (use this for VOI and Algorand deployments)

The standard toolchain is provided by the `cryptography` library (PyCA). No build-from-source step is required.

| Primitive | Algorithm | Standard |
|---|---|---|
| PQC signing | ML-DSA-65 | NIST FIPS 204 |
| PQC key encapsulation | ML-KEM-768 | NIST FIPS 203 |
| Classical signing | Ed25519 | RFC 8032 |
| Hash | SHA-256 | NIST FIPS 180-4 |

Minimum dependency: `cryptography >= 42.0.0` for ML-DSA-65 and ML-KEM-768.

### Suite identifiers

Call sites use a suite identifier, never an algorithm name directly. This is the agility contract (charter P3): swapping the primitive behind a suite_id requires no call-site changes.

**AVM-native identifiers** (use these for Algorand and VOI deployments):

| Suite id | Primitives | Recommended use |
|---|---|---|
| `bubble-avm-classical-v1` | Ed25519 + SHA-256 | AVM-native on-chain signing |
| `bubble-avm-pqc-v1` | ML-DSA-65 + SHA-256 | PQC off-chain custody layer |
| `bubble-avm-hybrid-v1` | ML-DSA-65 + ML-KEM-768 + SHA-256 | PQC signing and KEM together |
| `bubble-avm-kem-v1` | ML-KEM-768 + SHA-256 | Era key encapsulation |

The AVM identifiers are first-class suite names, not aliases. Because `suite_id` is a bound field in `era_kdf.derive_era_key()`, `bubble-avm-pqc-v1` and `bubble-agility-pqc-v1` derive **different era keys** from the same secret. Use the AVM identifiers for all Algorand and VOI deployments.

**Chain-agnostic identifiers** (for non-AVM deployments or surface-portable code):

| Suite id | Primitives | Recommended use |
|---|---|---|
| `bubble-agility-classical-v1` | Ed25519 + SHA-256 | Classical signing |
| `bubble-agility-pqc-v1` | ML-DSA-65 + SHA-256 | PQC signing only |
| `bubble-agility-hybrid-v1` | ML-DSA-65 + ML-KEM-768 + SHA-256 | Full hybrid |
| `bubble-agility-kem-v1` | ML-KEM-768 + SHA-256 | Key encapsulation only |

### Chain context and habitat digest

`src/chain_context.py` provides verified genesis constants and a `make_habitat_digest()` helper. Pass the result as `habitat_digest` to `era_kdf.derive_era_key()` to bind era keys to a specific chain: an era key minted on Algorand mainnet cannot be replayed on VOI mainnet even with the same secret.

```python
from chain_context import ALGORAND_MAINNET_HABITAT, VOI_MAINNET_HABITAT
from era_kdf import derive_era_key

# Algorand mainnet era key
key = derive_era_key(
    secret,
    suite_id="bubble-avm-pqc-v1",
    era=0,
    habitat_digest=ALGORAND_MAINNET_HABITAT,  # genesis: mainnet-v1.0
    mlkem_ct_digest=b"\x00" * 32,
    purpose="seal",
)

# VOI mainnet era key (cryptographically distinct from the above)
key_voi = derive_era_key(
    secret,
    suite_id="bubble-avm-pqc-v1",
    era=0,
    habitat_digest=VOI_MAINNET_HABITAT,       # genesis: voimain-v1.0
    mlkem_ct_digest=b"\x00" * 32,
    purpose="seal",
)
```

Genesis values verified live 2026-12-06 from public node APIs:

| Chain | genesis-id | genesis-hash |
|---|---|---|
| Algorand mainnet | `mainnet-v1.0` | `wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=` |
| VOI mainnet | `voimain-v1.0` | `r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=` |

Re-verify before production use: `curl -s https://mainnet-api.algonode.cloud/v2/transactions/params | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['genesis-id'], d['genesis-hash'])"`

---

## Falcon-512 extension (opt-in, liboqs required)

Provided by `src/falcon_agility.py`. This is an optional extension for teams already running liboqs on their infrastructure.

**What it is:** a Falcon-512 `FalconProvider` implementing the same agility contract as `suite_providers.py`. It binds or refuses (I10); it never degrades silently to a classical or PQC stand-in.

**What it is not:** part of the standard Bubble toolchain. It is not a dependency on Windows, on guest VMs 8020/8021, or on any surface that has not explicitly installed liboqs.

### Availability by surface

| Surface | liboqs present | Outcome |
|---|---|---|
| `.171` PQC venv (Linux, Python 3.12.3) | Yes — liboqs 0.16.0 | Falcon-512 round-trip OK; pk 897 B, sig 658 B |
| Windows (Python 3.12.x) | No | `PrimitiveUnavailable` raised at bind (I10) |
| Guest VMs 8020 / 8021 | No | `PrimitiveUnavailable` raised at bind (I10) |
| Any surface without liboqs | No | `PrimitiveUnavailable` raised at bind (I10) |

The I10 refusal on surfaces without liboqs is **correct behaviour**, not a defect.

### Installing liboqs for opt-in use (Linux)

If your VOI or Algorand node runs on Linux and you explicitly need Falcon-512:

```bash
# Build liboqs from source (tested: liboqs 0.16.0)
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON
cmake --build liboqs/build --parallel
cmake --install liboqs/build --prefix /home/bubble/_oqs

# Install oqs-python loader
pip install oqs --index-url https://pypi.org/simple/
# or use the oqslib PYTHONPATH loader (see /home/bubble/oqslib on .171)
```

Then use `FalconProvider` via:

```python
from falcon_agility import FalconProvider, PrimitiveUnavailable

try:
    fp = FalconProvider()
    sig = fp.sign(b"my payload")
    ok  = fp.verify(sig, b"my payload")
except PrimitiveUnavailable:
    # liboqs absent or Falcon-512 not enabled — use standard suite instead
    from suite_providers import Provider
    p = Provider("bubble-agility-pqc-v1")
    sig = p.sign(b"my payload")
```

The `except PrimitiveUnavailable` fallback to the standard suite is the recommended pattern for portability across surfaces.

---

## Algorithm alignment with Algorand and VOI

| Layer | Algorand/VOI native | Bubble standard | Notes |
|---|---|---|---|
| On-chain transaction signing | Ed25519 | `bubble-agility-classical-v1` | Direct AVM compatibility |
| Off-chain PQC custody | — | `bubble-agility-pqc-v1` (ML-DSA-65) | Seal layer; not an AVM opcode |
| Era key derivation | — | HKDF-SHA-256 (`era_kdf.py`) | Bound to suite_id, era, habitat digest |
| Key encapsulation | — | `bubble-agility-kem-v1` (ML-KEM-768) | Used for era key transport |
| Falcon-512 (optional) | — | `falcon_agility.FalconProvider` | liboqs opt-in; not standard |

Algorand and VOI do not currently have on-chain opcodes for ML-DSA-65 or ML-KEM-768. The Bubble framework operates at the application layer: era-based key custody, seal destruction, and merge decisions happen off-chain. The on-chain AVM transaction that records a decision uses Ed25519 (`bubble-agility-classical-v1`) for the commitment signature; the PQC layer seals the custody record that the on-chain commitment points to.

---

## What is not claimed

- No FIPS 140-3 or CAVP certification for any primitive.
- No side-channel or timing-attack resistance.
- No formal security proof.
- No hardware root of trust.
- No production deployment or live wiring. Stage 4 (live wiring) is on HOLD pending a separate owner-minted approval.

These limits are stated in `docs/BUBBLE-STATUS.md` and `docs/SECURITY-VALIDATION.md`.
