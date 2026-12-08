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

## Algorithm alignment with Algorand, VOI, Ethereum, Bitcoin and 50 chains

| Layer | Chain | Native signing | Bubble classic suite | Bubble PQC suite |
|---|---|---|---|---|
| On-chain signing | Algorand / VOI | Ed25519 | `bubble-avm-classical-v1` | `bubble-avm-pqc-v1` |
| On-chain signing | Ethereum / ARC | secp256k1/ECDSA | `bubble-evm-classical-v1` | `bubble-evm-pqc-v1` |
| On-chain signing | Bitcoin | secp256k1/ECDSA | `bubble-btc-classical-v1` | `bubble-btc-pqc-v1` |
| Era key derivation | all | — | HKDF-SHA-256 (`era_kdf.py`) | Bound to suite_id + habitat |
| Key encapsulation | all | — | `bubble-avm/evm/btc-kem-v1` | ML-KEM-768 |
| Falcon-512 (opt-in) | Linux only | — | `falcon_agility.FalconProvider` | liboqs required |

The chain-specific habitat digest ensures era keys minted on Algorand cannot be replayed on Ethereum or Bitcoin, even if the same secret is used. The suite_id provides a second independent binding.

```python
from chain_context import ALGORAND_MAINNET_HABITAT, ETHEREUM_MAINNET_HABITAT, BTC_MAINNET_HABITAT
from era_kdf import derive_era_key

# Algorand -- same secret, different habitat, different era key
k_algo = derive_era_key(secret, suite_id="bubble-avm-pqc-v1", era=0,
    habitat_digest=ALGORAND_MAINNET_HABITAT, mlkem_ct_digest=b"\x00"*32, purpose="seal")

# Ethereum -- cryptographically isolated from Algorand
k_eth  = derive_era_key(secret, suite_id="bubble-evm-pqc-v1", era=0,
    habitat_digest=ETHEREUM_MAINNET_HABITAT, mlkem_ct_digest=b"\x00"*32, purpose="seal")

# Bitcoin -- cryptographically isolated from both
k_btc  = derive_era_key(secret, suite_id="bubble-btc-pqc-v1", era=0,
    habitat_digest=BTC_MAINNET_HABITAT, mlkem_ct_digest=b"\x00"*32, purpose="seal")
# k_algo != k_eth != k_btc (proven by test_all_habitats_are_distinct)
```

### Multi-chain habitat coverage (verified 2026-12-06)

`chain_context.ALL_HABITATS` covers the 50 chains in the DeFiLlama DeFi TVL top
50 read on 2026-12-06, plus 28 habitats retained beyond that ranking (VOI, the
UTXO and Substrate families, Cosmos, and the smaller EVM networks). Each habitat
is a 32-byte SHA-256 commitment to the chain's own binding; all are mutually
distinct, proven by `test_all_habitats_are_distinct`.

<!-- BEGIN chain-table: generated by tools/gen_chain_table.py -->
116 habitats: the 50 chains in the DeFiLlama TVL top 50 read 2026-12-06, plus 66 habitats retained beyond that ranking.

| Binding family | Chains | Count |
|---|---|---:|
| Genesis block hash (live-verified) | `algorand`, `bch`, `btc`, `doge`, `kusama`, `ltc`, `polkadot`, `solana`, `tron`, `voi` | 10 |
| EIP-155 chain_id (genesis hash documentary only) | `anubis`, `arbitrum`, `arc`, `aurora`, `avalanche`, `base`, `berachain`, `blast`, `bnb`, `bob`, `bot_chain`, `celo`, `citrea`, `cronos`, `etc`, `ethereum`, `etherlink`, `fantom`, `flare`, `flow`, `fluent`, `fraxtal`, `gatelayer`, `gnosis`, `harmony`, `hedera`, `immutable`, `ink`, `katana`, `kava_evm`, `klaytn`, `kub`, `linea`, `manta`, `mantle`, `megaeth`, `metis`, `mode`, `monad`, `moonbeam`, `moonriver`, `morph`, `movement`, `okx`, `optimism`, `pharos`, `plasma`, `polygon`, `polygon_zkevm`, `pulsechain`, `reya`, `rise`, `robinhood`, `ronin`, `rootstock`, `scroll`, `somnia`, `soneium`, `sonic`, `stable`, `tempo`, `unichain`, `worldchain`, `xlayer`, `zksync_era`, `zora` | 66 |
| Antelope chain_id, the SHA-256 of the genesis state | `vaulta`, `xpr` | 2 |
| Earliest surviving ledger | `xrpl` | 1 |
| SHA-256 of the network passphrase | `stellar` | 1 |
| Canonical network name only, NOT genesis-bound | `aleo`, `aptos`, `bifrostnetwork`, `canton`, `cardano`, `chainflip`, `conflux`, `cosmos_hub`, `dydx`, `elysium`, `fuelignition`, `gala`, `hydration`, `hyperliquid`, `icp`, `initia`, `injective`, `merlin`, `mixin`, `multiversx`, `near`, `ontology`, `osmosis`, `provenance`, `sei`, `stacks`, `starknet`, `stratochain`, `sui`, `tezos`, `thorchain`, `ton`, `verus`, `waves`, `wemix30`, `zigchain` | 36 |

Outside the recorded top 50: `aleo`, `aurora`, `bch`, `bifrostnetwork`, `blast`, `bob`, `canton`, `celo`, `chainflip`, `citrea`, `conflux`, `cosmos_hub`, `doge`, `elysium`, `etc`, `etherlink`, `fantom`, `flow`, `fluent`, `fraxtal`, `fuelignition`, `gala`, `gatelayer`, `harmony`, `hydration`, `icp`, `immutable`, `initia`, `injective`, `kava_evm`, `klaytn`, `kub`, `kusama`, `linea`, `ltc`, `manta`, `megaeth`, `merlin`, `metis`, `mode`, `moonbeam`, `moonriver`, `movement`, `multiversx`, `okx`, `ontology`, `osmosis`, `polkadot`, `polygon_zkevm`, `reya`, `ronin`, `scroll`, `sei`, `somnia`, `soneium`, `sonic`, `stratochain`, `tezos`, `unichain`, `verus`, `voi`, `waves`, `wemix30`, `zigchain`, `zksync_era`, `zora`. The ranked table is generated into `docs/CHAIN-COVERAGE.md` from the same tuples.
<!-- END chain-table -->

Named habitats are deterministic from the network identifier and do not bind to
any on-chain genesis artefact. Cardano is in this group because the Byron
genesis is a configuration file rather than a chain block and no public indexer
serves a height-0 row for it, so no reproducible genesis hash is available.
Hyperliquid L1 is named because HyperCore exposes no genesis artefact, and it is
not the separate HyperEVM chain (EIP-155 999).

`chain_context.HABITAT_PROVENANCE` records the kind of binding for every habitat (`genesis`, `eip155`, `earliest-ledger`, `passphrase-sha256`, `chain-id-sha256`, `named`) together with its detail, so a consumer can refuse to treat a non-genesis-derived habitat as genesis-bound. The test `test_genesis_kind_claims_only_live_verified_chains` pins the set of chains allowed to claim `genesis`.

XRPL re-verify: POST to `s1.ripple.com:51234` with `method=ledger params=[{ledger_index:32570}]` and check `ledger_hash`.

---

## What is not claimed

- No FIPS 140-3 or CAVP certification for any primitive.
- No side-channel or timing-attack resistance.
- No formal security proof.
- No hardware root of trust.
- No production deployment or live wiring. Stage 4 (live wiring) is on HOLD pending a separate owner-minted approval.

These limits are stated in `docs/BUBBLE-STATUS.md` and `docs/SECURITY-VALIDATION.md`.
