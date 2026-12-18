# Software-token validation matrix — 2026-12-18

Repo bytes tested: **v0.8.3** gated tree
`588e8ea5631603981203a0e725891ec0edf0d00a` (base commit
`407b8624fd3989c96970e67db635247ad811e1c5`, release tag **v0.8.3**).
Scope: the optional PKCS#11 HSM provider (`bubble_hsm_pkcs11.py`) and the
ML-DSA-65 provider (`bubble_hsm_mldsa.py`) exercised against four independent
open-source PKCS#11 software tokens on VM2. Software tokens are test/CI and
portability evidence only; they are not hardware custody and do not lift the
Stage 4 live-issuance HOLD.

## Result matrix

| Software token | Version / base | Live suite | ECDSA P-256 | Ed25519 | ML-DSA-65 | Finding |
|---|---|---|---|---|---|---|
| **SoftHSM2** (standard) | 2.6.1-3, Debian bookworm, OpenSSL 3.0 | **53/53 pass** | pass (sig 70, verify) | pass (pub 32, sig 64, verify) | absent; capability empty; provider refuses, no fallback | No defect |
| **softhsm2pqc** | `effectivesecurity/softhsm2pqc:0.1.6` (image digest `sha256:54bf9c781b0436e216583eb18c51d90fc4f42e428df8f29371e9d34b2605fd54`) | **53/53 pass after fix** (51 passed / 1 failed before) | pass | pass after v0.8.3 fix; before fix `TemplateIncomplete` on keygen | pass: caps `ml-dsa-65`, sig 3309 B, private + public verify True | **Bubble defect found and fixed in v0.8.3**: Ed25519 `EC_EDWARDS_KEY_PAIR_GEN` omitted `CKA_EC_PARAMS`; now pins DER id-Ed25519 OID `1.3.101.112` (`06 03 2b 65 70`) |
| **Kryoptic** | 1.5.5 (`kryoptic-1.5.5-2.fc46`, Fedora rawhide, OpenSSL 4.0.3) | **53/53 pass** | pass | pass (pub 32, sig 64, verify) | pass: caps `ml-dsa-65`, sig 3309 B, private + public verify True | No defect; token PIN min length is 8 (used `12345678`) |
| **NSS softoken** | 3.135.0 (`nss-3.135.0-2.fc46`, Fedora rawhide) | **52 passed / 1 failed** | pass (sig 72, verify) | keygen pass (pub 32), **C_Sign fails `ArgumentsBad`** | pass: caps `ml-dsa-65`, pub 1952 B, sig 3309 B, private verify True; public-key verify passed in the live test | **Token-side bug, NSS bug 2075850**: `C_Sign(CKM_EDDSA)` length query announces 144 bytes but accepts only an exact 64-byte buffer. Bubble fails closed with `HsmError` and returns no signature; not a Bubble defect |

Summary: four independent PKCS#11 software implementations exercised; three
pass the full live suite (SoftHSM2, softhsm2pqc, Kryoptic) and NSS passes
ECDSA + ML-DSA-65 with Ed25519 blocked by its own `C_Sign` bug. The one Bubble
defect found in this matrix was fixed in v0.8.3. No further Bubble code defect
was found; a v0.8.4 is not required for these results.

## What each run proves

### 1. Standard SoftHSM2 2.6.1 (mainstream baseline)

Container: `python:3.12-slim` + Debian packages `softhsm2 2.6.1-3`,
`libsofthsm2 2.6.1-3`, `cryptography 51.0.1`, `pytest 9.2.0`,
`python-pkcs11 0.10.1`; module `/usr/lib/softhsm/libsofthsm2.so`; token label
`bubble-hsm-test`; PIN `1234`.

- `tests/test_bubble_hsm_pkcs11.py` + `tests/test_bubble_hsm_mldsa.py`:
  **53 passed in 0.36s**.
- Explicit probe: capabilities `{ecdsa-p256-sha256, ed25519}`; Ed25519 public
  key 32 B, signature 64 B, verify True; ECDSA P-256 public key 65 B,
  signature 70 B (DER), verify True; `MlDsa65Pkcs11Hsm.capabilities()` empty
  because this token has no ML-DSA mechanism, and the live ML-DSA test takes
  the documented refusal branch.
- Why it matters: confirms the v0.8.3 `CKA_EC_PARAMS` pin is accepted by
  mainstream SoftHSM2, not just the PQC fork.

### 2. softhsm2pqc 0.1.6 (first PQC-capable token; source of the v0.8.3 fix)

Image: `effectivesecurity/softhsm2pqc:0.1.6`; its
`/usr/local/bin/softhsm2pqc-selftest` reports all checks passed including
ML-DSA-65 and SLH-DSA. Token library copied into a Python 3.12.16 test image
(`cryptography 51.0.1`, `python-pkcs11 0.10.1`), token label `bubble-hsm-test`,
PIN `1234`.

- Before the v0.8.3 fix: live suite **51 passed, 1 failed**; failure was
  `test_live_ed25519_when_token_supports_it` with
  `bubble_hsm.HsmError: PKCS#11 key generation failed ... TemplateIncomplete`.
  Direct probe confirmed `no-ecparams` -> `TemplateIncomplete`,
  `with-oid` (`06 03 2b 65 70`) -> OK, `with-raw-oid` -> `GeneralError`.
- After the v0.8.3 fix: **53 passed in 0.34s**.
- Explicit probe: `MlDsa65Pkcs11Hsm` caps `{ml-dsa-65}`; token advertises
  mechanisms 0x1c / 0x1d (28/29), ML-DSA-65 signature 3309 B, private verify
  True, public-key verify True; `Pkcs11Hsm` caps `{ed25519,
  ecdsa-p256-sha256}`, Ed25519 pub 32 B, sig 64 B, verify True.
- **Bubble defect fixed in v0.8.3**: Ed25519 generation now pins
  `CKA_EC_PARAMS = _ED25519_PARAMS_DER` (`06 03 2b 65 70`); regression test
  `test_generate_key_pins_ed25519_curve_oid_for_ec_edwards_tokens` was added
  and fails pre-fix with `TemplateIncomplete`, passes post-fix.

### 3. Kryoptic 1.5.5 (second PQC token)

Container: `fedora:rawhide` with `kryoptic-1.5.5-2.fc46`,
`openssl-libs-4.0.3-1.fc46`, `python3`, `cryptography 51.0.1`,
`pytest 9.2.0`, `python-pkcs11 0.10.1`, `opensc` (`pkcs11-tool`); module
`/usr/lib64/pkcs11/libkryoptic_pkcs11.so`; config `KRYOPTIC_CONF` one sqlite
slot (slot 1), token label `bubble-hsm-test`; user PIN `12345678` (Kryoptic
minimum PIN length is 8).

- Token initialised with `pkcs11-tool --init-token` and `--init-pin`.
- Live suite: **53 passed in 0.34s**.
- Explicit probe: `MlDsa65Pkcs11Hsm` caps `{ml-dsa-65}`, ML-DSA-65 sig 3309 B,
  private verify True, public-key verify True; `Pkcs11Hsm` caps `{ed25519,
  ecdsa-p256-sha256}`, Ed25519 pub 32 B, sig 64 B, verify True.
- Note: Fedora 43 ships the older GPLv3-era `kryoptic 1.5.0`; Fedora rawhide
  was used to test the Apache-2.0 `1.5.5`. Rawhide is not a stable base.

### 4. NSS softoken 3.135.0 (third PQC-capable implementation)

Container: `fedora:rawhide` `nss-3.135.0-2.fc46` + `nss-tools`, module
`/usr/lib64/libsoftokn3.so`; NSS database `sql:/tmp/nssdb` created with
`certutil -N --empty-password -d sql:/tmp/nssdb`; env
`NSS_LIB_PARAMS=configdir=/tmp/nssdb`; token label `NSS Certificate DB`;
empty PIN. Mechanism list includes 0x1c/0x1d (ML-DSA keygen/sign), 0x1050
(`CKM_EDDSA`) and 0x1055.

- Live suite: **52 passed, 1 failed in 0.39s**. Failure:
  `test_live_ed25519_when_token_supports_it` ->
  `HsmError: PKCS#11 signing failed for 'bubble-hsm-ed-...': ArgumentsBad`.
- Explicit probe: `Pkcs11Hsm` caps `{ecdsa-p256-sha256, ed25519}`; ECDSA P-256
  keygen/sign/verify OK (sig 72 B, verify True); Ed25519 keygen OK (pub 32 B)
  but `C_Sign` fails `ArgumentsBad`. `MlDsa65Pkcs11Hsm` caps `{ml-dsa-65}`;
  keygen OK (pub 1952 B), signature 3309 B, private verify True; the live
  ML-DSA test (which also calls `verify_with_public_key`) passed inside the
  52-passed run, so public-key verify True is covered there.
- Diagnosis: **Mozilla bug 2075850** — NSS `C_Sign(CKM_EDDSA)` length query
  announces 144 bytes for Ed25519 but the token accepts only a buffer of
  exactly 64 bytes and returns `CKR_ARGUMENTS_BAD` for 65, 144 or 1024-byte
  buffers. A standard two-call caller (`python-pkcs11`) queries length and
  allocates that many bytes, so it always fails. This is a token-side defect;
  the Bubble provider has no fallback and returns `HsmError` with no
  signature, which is the required fail-closed behaviour. No Bubble code
  change is appropriate for it; record as a known token limitation.
- Why it matters: NSS confirms the same provider works on a fourth independent
  implementation for ECDSA and ML-DSA-65, and shows Ed25519 failure is
  isolated to NSS's `C_Sign` buffer handling rather than Bubble's template or
  verification path.

## Reproducibility notes

- All runs were on VM2, Docker, off-host from the workstation.
- Test commands inside each container:
  `PYTHONPATH=src python -m pytest tests/test_bubble_hsm_pkcs11.py tests/test_bubble_hsm_mldsa.py -q`
  with `BUBBLE_HSM_PKCS11_MODULE`, `BUBBLE_HSM_TOKEN_LABEL` and
  `BUBBLE_HSM_USER_PIN` set for the token (plus `SOFTHSM2_CONF` for
  SoftHSM2/softhsm2pqc, `KRYOPTIC_CONF` for Kryoptic, and
  `NSS_LIB_PARAMS=configdir=/tmp/nssdb` for NSS).
- Raw evidence for v0.8.3 clean-room gates and review lanes:
  `evidence/cleanroom-v0.8.3-20261218.txt`.

## Open items (not defects in this matrix)

- Validate `CKA_EC_PARAMS` on the `EC_EDWARDS` public-key read path as the
  P-256 path already does (non-blocking review advice).
- Document the NSS `CKM_EDDSA` limitation (bug 2075850) in operator-facing
  HSM guidance.
- Software tokens are not hardware custody; Stage 4 live issuance remains
  owner-approval HOLD.
