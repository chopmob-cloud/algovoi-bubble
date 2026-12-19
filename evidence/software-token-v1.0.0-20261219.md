# Live software-token validation for AlgoVoi Bubble v1.0.0 custody ladder

Date: 2026-12-19 (GMT)
Base: v1.0.0 commit `193d8739669196f25b2c9d6ea339348614cc0b71`
Additional fix tested on top of that commit: live PKCS#11 routed ML-DSA key
resolution and ladder algorithm restriction.

## Why this test was added

The v1.0.0 clean-room gate reported 12 skipped tests. All live PKCS#11 tests
were skipped because the gate image has no token installed
(`BUBBLE_HSM_PKCS11_MODULE not set`). The earlier v0.8.3 software-token matrix
exercised `Pkcs11Hsm` and `MlDsa65Pkcs11Hsm` directly, not through
`bubble_custody.open_backend`, `RoutedHsm` or the ladder rungs.

## Live token used

Image: `bubble-pqc-token:test` on VM2, carrying the softhsm2pqc 0.1.6 PKCS#11
module (`/usr/local/lib/softhsm/libsofthsm2.so`), python-pkcs11 0.10.1,
cryptography 51.0.1 and pytest 9.2.0. A fresh token `bubble-hsm-test` with
PIN `1234` was initialised in `/tmp/tokens` for each run. This is a software
token, not hardware custody; Stage 4 live issuance remains HOLD.

## Defect found and fixed

Running the ladder probe against the v1.0.0 tree failed:

- `open_backend("pkcs11-software", ...)` generated an ML-DSA-65 key, then
  `provider.sign()` failed in `RoutedHsm._for_existing_key` because the legacy
  `Pkcs11Hsm.public_key()` raised `UnsupportedAlgorithm` for the ML-DSA key type
  instead of `KeyNotFound`. The routed search stopped before reaching
  `MlDsa65Pkcs11Hsm`.
- The same probe showed the `pkcs11-software` provider advertising
  `ecdsa-p256-sha256` while the ladder option declares only `ml-dsa-65` and
  `ed25519`.

The fix in the follow-up tree:

- `RoutedHsm._for_existing_key` skips a provider that raises
  `UnsupportedAlgorithm` for a key type it does not own.
- `RoutedHsm` accepts an optional algorithm contract; `_open_pkcs11` restricts
  both PKCS#11 ladder rungs to `ml-dsa-65` and `ed25519`.
- Regression test:
  `tests/test_bubble_custody.py::RoutedHsmTests::test_routed_provider_skips_unsupported_public_key_and_filters_ladder`.
- Additional TCK hostile-fixture test:
  `tests/test_bubble_custody_plugins.py::CustodyPluginTests::test_tck_refuses_bad_signature_unstable_capabilities_and_lifecycle_leak`.

## Results after the fix

Live PKCS#11 provider suite on the v1.0.0 code in the token container:

```
53 passed in 0.42s
```

(command:
`PYTHONPATH=/work/src PYTHONDONTWRITEBYTECODE=1 BUBBLE_HSM_PKCS11_MODULE=/usr/local/lib/softhsm/libsofthsm2.so BUBBLE_HSM_TOKEN_LABEL=bubble-hsm-test BUBBLE_HSM_USER_PIN=1234 python3 -m pytest tests/test_bubble_hsm_pkcs11.py tests/test_bubble_hsm_mldsa.py -q -rs`)

Live ladder probe on the fixed source:

```
pkcs11-software capabilities ['ed25519', 'ml-dsa-65']
pkcs11-software LIVE_ROUNDTRIP PASS
pkcs11-enterprise capabilities ['ed25519', 'ml-dsa-65']
pkcs11-enterprise LIVE_ROUNDTRIP PASS
enterprise missing profile refused: pkcs11-enterprise requires ml_dsa_profile with the vendor header values; Bubble 
bad module refused: HsmUnavailable
LADDER_LIVE_PROBE_DONE
```

The round trip generated ML-DSA-65 and Ed25519 keys on the token, signed and
verified locally and with `verify_with_public_key`, destroyed both keys, and
confirmed the enterprise profile requirement and a bad module path fail closed.

## Limits

- Software token only; no dedicated hardware HSM or live AWS KMS account was
  used. AWS KMS remains covered by the injected fake-client tests.
- The live PKCS#11 tests remain skipped in the standard clean-room image
  because it has no token. They must be run with a staged software-token image
  for a token-backed release check.
