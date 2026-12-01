# Rotation and revocation

Phase C, c1. `rotation.py` written by the .239 lane (`gpt-oss:120b`), verified on 8020 and 8021.

> **Two different rotations live in this tree.** Everything below the next heading rotates **shares**
> — the secret and the signing key stay the same. `key_rotation.py` (H1, at the end of this file)
> rotates the **signing key**. If someone asks "did we rotate the key?", the answer is at the bottom.


## Why

Before this, a commitment in the root was permanent. Three consequences: a device that retired kept
its share valid forever; a suspected leak could only be answered by rebuilding the constellation
from scratch; and the only remedy for a lost device was a new secret, meaning every remaining device
had to be re-provisioned and every earlier bubble re-keyed.

## What `rotate` does

Reconstructs the secret from k **proven** shards in memory, re-splits it into fresh shares with the
same k, writes new shard directories, and publishes `version + 1` signed by the **same operator
key**. The secret and the operator key are unchanged — only the shares and their commitments are
new. The secret never touches disk: the module combines, splits, and drops the reference.

Refusals are total: fewer than k proven shards raises `ValueError` and writes nothing, so a partial
rotation cannot be published.

## What `revoke` does

Publishes `version + 1` in place with the device added to `root["revoked"]`. `device_binding` now
skips a revoked device even when its challenge response verifies perfectly and its commitment is
still enrolled — the proof is real, the device is simply no longer trusted. `constellation.publish`
also counts only live devices, so revocation that would leave fewer than k live devices is refused
and the root is left byte-identical.

## A design consequence worth naming

A new root version is a new constellation id, so every challenge response is invalidated by a
rotation or revocation and devices re-answer. That is deliberate: a proof issued against v2 must not
be replayable against v3. It also means rotation is an operator-visible event — the devices must be
reachable at rotate time, which is exactly when you want to know they are.

## Evidence

- Gate: 9 tests — secret preserved, every commitment replaced, version advanced, no private key
  material anywhere under the output tree, rotated set verifies with fresh proofs, pre-rotation
  shards stop counting, thin rotation refused with nothing published; revoked device stops counting
  despite a valid proof, revocation below k refused with the root unchanged, unknown device refused.
- Discrimination proven before dispatch: reference **9/9**; a control that re-signs without
  re-splitting and revokes without a threshold check fails **3**
  (`rotate_replaces_every_commitment`, `rotate_refuses_without_k_valid_shards`,
  `revoke_unknown_device_is_refused`).
- Live: rotation gate **9/9 on 8020 and 8021**; full suite **113/113** on both, and 113/113 here.
  The lane passed on its first attempt, 29 s.

## Limits

- Rotation needs k devices online simultaneously — by design, but it makes rotation impossible during
  a wide outage.
- Revocation removes trust in the *device*, not knowledge of the share. If that device's disk was
  copied before revocation, the copy still holds a mathematically valid share; only re-splitting (a
  rotate after revoking) removes its value. The module does not force that pairing — an operator can
  revoke and forget to rotate.

---

# Key rotation — epoch 1 → epoch 2 (H1, 2026-12-01)

What was rotated, why, and how to check it. Written after the fact from the artefacts that exist.

## Why

Two copies of the epoch-1 operator private key were found in `cache/suitecheck/keys/` and
`cache/suitecheck2/keys/` at 16:57Z, created at 10:23Z and 10:30Z by test runs that predated the move
to the vault. `C:\bubble` is a Google Drive folder, so the nightly packer carried them into an
uploaded pack. The key was therefore treated as compromised.

## What was done, in order

| step | action | evidence |
|---|---|---|
| 1 | `key_rotation.py` written by the .239 lane against a 16-test gate; passed **first attempt**, 38.5 s | `results/dispatch-sats-rotate-20261201-174805.json` |
| 2 | `custody-chain/v1/` published and signed by the epoch-1 key | `root_sha256 8276e1a4…` |
| 3 | `rotate_key(v1, key.priv.pem, v2, vault/epoch2)` — new keypair, version 2, epoch 2 | `signer 1a06f904…`, `prev_signer a20dc3ec…` |
| 4 | `verify_chain_of_custody` | `{"ok": true, "epochs": [1, 2], "versions": [1, 2], "reasons": []}` |
| 5 | epoch-1 private key **overwritten with random bytes and deleted** | `retired/DESTROYED-epoch1.txt` records `sha256 f1e3b510…` |
| 6 | epoch-1 **public** key kept as `retired/key.pub.pem.epoch1` so old evidence stays checkable | — |
| 7 | epoch-2 keypair promoted into the vault; `sats/keys/key.pub.pem` follows the live key | live fingerprint `1a06f904…` |
| 8 | today's pack deleted and rebuilt under epoch 2 | 1639 files, 35,004,433 bytes, `verified: true` |

## How to check it yourself

```bash
cd C:\Users\admin\local\dot239\sats
python -c "import json,key_rotation as KR; print(json.dumps(KR.verify_chain_of_custody('custody-chain')))"
# {"ok": true, "epochs": [1, 2], "versions": [1, 2], "reasons": []}
```

The link that matters: `v2/root.json` carries `prev_signer` = the epoch-1 key's fingerprint, and
`v2/root.prev.sig` is the **epoch-1 key's signature over epoch-2's root bytes**. Both halves of the
handover are signed, so neither side can be swapped alone.

History, checked with the key that no longer exists:

```
v1 root, retired pub  -> True     epoch-1 evidence is still verifiable
v1 root, new pub      -> False    the new key cannot re-sign the past
```

## Two findings the gate produced

1. **PEM-text fingerprints are platform-dependent.** `constellation.publish` opens the public key in
   text mode, so on Windows `operator.pub.pem` is 3,652 bytes of CRLF while the keypair's
   `key.pub.pem` is 3,595 bytes of LF. Fingerprinting the text makes a key's identity depend on the
   machine that wrote it. `key_rotation` fingerprints **DER** (SubjectPublicKeyInfo); the gate pins
   that LF and CRLF forms of one key fingerprint identically.
   *Still open:* `constellation.py:286` uses the PEM-text convention for device identities.
2. **Two canonical encodings exist for `root.json`.** `constellation.publish` writes compact
   (`separators=(",", ":")`); `sats_canon`, which signs everything else, uses the default separators.
   `verify_chain_of_custody` accepts exactly those two deterministic encodings and nothing else;
   `rotate_key` writes the `sats_canon` form.

## What rotation does not fix

- The passphrase and the shard set were **not** rotated. If the same passphrase protects epoch 2, the
  window for a copied shard set is unchanged — rotating the envelope is a separate job (H2/H3).
- Google Drive may still hold the epoch-1 key in version history. The local copies are gone and the
  private half is destroyed, which is why destruction was the right move rather than trust in someone
  else's deletion.
- Windows reports `0o666` for the vault key; the real control there is the ACL, verified as
  `Administrators / SYSTEM / admin` only.

