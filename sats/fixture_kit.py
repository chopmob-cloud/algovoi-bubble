"""Fixture builder for the device-nonce gate. Supplied: do not modify.

Builds a 2-of-3 constellation whose root is *v2*: it carries an enrolled ML-DSA public key per
device under `device_keys`, so a shard's claimed device can be checked against a signature rather
than against a line of text the holder wrote themselves.

Layout under `dest`:

    constellation/root/root.json          root v2, operator-signed
    constellation/root/root.sig
    constellation/root/operator.pub.pem
    constellation/shards/shard-{0,1,2}/   shard.bin, commitment.txt, device.txt
    devices/{8020,8021,workstation}/      priv.pem, pub.pem   (per-device identity keys)

`device.txt` is written by the fixture as the honest claim; every test that matters rewrites or
forges it.
"""

from __future__ import annotations

import json
import os
import hashlib

import constellation as C
import sats_seal as L
import shards as S

DEVICES = ("8020", "8021", "workstation")


def build_fixture(dest: str) -> dict:
    dest = os.path.abspath(dest)
    con = os.path.join(dest, "constellation")
    os.makedirs(con, exist_ok=True)

    # --- the secret being split, and its 2-of-3 shares -------------------------------
    kpriv, kpub = L.write_keypair(con)
    pem = open(kpriv, "rb").read()
    parts = S.split(pem, 3, 2)

    # --- a per-device identity keypair each -----------------------------------------
    device_keys = {}
    device_priv = {}
    device_pub = {}
    for dev in DEVICES:
        ddir = os.path.join(dest, "devices", dev)
        os.makedirs(ddir, exist_ok=True)
        dpriv, dpub = L.write_keypair(ddir)
        device_priv[dev] = dpriv
        device_pub[dev] = dpub
        device_keys[dev] = open(dpub, encoding="utf-8").read()

    shard_dirs = []
    for i, (shard, dev) in enumerate(zip(parts["shards"], DEVICES)):
        d = os.path.join(con, "shards", f"shard-{i}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "shard.bin"), "wb") as fh:
            fh.write(shard)
        with open(os.path.join(d, "commitment.txt"), "w", encoding="utf-8") as fh:
            fh.write(parts["commitments"][i] + "\n")
        with open(os.path.join(d, "device.txt"), "w", encoding="utf-8") as fh:
            fh.write(dev + "\n")
        shard_dirs.append(d)

    root = {
        "version": 2,
        "pub_pem": open(kpub, encoding="utf-8").read(),
        "commitments": parts["commitments"],
        "devices": list(DEVICES),
        "n": 3,
        "k": 2,
        "device_keys": device_keys,
    }
    opdir = os.path.join(con, "operator")
    os.makedirs(opdir, exist_ok=True)
    opriv, opub = L.write_keypair(opdir)
    rootdir = os.path.join(con, "root")
    C.publish(rootdir, root, opriv)

    return {
        "dest": dest,
        "root": rootdir,
        "root_json": os.path.join(rootdir, "root.json"),
        "shards": shard_dirs,
        "devices": {d: os.path.join(dest, "devices", d) for d in DEVICES},
        "device_priv": device_priv,
        "device_pub": device_pub,
        "commitments": parts["commitments"],
        "operator_priv": opriv,
        "operator_pub": opub,
        "secret_pub_pem": root["pub_pem"],
    }


def root_sha256(rootdir: str) -> str:
    """The constellation id: sha256 of the exact root.json bytes on disk."""
    with open(os.path.join(rootdir, "root.json"), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def stage_copy(dest: str, name: str) -> dict:
    """Copy one shard dir (plus a pointer to root and devices) into dest/run-<name>/.

    Returns absolute paths. The copy is complete — shard.bin, commitment.txt, device.txt — so a
    failed check is about identity, not about a missing file.
    """
    import shutil

    work = os.path.abspath(os.path.join(dest, f"run-{name}"))
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    shard = os.path.join(work, "shard")
    shutil.copytree(os.path.join(dest, "constellation", "shards", "shard-0"), shard)
    return {"root": os.path.join(dest, "constellation", "root"), "shard": shard}
