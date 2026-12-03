"""Threat model as data: every asset, every adversary, every control named and its module checked.

The six adversaries this system actually faces, not a generic list: a ciphertext thief, a host
compromise that holds the live seed, a stolen device with k shares, a machine that guesses human
secrets, a machine that breaks the maths, and an agent with valid credentials steered by injection.

Each entry names what the control does *and what remains* — the residual is the honest half of the
sentence, and it is the field the gate will not let anyone write as "none".
"""

from __future__ import annotations

import os
from dataclasses import dataclass

ASSETS = {
    "confidentiality": "sealed payload bytes",
    "authority": "consent / mandate / payment authorisation",
    "evidence": "proofpack bundle / settlement receipt",
    "availability": "the restore path back to plaintext",
    "custody": "seed, shards, operator key",
    # The estate now ships itself: a release archive, an installer and a report that says whether it
    # may go out. Those are assets in their own right — a sealed pack is worthless if the tree that
    # verifies it can be replaced on the way to the host.
    "release": "the release archive, the installed tree and the profile that gates them",
}

ADVERSARIES = {
    "C1_ciphertext", "C2_host", "C3_device", "ai", "quantum", "insider_agent",
    # Added when the estate started shipping itself: the model lane that writes the code and the
    # channel that carries an archive to a host are both adversaries, and neither appears in a
    # classical custody model.
    "S1_lane", "R1_release",
}


@dataclass(frozen=True)
class Threat:
    id: str
    name: str
    stride: str
    asset: str
    adversary: str
    prerequisite: str
    control: str
    module: str
    test: str
    residual: str


CATALOGUE = [
    Threat("T01", "Pack copied off the host and decrypted later", "I", "confidentiality", "C1_ciphertext",
           "read access to the archive", "per-era AEAD with era and habitat in the additional data",
           "bubble_life.py", "test_bubble_life.py",
           "the era key sits in the store until the prune reaches it, so a copy taken yesterday opens today"),
    Threat("T02", "Stale pack replayed as if it were current", "S", "confidentiality", "C1_ciphertext",
           "a pack captured in an earlier era", "a monotone epoch floor refuses anything older than the window",
           "bubble_life.py", "test_bubble_life.py",
           "a replay inside the current window decrypts normally and cannot be told from a fresh write"),
    Threat("T03", "Blob moved to another chain or tenant", "T", "confidentiality", "C1_ciphertext",
           "a sealed blob and a different habitat string", "habitat digest bound into the AEAD",
           "bubble_life.py", "test_bubble_life.py",
           "the habitat is computed from metadata, not attested by hardware, so a host attacker can move it"),
    Threat("T04", "Host compromise while the live seed is held", "E", "confidentiality", "C2_host",
           "code execution on the data host", "era store sealed under a shard-derived vault key",
           "epoch_store.py", "test_epoch_store.py",
           "forward derivation from the held seed is unlimited until a re-seed actually runs"),
    Threat("T05", "Destroyed era recovered from a wrapped copy", "I", "confidentiality", "C2_host",
           "a pack that carries its own key wrap", "exposure report flags wrap-in-pack destruction as false",
           "exposure.py", "test_exposure.py",
           "the claim stays false until the pack is re-sealed without an inline wrap, and no tool forces that"),
    Threat("T06", "Offline attack on a copied shard set", "I", "custody", "C3_device",
           "k shares and a device to grind on", "scrypt plus k-of-n reconstruction cost",
           "shard_seal.py", "test_shard_seal.py",
           "a weak passphrase defeats the whole cost model, and nothing measures passphrase strength"),
    Threat("T07", "Passphrase guessed by a model", "S", "custody", "ai",
           "a human-chosen passphrase to guess", "k-of-n split with shares held on separate devices",
           "shard_seal.py", "test_shard_seal.py",
           "human entropy is the weak factor and stays weak however the shares are split"),
    Threat("T08", "Habitat string forged by a reader of the source", "T", "authority", "ai",
           "read access to the code that computes habitat", "verifier recomputes the digest from the header",
           "bubble_header.py", "test_bubble_header.py",
           "there is no attestation, so a host attacker who edits metadata produces a matching digest"),
    Threat("T09", "Agent steered by injection spends an authority", "E", "authority", "insider_agent",
           "valid credentials in a running agent", "authority sealed per action and expiring on an era",
           "overlap_probe.py", "test_overlap_probe.py",
           "inside the era the action is legitimate, so an injected agent spends freely until the era ends"),
    Threat("T10", "Authority lifted onto another chain", "T", "authority", "insider_agent",
           "a stolen authorisation blob", "habitat binding over chain, anchor and caller",
           "overlap_probe.py", "test_overlap_probe.py",
           "the same chain under a different tenant is not covered by the current binding"),
    Threat("T11", "Evidence expires and can no longer be audited", "D", "evidence", "C1_ciphertext",
           "time passing on a stored evidence bundle", "the evidence path carries no era parameter at all",
           "overlap_probe.py", "test_overlap_probe.py",
           "evidence still depends on the signature scheme surviving, which the bubble does not repair"),
    Threat("T12", "KEM break unwraps every retained era key", "I", "confidentiality", "quantum",
           "a practical break of the key encapsulation", "ML-KEM wrap plus a deliberately short window",
           "exposure.py", "test_exposure.py",
           "every era not destroyed is exposed at once; only destruction survives the break"),
    Threat("T13", "AEAD break reveals every retained plaintext", "I", "confidentiality", "quantum",
           "a practical break of the symmetric layer", "the retained window bounds the corpus at risk",
           "cadence.py", "test_cadence.py",
           "the window is exposed by construction, so its length is a security parameter and not a default"),
    Threat("T14", "Re-seal never runs and the window grows", "R", "confidentiality", "ai",
           "operational neglect over months", "cadence refuses to extend past the deadline",
           "cadence.py", "test_cadence.py",
           "nothing proves the re-seal ran, only that it was due, so a silent failure looks healthy"),
    Threat("T15", "Clock rolled back to un-expire an authority", "R", "authority", "insider_agent",
           "control of the verifier clock", "cadence and authority judge eras and never wall time",
           "cadence.py", "test_cadence.py",
           "the era counter itself must be trusted, and nothing currently attests where it comes from"),
    Threat("T16", "Header downgraded to an older version", "T", "evidence", "C1_ciphertext",
           "write access to the stored header bytes", "version inside the framed header, refused on mismatch",
           "bubble_header.py", "test_bubble_header.py",
           "a parser bug in the version check would still accept an older header as valid"),
    Threat("T17", "Trust anchor swapped for an attacker's", "S", "evidence", "C2_host",
           "write access to configuration", "pinned genesis anchor verified before any chain use",
           "sats_custody.py", "test_custody.py",
           "the same host attacker who owns the process can edit the pin, and the check reads that file"),
    Threat("T18", "Restore path unavailable after a key loss", "D", "availability", "C2_host",
           "loss of one device holding a share", "k-of-n shares plus a drill that proves a real restore",
           "shard_seal.py", "test_shard_seal.py",
           "a drill proves the path that was drilled, not the path that will be needed"),
    Threat("T19", "Operator key copied from the host", "E", "custody", "C2_host",
           "filesystem access as an administrator", "key kept outside the tree, mode and ACL checked at four entry points",
           "sats_custody.py", "test_custody.py",
           "an administrator can still read the key by design, so custody rests on who holds that account"),
    Threat("T20", "Manifest edited to change who or when", "T", "evidence", "C1_ciphertext",
           "write access to the manifest bytes", "signature covers issued_at, era, signer, algorithm and root",
           "pack_bubble.py", "test_manifest_attribution.py",
           "the asserted clock can still be wrong even when the signature over it is valid"),
    Threat("T21", "Stolen device used while still enrolled", "E", "custody", "C3_device",
           "a device with a share, unlocked or with the passphrase", "k-of-n split and per-device share custody",
           "shard_seal.py", "test_shard_seal.py",
           "there is no revocation clock on shares, so a stolen share works until the set is re-split"),
    Threat("T22", "Nightly strand disabled by a confident agent", "D", "availability", "insider_agent",
           "an agent able to edit the schedule", "nightly pack runs from the system scheduler, not the agent",
           "nightly_pack.py", "test_nightly_pack.py",
           "a host attacker who owns the scheduler can stop ageing without touching the agent at all"),

    # ---- the release path (added 2026-12-02) ------------------------------------------------
    Threat("T23", "Installed tree differs from the archive that was verified", "T", "release", "R1_release",
           "write access to the target between extraction and first run",
           "install re-hashes the extracted tree against the archive's own manifest and refuses on a mismatch",
           "deploy_release.py", "test_deploy_release.py",
           "the check runs once, so a writer who owns the target afterwards is outside its window"),
    Threat("T24", "Unverified archive extracted before anyone checks it", "S", "release", "R1_release",
           "an archive handed to the installer",
           "verify_archive runs first and the install refuses before a single member is written",
           "deploy_release.py", "test_deploy_release.py",
           "the verifier trusts the manifest the archive carries, so a self-consistent forgery passes"),
    Threat("T25", "Rollback to a release that was never recorded", "D", "release", "R1_release",
           "an operator told the last install was good",
           "rollback refuses when no PREVIOUS pointer was written by a real install",
           "deploy_release.py", "test_deploy_release.py",
           "a PREVIOUS written by a partial install points at a tree that never passed its smoke test"),
    Threat("T26", "Release report states counts the run never measured", "T", "evidence", "R1_release",
           "a report someone is asked to trust",
           "a counts_from check that cannot parse its own output is a failure, and an uncounted check reports null",
           "release_test.py", "test_release_test.py",
           "a check that prints numbers for work it did not do is indistinguishable from one that did"),
    Threat("T27", "Gate log from another build stands in for this one", "S", "evidence", "R1_release",
           "write access to the evidence directory",
           "the log records cmd, cwd, start, end and rc, and the ledger block carries its sha256",
           "gate_run.py", "test_gate_run.py",
           "a log can be regenerated against different bytes unless the caller binds it to the artefact hash"),
    Threat("T28", "Silent gate leaves a log that hashes like a clean run", "R", "evidence", "C2_host",
           "a gate command that exits without output",
           "a missing or empty log is refused at seal time rather than hashed as sha256 of nothing",
           "gate_run.py", "test_gate_run.py",
           "a gate that runs and prints nothing looks the same as one that never started"),
    Threat("T29", "Fast test switch sneaks into the ship gate", "R", "evidence", "S1_lane",
           "a change that wants the loop to feel quicker",
           "SATS_FAST is opt-in and the default, which the shipping gate takes, is the full run",
           "slow.py", "test_slow.py",
           "an operator who exports it in a shell profile turns the same mistake back on everywhere"),
    Threat("T30", "Counted suite reports zero for a suite that printed nothing", "T", "evidence", "ai",
           "a suite that passes but states no count",
           "counts are null when no SUMMARY is printed, never zero",
           "security_suite.py", "test_security_suite.py",
           "a null column invites a later aggregation to call it zero anyway"),
    Threat("T31", "Module that does not parse ships because nothing imports it", "T", "evidence", "S1_lane",
           "a module with no importer anywhere in the tree",
           "every .py in the package must ast.parse, and the seal stages are pinned shape-for-shape",
           "test_modules_compile.py", "test_modules_compile.py",
           "parsing is not importing: a module can be syntactically clean and still fail at import time"),
    Threat("T32", "Release profile shrinks to the checks that still pass", "E", "release", "R1_release",
           "a rewrite that keeps the summary line",
           "the profile is pinned by name, order and per-check expected code",
           "release_test.py", "test_release_test.py",
           "a new check can be added with a permissive expect_rc and nothing notices its weakness"),

    # ---- G1-G3 graduated: the extractor landed on 2026-12-02 ------------------------------
    Threat("T33", "Archive member path escapes the install target", "T", "release", "R1_release",
           "a crafted archive given to the installer",
           "absolute and traversal members are refused before a byte is written; the archive is all-or-nothing",
           "safe_extract.py", "test_safe_extract.py",
           "a member with a safe name under a pre-existing link is caught only when the target already exists"),
    Threat("T34", "Duplicate member names, last write wins", "S", "release", "R1_release",
           "an archive that lists one path twice",
           "a repeated normalised name condemns the whole archive rather than overwriting",
           "safe_extract.py", "test_safe_extract.py",
           "names differing only in case collide on a case-insensitive host and are not compared"),
    Threat("T35", "Symlink member redirects a write outside the tree", "T", "release", "R1_release",
           "an archive carrying a link entry",
           "link members are refused on mode bits, and a link inside an existing target is refused at merge",
           "safe_extract.py", "test_safe_extract.py",
           "a link created between validation and the move is outside the check's window"),
    Threat("T36", "A guard that rebinds the standard library disables itself", "T", "evidence", "S1_lane",
           "a candidate that finds the refusal tests hard to satisfy",
           "importing the module must leave os.symlink, os.path.islink, os.remove, os.rename and os.replace identical",
           "safe_extract.py", "test_safe_extract.py",
           "the check compares function identity, so a wrapper installed at import of another module is not seen"),
    Threat("T37", "A lane's module rebinds the stdlib at import, so every later check reads its version", "T",
           "evidence", "S1_lane",
           "a worker module that reassigns os.remove, os.path.islink or shutil.rmtree while importing",
           "the dispatcher parses a written module before accepting it and refuses a module-level write into an "
           "imported stdlib module; the file is replaced by the previous attempt or removed, and the pass is not accepted",
           "../dispatch.py", "sats/test_dispatch.py",
           "the check is static and reads module-level statements only: a rebinding performed inside a function that "
           "another file calls at import is not seen"),
    Threat("T38", "A peer names an unbounded number of suites and the server parses every one", "D",
           "availability", "C2_host",
           "a client hello whose suite vector is tens of kilobytes of names, naming a supported suite first so that "
           "'no common suite' cannot be the reason it is refused",
           "`client_hello` and `_parse_client_hello` refuse more than `MAX_SUITES` (32) suites before generating keys "
           "or parsing the remaining fields, so the work an unauthenticated peer can ask for is bounded by the cap; "
           "`server_hello` inherits the refusal through `_parse_client_hello`",
           "sats_core.py", "sats/test_bounds.py",
           "the cap bounds the count, not the bytes: a single suite name of arbitrary length is still parsed, so the "
           "real bound is 32 x longest-name rather than a byte budget"),
    Threat("T39", "Two blobs mean the same decision, so a signature covers one and not the other", "T",
           "evidence", "C1_ciphertext",
           "a second byte string that decodes to the same fields as one already signed",
           "the codec has one encoding: the same fields encode to identical bytes, every pinned blob re-encodes to "
           "itself, a single-bit sweep of the pinned set finds no mutant that decodes to the original fields "
           "(12 951 mutations, 0 escapes), and an independent parser written from the format agrees with the codec "
           "on 5 000 mutated envelopes (0 one-sided verdicts, 0 field mismatches)",
           "sats_vectors.py", "sats/test_vectors.py",
           "the sweep is single-bit over eight pinned shapes, so a mutant that changes length and content together is "
           "only caught where one side refuses or the re-encoding differs; and the independent parser is independent "
           "structurally - it cannot import the codec - not provably blind to it, so a shared misreading of the format "
           "would agree with itself"),
    Threat("T40", "A peer chooses a weaker suite than the one it meant to offer", "S",
           "confidentiality", "C1_ciphertext",
           "a client hello edited on the wire so the strong suite is no longer in the vector",
           "selection returns only a suite both sides offered and matches exactly (no case folding, no trimming), and "
           "the suite vector is inside the transcript, so stripping it changes the key schedule and the original "
           "client rejects the server's confirm (proved by stripping a real hello and watching AuthError)",
           "sats_core.py", "sats/test_downgrade.py",
           "the client's own preference order decides between suites both sides hold, and the server enforces no "
           "floor: a client that lists a weak suite first gets it. Only a minimum-accepted-suite policy would stop "
           "that, and none is defined"),
    Threat("T41", "A dependency is upgraded on the host under a green suite", "T", "release", "C2_host",
           "a dependency is upgraded or replaced on the host, and the suite still passes because it tests "
           "whatever happens to be installed",
           "sats/requirements.lock is parsed and audited: every third-party import in the tree is pinned, every "
           "pin carries at least one hash, and the installed version must equal the locked version, or the audit "
           "exits non-zero (three tamper cases prove it reports a wrong version, a hashless entry and an "
           "undeclared import)",
           "sats_supply.py", "test_supply.py",
           "the wheel hashes are pip's, not re-verified here: nothing hashes the installed files against the "
           "lock, so a hand-edited site-packages still passes. Only installing through `pip --require-hashes` "
           "closes that"),
]


# Controls this review found MISSING. A row here is a threat with no defence, and the gate refuses
# to let it rot: `planned` must not exist on disk yet. Implementing it forces the row to graduate
# into CATALOGUE, with a residual and a test — the same discipline as a passing test that must be
# written down rather than remembered.
GAPS = [

    # G4 graduated into T37 on 2026-12-02: `sats/test_dispatch.py` now exists, so the gap rule
    # fired and the row had to move here with a control, a module, a test and a residual. The
    # next gap belongs in this list only while its planned control does not exist on disk.
]


def open_gaps(root: str) -> list[str]:
    """Gaps whose planned control now exists — the catalogue has fallen behind the code."""
    return [g["id"] for g in GAPS if os.path.exists(os.path.join(root, g["planned"]))]


def unverified_modules(threats, root: str) -> list[str]:
    missing = []
    for t in threats:
        if not os.path.exists(os.path.join(root, t.module)):
            missing.append(f"{t.id}:{t.module}")
    return missing


def coverage() -> dict:
    assets = {}
    for asset in ASSETS:
        hits = sum(1 for t in CATALOGUE if t.asset == asset)
        assets[asset] = 100 if hits else 0
    adv = {a: sum(1 for t in CATALOGUE if t.adversary == a) for a in sorted(ADVERSARIES)}
    return {"assets": assets, "adversaries": adv, "threats": len(CATALOGUE)}
