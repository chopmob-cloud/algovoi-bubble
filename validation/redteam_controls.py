"""Mutation controls: prove each blocked attack has teeth.

Each control takes the delivered function's own source, removes exactly one guard,
re-executes it into the module, and re-runs the attack. If the attack then LANDS,
the guard was doing real work. If it still fails, the 'blocked' result was vacuous.
"""
import inspect
import json
import os
import struct
import sys
import tempfile
import textwrap

if len(sys.argv) < 2:
    sys.exit("usage: redteam_controls.py TREE [OUT.json]   (TREE is the repository root)")
TREE = sys.argv[1]
sys.path.insert(0, os.path.join(TREE, "sats"))
import bubble_life as L
import epoch_store as E

SEED = bytes(range(32))
HAB = b"host:device-a/tenant:lab"
HAB2 = b"host:device-a/tenant:other"
PT = b"control plaintext"
OUT = []


def mutate(module, func, drop_lines, new_name=None):
    src = textwrap.dedent(inspect.getsource(func))
    for line in drop_lines:
        assert line in src, f"guard line not found: {line!r}"
        src = src.replace(line, "")
    ns = {}
    exec(compile(src, f"<mutated {func.__name__}>", "exec"), module.__dict__, ns)
    setattr(module, new_name or func.__name__, ns[func.__name__])


def record(name, landed, detail):
    OUT.append({"control": name, "attack_lands_without_guard": landed, "detail": detail})
    print(f"  {'TEETH PROVEN' if landed else 'VACUOUS   '} {name}: {detail}")


# C1 -- habitat binding removed from the AAD
orig_aad = L._make_aad
mutate(L, L._make_aad, ['    return epoch_bytes + length_bytes + habitat\n'],)
L._make_aad = lambda epoch, habitat: struct.pack(">Q", epoch)
k = L.key_at(SEED, 3)
blob = L.seal(k, PT, epoch=3, habitat=HAB)
try:
    got = L.open_(k, blob, epoch=3, habitat=HAB2)
    record("habitat swap with habitat dropped from AAD", got == PT, f"opened under a different habitat: {got!r}")
except Exception as e:
    record("habitat swap with habitat dropped from AAD", False, f"{type(e).__name__}: {e}")
L._make_aad = orig_aad

# C2 -- epoch binding removed from the AAD
mutate(L, L._make_aad, ['    return epoch_bytes + length_bytes + habitat\n'])
L._make_aad = lambda epoch, habitat: struct.pack(">I", len(habitat)) + habitat
blob = L.seal(k, PT, epoch=3, habitat=HAB)
try:
    got = L.open_(k, blob, epoch=2, habitat=HAB)
    record("era swap with epoch dropped from AAD", got == PT, f"era-3 blob opened as era 2: {got!r}")
except Exception as e:
    record("era swap with epoch dropped from AAD", False, f"{type(e).__name__}: {e}")
L._make_aad = orig_aad

# C3 -- destroyed-era guard removed from EpochStore.put
with tempfile.TemporaryDirectory() as td:
    vault = os.urandom(32)
    st = E.EpochStore(td, window=2)
    st.put(3, k, vault_key=vault)
    st.prune(10, vault_key=vault)
    try:
        st.put(3, k, vault_key=vault)
        print("  BASELINE UNEXPECTED: put succeeded with the guard present")
    except E.StoreError as e:
        print(f"  baseline: guard present refuses resurrection ({e})")
    mutate(E, E.EpochStore.put,
           ['    if era in self._destroyed:\n',
            '        raise StoreError("cannot resurrect a destroyed era")\n'])
    E.EpochStore.put = E.put  # install the mutated method on the class
    try:
        st.put(3, k, vault_key=vault)
        reappeared = os.path.exists(st._era_path(3))
        try:
            back = st.get(3, vault_key=vault)
            readback = f"read back: {back == k}"
        except E.StoreError as e:
            readback = f"get still refuses ({e}) -- the destroyed set is a second guard"
        record("resurrect destroyed era with put guard removed", reappeared,
               f"era file written again: {reappeared}; {readback}")
    except Exception as e:
        record("resurrect destroyed era with put guard removed", False, f"{type(e).__name__}: {e}")

# C4 -- the u64 upper bound. This must REMOVE the clause from the delivered guard and
# re-attack; merely calling accept(2**64) on the delivered code is a reproduction, not a
# mutation control, and it flips from "teeth" to "vacuous" when the fix lands without
# ever having tested the guard. The clause lives inside a line, so mutate() (which drops
# whole lines) does not apply here.
import sats_core as C
orig_accept = C.ReplayWindow.accept
src = textwrap.dedent(inspect.getsource(C.ReplayWindow.accept))
CLAUSE = " or seq > 0xFFFFFFFFFFFFFFFF"
if CLAUSE not in src:
    print("  ANCHOR-MISSING C4 -- control void, re-anchor against the delivered guard")
    record("sequence 2**64 with the u64 bound removed", False,
           "ANCHOR-MISSING: the guard clause was not found, so nothing was removed")
else:
    ns = {}
    exec(compile(src.replace(CLAUSE, "", 1), "<mutated accept>", "exec"), C.__dict__, ns)
    C.ReplayWindow.accept = ns["accept"]  # rebind on the CLASS, not the module attribute
    try:
        w = C.ReplayWindow()
        accepted = w.accept(2**64)
        try:
            struct.pack(">Q", 2**64)
            wire = "encodable"
        except struct.error as e:
            wire = f"NOT encodable: {e}"
        record("sequence 2**64 with the u64 bound removed", accepted,
               f"window accepted={accepted}; u64 packing: {wire}")
    finally:
        C.ReplayWindow.accept = orig_accept
    restored_refuses = not C.ReplayWindow().accept(2**64)
    print(f"  restored guard refuses 2**64 again: {restored_refuses}")
    if not restored_refuses:
        record("restored u64 bound refuses again", False, "restore did not take effect")

with open(sys.argv[2] if len(sys.argv) > 2 else "redteam-controls.json", "w", encoding="utf-8") as fh:
    json.dump(OUT, fh, indent=1)
print(f"controls written: {len(OUT)}")
