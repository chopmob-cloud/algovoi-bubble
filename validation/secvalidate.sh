#!/bin/sh
# Security validate: secret sweep with a planted control, then the independent attack
# pass and its mutation controls, against the same staged tree the gate ran.
# Configurable so this runs from a clone:  SRC=. sh validation/secvalidate.sh
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
PY=${PY:-python3}
# With WORK set (the gate harness), keep the staged layout: $WORK/src and $WORK/logs.
# With nothing set (a clone), default to the repository containing this script, so
# `SRC=. sh validation/secvalidate.sh` and a bare `sh validation/secvalidate.sh` both
# work without any absolute path that exists only on the gate host.
if [ -n "${WORK:-}" ]; then
  SRC=${SRC:-$WORK/src}
  LOGS=${LOGS:-$WORK/logs}
else
  SRC=${SRC:-$ROOT}
  LOGS=${LOGS:-$ROOT/validation-logs}
fi
mkdir -p "$LOGS"
fails=0

verdict() {
  rc=$1; name=$2; log=$3
  if [ "$rc" -eq 0 ]; then
    echo "PASS  $name"
  else
    echo "FAIL  $name (rc=$rc)"
    tail -12 "$log" 2>/dev/null
    fails=$((fails + 1))
  fi
}

echo "=== identity of the tree under attack ==="
sha256sum "$SRC/sats/sats_core.py" "$SRC/sats/bubble_life.py" "$SRC/sats/epoch_store.py"

echo "=== secret sweep + planted control ==="
$PY "$HERE/secret_sweep.py" "$SRC" > "$LOGS/secret-sweep.log" 2>&1
RC=$?; verdict $RC "secret sweep (planted control fired)" "$LOGS/secret-sweep.log"
cat "$LOGS/secret-sweep.log"

echo "=== independent attack pass ==="
# redteam.py always exits 0: it writes JSON and prints. Its exit status is NOT a verdict.
$PY "$HERE/redteam.py" "$SRC" "$LOGS/redteam-cleanroom.json" > "$LOGS/redteam-cleanroom.log" 2>&1
RC=$?
if [ $RC -ne 0 ]; then
  echo "FAIL  redteam.py did not run (rc=$RC)"; tail -12 "$LOGS/redteam-cleanroom.log"; fails=$((fails + 1))
fi
grep -E 'controls:|attacks:' "$LOGS/redteam-cleanroom.log"
grep -E 'LANDED|CRASH|WRONGTYPE' "$LOGS/redteam-cleanroom.log" | head -10
$PY - "$LOGS/redteam-cleanroom.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
s = d["summary"]
bad = [c for c in d["controls"] if not c["ok"]]
ok = (s["landed"] == 0 and s["wrong_type"] == 0 and not bad
      and s["attacks"] > 0 and len(d["controls"]) > 0)
print(f"SCORE attacks={s['attacks']} blocked={s['blocked']} landed={s['landed']} "
      f"wrong_type={s['wrong_type']} controls_ok={len(d['controls']) - len(bad)}/{len(d['controls'])}")
print("PASS  every attack blocked, every honest control succeeded" if ok
      else "FAIL  attack pass is not clean")
sys.exit(0 if ok else 1)
PY
RC=$?; verdict $RC "attack pass scored from its JSON" "$LOGS/redteam-cleanroom.log"

echo "=== mutation controls: does each block have teeth ==="
$PY "$HERE/redteam_controls.py" "$SRC" "$LOGS/redteam-controls-cleanroom.json" > "$LOGS/redteam-controls-cleanroom.log" 2>&1
RC=$?
if [ $RC -ne 0 ]; then
  echo "FAIL  redteam_controls.py did not run (rc=$RC)"; tail -12 "$LOGS/redteam-controls-cleanroom.log"; fails=$((fails + 1))
fi
grep -E 'TEETH|VACUOUS|controls written' "$LOGS/redteam-controls-cleanroom.log"
$PY - "$LOGS/redteam-controls-cleanroom.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))
vac = [r["control"] for r in rows if not r["attack_lands_without_guard"]]
print(f"SCORE controls={len(rows)} teeth_proven={len(rows) - len(vac)} vacuous={len(vac)}")
for v in vac:
    print("  VACUOUS:", v)
ok = len(rows) > 0 and not vac
print("PASS  every dropped guard let its attack land" if ok
      else "FAIL  at least one block is vacuous")
sys.exit(0 if ok else 1)
PY
RC=$?; verdict $RC "mutation controls scored from their JSON" "$LOGS/redteam-controls-cleanroom.log"

echo "=== RESULT ==="
echo "failed stages: $fails"
[ "$fails" -eq 0 ] && echo "SECURITY VALIDATE GREEN" || echo "SECURITY VALIDATE FAILED"
exit "$fails"
