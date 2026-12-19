#!/bin/sh
# AlgoVoi Bubble clean-room gate.
#
# Runs the full proof on a repository clone, or inside the Dockerfile image:
#   sh scripts/reproduce.sh
#
# Every stage prints its own rc line; GATE_EXIT is 0 only if every stage passed.
cd "$(dirname "$0")/.." || exit 9
export PYTHONPATH=src
export PYTHONDONTWRITEBYTECODE=1
PY="${PYTHON:-python3}"

FAIL=0
note() {
  rc=$1
  name=$2
  echo "$name rc=$rc"
  if [ "$rc" -ne 0 ]; then
    FAIL=$((FAIL + 1))
  fi
}

echo "=== 0. tree identity ==="
if [ -d .git ]; then
  echo "commit: $(git rev-parse HEAD)"
  echo "tree: $(git rev-parse HEAD^{tree})"
else
  echo "commit: (no git metadata in this tree)"
fi
sha256sum src/bubble_version.py src/bubble_hsm_pkcs11.py
grep -n "__version__" src/bubble_version.py

echo "=== 1. compileall ==="
$PY -m compileall -q src > /tmp/bubble-compileall.out 2>&1
note $? compileall
tail -2 /tmp/bubble-compileall.out

echo "=== 2. pytest (tests + test_sats.py) ==="
$PY -m pytest tests/ test_sats.py -q > /tmp/bubble-pytest.out 2>&1
note $? pytest
tail -2 /tmp/bubble-pytest.out

echo "=== 3. unittest discover ==="
$PY -m unittest discover -s tests > /tmp/bubble-unittest.out 2>&1
note $? unittest
tail -3 /tmp/bubble-unittest.out

echo "=== 4. demo (module) ==="
$PY src/bubble_demo.py > /tmp/bubble-demo.out 2>&1
note $? demo
grep -E "RESULT|FAIL" /tmp/bubble-demo.out | tail -2

echo "=== 5. conformance ==="
$PY src/bubble_conform.py --corpus vectors/bubble_vectors_v3.json > /tmp/bubble-conform.out 2>&1
note $? conform
grep -E "matched|overall" /tmp/bubble-conform.out | tail -3

echo "=== 6. KAT ==="
$PY src/bubble_kat.py > /tmp/bubble-kat.out 2>&1
note $? kat
grep -E "\[PASS\]|\[FAIL\]" /tmp/bubble-kat.out | tail -8

echo "=== 7. mutation_harness (module mutants) ==="
$PY mutation_harness.py > /tmp/bubble-harness.out 2>&1
note $? harness
tail -3 /tmp/bubble-harness.out

echo "=== 8. private-core battery ==="
$PY tools/private_core_mutation_check.py > /tmp/bubble-private.out 2>&1
note $? private
tail -2 /tmp/bubble-private.out

echo "=== 9. pki battery ==="
$PY tools/pki_mutation_check.py > /tmp/bubble-pki.out 2>&1
note $? pki
tail -2 /tmp/bubble-pki.out

echo "=== 10. crl battery ==="
$PY tools/crl_mutation_check.py > /tmp/bubble-crl.out 2>&1
note $? crl
tail -2 /tmp/bubble-crl.out

echo "=== 11. crl_fetch battery ==="
$PY tools/crl_fetch_mutation_check.py > /tmp/bubble-crlfetch.out 2>&1
note $? crl_fetch
tail -2 /tmp/bubble-crlfetch.out

echo "=== 12. root_custody battery ==="
$PY tools/root_custody_mutation_check.py > /tmp/bubble-rootcustody.out 2>&1
note $? root_custody
tail -2 /tmp/bubble-rootcustody.out

echo "=== 13. authority battery ==="
$PY tools/authority_mutation_check.py > /tmp/bubble-authority.out 2>&1
note $? authority
tail -2 /tmp/bubble-authority.out

echo "=== 13b. custody battery ==="
$PY tools/custody_mutation_check.py > /tmp/bubble-custody.out 2>&1
note $? custody
tail -2 /tmp/bubble-custody.out

echo "=== 13c. era_custody battery ==="
$PY tools/era_custody_mutation_check.py > /tmp/bubble-era-custody.out 2>&1
note $? era_custody
tail -2 /tmp/bubble-era-custody.out

echo "=== 13d. era_quorum battery ==="
$PY tools/era_quorum_mutation_check.py > /tmp/bubble-era-quorum.out 2>&1
note $? era_quorum
tail -2 /tmp/bubble-era-quorum.out

echo "=== 13e. era_share_vault battery ==="
$PY tools/era_share_vault_mutation_check.py > /tmp/bubble-era-vault.out 2>&1
note $? era_share_vault
tail -2 /tmp/bubble-era-vault.out

echo "=== 13f. era_action_policy battery ==="
$PY tools/era_action_policy_mutation_check.py > /tmp/bubble-era-action.out 2>&1
note $? era_action_policy
tail -2 /tmp/bubble-era-action.out

echo "=== 14. kem_binding battery ==="
$PY conformance/kem_mutation_check.py > /tmp/bubble-kem.out 2>&1
note $? kem
tail -2 /tmp/bubble-kem.out

echo "=== 15. merge_gate battery ==="
$PY tools/merge_gate_mutation_check.py > /tmp/bubble-mergegate.out 2>&1
note $? merge_gate
tail -2 /tmp/bubble-mergegate.out

echo "=== 16. red-team battery ==="
$PY tools/pki_redteam_battery.py > /tmp/bubble-redteam.out 2>&1
note $? redteam
tail -2 /tmp/bubble-redteam.out

echo "=== 17. fault injection ==="
$PY tools/pki_sidechannel_fault_check.py > /tmp/bubble-fault.out 2>&1
note $? fault
grep -E "FAULT_SUMMARY|fault gate" /tmp/bubble-fault.out | tail -2

echo "=== 18. generated documents ==="
sha256sum docs/CHAIN-COVERAGE.md docs/primitive-surface-and-interoperability.md docs/CHAIN-CATALOGUE.md > /tmp/bubble-gen-before.txt 2>/dev/null
$PY tools/gen_chain_catalogue.py > /tmp/bubble-gencat.out 2>&1
note $? gen_catalogue
$PY tools/gen_chain_table.py > /tmp/bubble-gentable.out 2>&1
note $? gen_table
sha256sum docs/CHAIN-COVERAGE.md docs/primitive-surface-and-interoperability.md docs/CHAIN-CATALOGUE.md > /tmp/bubble-gen-after.txt 2>/dev/null
if diff -q /tmp/bubble-gen-before.txt /tmp/bubble-gen-after.txt > /dev/null 2>&1; then
  echo "generated docs: unchanged"
else
  echo "generated docs: CHANGED"
  diff /tmp/bubble-gen-before.txt /tmp/bubble-gen-after.txt
  note 1 generated_docs
fi

echo "=== 19. wheel build (SOURCE_DATE_EPOCH) ==="
EPOCH="${SOURCE_DATE_EPOCH:-}"
if [ -z "$EPOCH" ] && [ -d .git ]; then
  EPOCH="$(git log -1 --format=%ct)"
fi
if [ -z "$EPOCH" ]; then
  echo "SOURCE_DATE_EPOCH is unset and this tree has no git metadata"
  echo "GATE_EXIT=1"
  exit 1
fi
export SOURCE_DATE_EPOCH="$EPOCH"
echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
rm -rf build dist src/algovoi_bubble.egg-info
$PY -m build --wheel > /tmp/bubble-build.out 2>&1
note $? build
tail -2 /tmp/bubble-build.out

echo "=== 20. wheel install, import, demo, verify ==="
env -u PYTHONPATH $PY -m pip install --quiet --force-reinstall dist/*.whl > /tmp/bubble-wheelinstall.out 2>&1
note $? wheel_install
(
  cd /tmp || exit 1
  env -u PYTHONPATH $PY -c "import bubble_custody, bubble_hsm, bubble_hsm_kms, bubble_hsm_pkcs11, bubble_demo, era_verify, era_custody, era_quorum, era_share_vault, era_custody_topology, era_action_policy, era_pending_intent; from bubble_version import __version__; print('installed version', __version__)" > /tmp/bubble-wheelimport.out 2>&1
)
note $? wheel_import
cat /tmp/bubble-wheelimport.out
(
  cd /tmp || exit 1
  env -u PYTHONPATH $PY -c "import bubble_demo, sys; sys.exit(bubble_demo.main())" > /tmp/bubble-wheeldemo.out 2>&1
)
note $? wheel_demo
grep -E "RESULT" /tmp/bubble-wheeldemo.out | tail -1
(
  cd /tmp || exit 1
  env -u PYTHONPATH bubble-verify --json > /tmp/bubble-wheelverify.out 2>&1
)
note $? wheel_verify
grep -E '"ok": true' /tmp/bubble-wheelverify.out | tail -1

echo "=== 21. wheel sha and file count ==="
WHEEL_SHA="$(sha256sum dist/*.whl | cut -d' ' -f1)"
echo "WHEEL_FILE=$(basename dist/*.whl)"
echo "WHEEL_BYTES=$(stat -c %s dist/*.whl)"
echo "WHEEL_SHA256=$WHEEL_SHA"
$PY -c "import zipfile,glob; z=zipfile.ZipFile(glob.glob('dist/*.whl')[0]); print('py_files:', len([n for n in z.namelist() if n.endswith('.py')]))"
if [ -n "${EXPECTED_WHEEL_SHA256:-}" ]; then
  if [ "$WHEEL_SHA" = "$EXPECTED_WHEEL_SHA256" ]; then
    echo "wheel sha matches EXPECTED_WHEEL_SHA256"
  else
    echo "WHEEL SHA MISMATCH: expected $EXPECTED_WHEEL_SHA256"
    note 1 wheel_sha
  fi
fi

echo "=== GATE SCRIPT DONE ==="
if [ "$FAIL" -eq 0 ]; then
  echo "GATE_EXIT=0"
  exit 0
fi
echo "FAILED_STAGES=$FAIL"
echo "GATE_EXIT=1"
exit 1
