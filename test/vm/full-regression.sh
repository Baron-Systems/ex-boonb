#!/usr/bin/env bash
# Full VM regression (milestones only): every VM suite in order, each from a clean snapshot of the VMs it uses.
# Builds once; records the tested bundle's sha256 so the delivery can prove "tested = shipped".
# Usage: test/vm/full-regression.sh [suite…]   (default: all)   Logs: test/vm/regression-<UTC>/
set -uo pipefail
cd "$(dirname "$0")/../.."
VMS=test/vm/baron-vms.sh
ALL=(vm vm4a vm4b vm4c vm4d0 vm4d vm4e vm5 vm6 vm7 vm8 vm9 vm10)
SUITES=("${@:-${ALL[@]}}")
OUT="test/vm/regression-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
source ~/.nvm/nvm.sh >/dev/null && nvm use 22 >/dev/null
npm run build >"$OUT/build.log" 2>&1 && npm run compile-tests >>"$OUT/build.log" 2>&1 || { echo "build failed (see $OUT/build.log)"; exit 1; }
sha256sum dist/extension.js | tee "$OUT/tested-bundle.sha256"
vms_for() {
  case "$1" in
    vm) echo baron-test-docker baron-test-clean ;;
    vm4a) echo baron-test-clean ;;
    vm4b|vm4c) echo baron-test-docker ;;
    vm4d0) echo baron-test-docker; virsh -c qemu:///system dominfo baron-test-2204 >/dev/null 2>&1 && echo baron-test-2204 ;;
    vm9) echo baron-test-build baron-test-clean ;;
    vm10) echo baron-test-build baron-test-docker ;;
    *) echo baron-test-build ;;
  esac
}
only_for() { case "$1" in vm) echo 'vm.' ;; vm4d) echo 'vm4d.' ;; *) echo "$1" ;; esac; }
rc_all=0
for s in "${SUITES[@]}"; do
  start=$(date +%s)
  for vm in $(vms_for "$s"); do $VMS reset "$vm" >>"$OUT/$s.log" 2>&1; done
  env $($VMS env | xargs) BARON_VM_TESTS=1 BARON_TEST_ONLY="$(only_for "$s")" node out/test/integration/runTests.js >>"$OUT/$s.log" 2>&1
  rc=$?
  [ $rc -ne 0 ] && rc_all=1
  res=$(grep -aoE '[0-9]+ passing|[0-9]+ failing|[0-9]+ pending' "$OUT/$s.log" | tr '\n' ' ')
  printf '%-6s rc=%d  %s (%d min)\n' "$s" "$rc" "$res" $(( ($(date +%s) - start) / 60 )) | tee -a "$OUT/summary.txt"
  cp test/vm/last-run-notes*.txt "$OUT/" 2>/dev/null || true
done
sha256sum -c "$OUT/tested-bundle.sha256" >/dev/null && echo "bundle unchanged during the run" | tee -a "$OUT/summary.txt"
exit $rc_all
