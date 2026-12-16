#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Run apr's own abts suite (test/testall, built by build.sh with normal flags) the way upstream's
# `make check` does: every module registered in test/abts_tests.h (modules under `#if 0` there, i.e.
# testglobalmutex, are not compiled in), one module per invocation so each is counted. Each module
# asserts known answers (ABTS_STR_EQUAL/ABTS_INT_EQUAL...); it passes only if testall exits 0 AND
# prints "All tests passed.".
# Excluded by name, because they need an external server this image does not run:
#   testmemcache - needs a memcached on 127.0.0.1:11211; without one it skips 7 of 9 tests
#                  after ~14 s of connect timeouts.
#   testredis    - needs a redis server on 127.0.0.1:6379; without one it skips all 6 tests.
#   testldap     - needs an LDAP server; apr is built without LDAP here, so it registers no tests.
EXCLUDE=" testmemcache testredis testldap "
TESTDIR="$SRC/mayhem/build-test/test"
TESTALL="$TESTDIR/testall"
[ -x "$TESTALL" ] || { echo "missing $TESTALL — build.sh did not build the suite" >&2; emit_ctrf abts 0 1; exit 1; }
MODULES=$(sed -n '/^#if 0/,/^#endif/d; s/^[[:space:]]*{\(test[a-z0-9_]*\)},*[[:space:]]*$/\1/p' \
  "$SRC/test/abts_tests.h")
[ -n "$MODULES" ] || { echo "no modules parsed from test/abts_tests.h" >&2; emit_ctrf abts 0 1; exit 1; }
passed=0; failed=0; skipped=0
cd "$TESTDIR"
for m in $MODULES; do
  case "$EXCLUDE" in *" $m "*) skipped=$((skipped+1)); echo "SKIP $m (needs an external server)"; continue;; esac
  out=$("$TESTALL" "$m" 2>&1); rc=$?
  if [ $rc -eq 0 ] && printf '%s\n' "$out" | grep -q '^All tests passed\.$'; then
    passed=$((passed+1)); echo "PASS $m"
  else
    failed=$((failed+1)); echo "FAIL $m (rc=$rc)"; printf '%s\n' "$out" | tail -20
  fi
done
cd "$SRC"
emit_ctrf abts "$passed" "$failed" "$skipped"
