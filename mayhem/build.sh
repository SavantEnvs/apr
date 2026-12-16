#!/usr/bin/env bash
# mayhem/build.sh — build apr (trunk, APR 2.x) twice, out of tree:
#   mayhem/build-test : NORMAL flags and upstream's default shared+static libraries (testdso
#                       loads test/.libs/mod_test.so), builds test/testall (the oracle run by test.sh)
#   mayhem/build-fuzz : $SANITIZER_FLAGS $DEBUG_FLAGS with pool debugging (each pool
#                       allocation is its own malloc so ASan sees pool overflows); the
#                       libFuzzer harnesses in mayhem/harnesses link its static libapr-2.a.
# Re-runnable and offline: configure runs only when a build dir is not configured yet.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# configure is generated (gitignored); regenerate it after a clean tree.
[ -x configure ] || ./buildconf

# 1) Test build (normal flags).
mkdir -p mayhem/build-test
( cd mayhem/build-test
  [ -f Makefile ] || env -u CFLAGS -u LDFLAGS "$SRC/configure" \
       --with-expat=/usr CFLAGS="-O1 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
  make -j"$MAYHEM_JOBS"
  make -C test -j"$MAYHEM_JOBS" testall
  # testall reads/writes data/ relative to its cwd: give the build dir its own copy.
  rm -rf test/data && cp -r "$SRC/test/data" test/data )

# 2) Sanitized fuzz build of the library itself.
mkdir -p mayhem/build-fuzz
( cd mayhem/build-fuzz
  [ -f Makefile ] || "$SRC/configure" --disable-shared --enable-static --with-expat=/usr \
       --enable-pool-debug=yes CFLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
  make -j"$MAYHEM_JOBS" )

LIB="$SRC/mayhem/build-fuzz/.libs/libapr-2.a"
INC=(-I"$SRC/mayhem/build-fuzz/include" -I"$SRC/include" -I"$SRC/mayhem/harnesses")
LIBS=(-lexpat -lpthread -lcrypt -ldl -lm)
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$SRC/mayhem/build-fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$SRC/mayhem/build-fuzz/standalone_main.o"

for h in "$SRC"/mayhem/harnesses/fuzz_*.c; do
  n=$(basename "$h" .c)
  $CC -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${INC[@]}" "$h" \
      "$SRC/mayhem/build-fuzz/lsan_off.o" "$LIB" "${LIBS[@]}" -o "$SRC/$n"
  $CC -O1 $SANITIZER_FLAGS $DEBUG_FLAGS "${INC[@]}" "$h" "$SRC/mayhem/build-fuzz/standalone_main.o" \
      "$SRC/mayhem/build-fuzz/lsan_off.o" "$LIB" "${LIBS[@]}" -o "$SRC/$n-standalone"
done
echo "built: $(ls "$SRC"/fuzz_* | tr '\n' ' ')"
