#!/usr/bin/env bash
# Cross-compile the Sieve engine, its tests and the CLI example for 64-bit Windows with MinGW-w64.
#   sudo apt install g++-mingw-w64-x86-64-posix
#   ./build_mingw.sh            -> build/engine_test.exe, build/target.exe, build/sieve_cli.exe
set -euo pipefail
cd "$(dirname "$0")"

CXX=${CXX:-x86_64-w64-mingw32-g++-posix}
OUT=${OUT:-build}
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}
mkdir -p "$OUT/obj"

FLAGS="-std=c++17 -O2 -DNDEBUG -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN -DNOMINMAX -D_WIN32_WINNT=0x0A00 -Wall -Wno-unused-function"
LINK="-static -static-libgcc -static-libstdc++ -s"

CORE="src/core/Types.cpp src/core/Process.cpp src/core/RegionMap.cpp src/core/ScanSession.cpp src/core/SmartScan.cpp
      src/core/PatternScan.cpp src/core/PointerScanner.cpp src/core/AddressExpr.cpp src/core/FreezeService.cpp
      src/core/Benchmark.cpp src/core/Guard.cpp src/core/I18n.cpp"

OBJS=""
PIDS=()
for src in $CORE; do
  obj="$OUT/obj/$(basename "$src" .cpp).o"
  OBJS+=" $obj"
  if [[ ! -f "$obj" || "$src" -nt "$obj" || -n "${FORCE:-}" ]]; then
    if (( ${#PIDS[@]} >= JOBS )); then wait "${PIDS[0]}"; PIDS=("${PIDS[@]:1}"); fi
    $CXX $FLAGS -c "$src" -o "$obj" &
    PIDS+=($!)
  fi
done
for p in ${PIDS[@]+"${PIDS[@]}"}; do wait "$p"; done

# shellcheck disable=SC2086
ar rcs "$OUT/libsieve_engine.a" $OBJS
$CXX $FLAGS tests/target.cpp -o "$OUT/target.exe" $LINK
$CXX $FLAGS tests/engine_test.cpp "$OUT/libsieve_engine.a" -o "$OUT/engine_test.exe" $LINK -lshell32 -lole32 -luuid
$CXX $FLAGS examples/sieve_cli.cpp "$OUT/libsieve_engine.a" -o "$OUT/sieve_cli.exe" $LINK -lshell32 -lole32 -luuid
echo "built $OUT/libsieve_engine.a, $OUT/engine_test.exe, $OUT/target.exe, $OUT/sieve_cli.exe"
