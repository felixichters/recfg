#!/usr/bin/env bash
# Build every test program for {gcc, clang} x {O0..O3} (run inside the recfg Docker image:
#   docker/run.sh scripts/build_testprogs.sh
#
# Output per config in build/testprogs/<compiler>_O<n>/:
#   <prog>           unstripped ELF (symbols + DWARF)
#   <prog>.stripped  stripped ELF (model / Ghidra / angr input)
#   <prog>.s         compiler assembly (what the ground-truth wrapper will parse)
#   <prog>.dis       objdump disassembly (Intel syntax) for manual inspection
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/testprogs"
OUT="$ROOT/build/testprogs"
COMMON_FLAGS="-g -fstack-protector-strong"

mkdir -p "$OUT"
cp /etc/recfg-toolchain.txt "$OUT/TOOLCHAIN.txt" 2>/dev/null || true

for compiler in gcc clang; do
  for opt in 0 1 2 3; do
    dir="$OUT/${compiler}_O${opt}"
    mkdir -p "$dir"
    for src in "$SRC"/*.c "$SRC"/*.cpp; do
      name="$(basename "${src%.*}")"
      if [[ "$src" == *.cpp ]]; then
        cc=$([ "$compiler" = gcc ] && echo g++ || echo clang++)
      else
        cc="$compiler"
      fi
      flags="-O${opt} ${COMMON_FLAGS}"
      "$cc" $flags -S -o "$dir/$name.s" "$src"
      "$cc" $flags -o "$dir/$name" "$src"
      strip -o "$dir/$name.stripped" "$dir/$name"
      objdump -d -M intel --no-show-raw-insn "$dir/$name" > "$dir/$name.dis"
    done
    echo "built ${compiler}_O${opt}"
  done
done
