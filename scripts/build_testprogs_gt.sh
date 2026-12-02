#!/usr/bin/env bash
# Build the test programs through the ground-truth wrapper and resolve the ground truth.
# Run inside the Docker image:  docker/run.sh scripts/build_testprogs_gt.sh
#
# Output per config in build/testprogs_gt/<compiler>_O<n>/:
#   <prog>          unstripped ELF with ground-truth markers in .symtab
#   <prog>.o.gt.s   annotated assembly (for inspection)
#   <prog>.gt.json  resolved ground truth
# Also compares the .text bytes with the plain build in build/testprogs/ (markers must not change code).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/testprogs"
OUT="$ROOT/build/testprogs_gt"
PLAIN="$ROOT/build/testprogs"
COMMON_FLAGS="-g -fstack-protector-strong"
export GT_KEEP_ASM=1 GT_LOG="$OUT/gt.log"

cd "$ROOT" && uv sync -q
mkdir -p "$OUT" && : > "$GT_LOG"

text_hash() { objcopy -O binary --only-section=.text "$1" /dev/stdout | sha1sum | cut -c1-12; }

for compiler in gcc clang; do
  for opt in 0 1 2 3; do
    dir="$OUT/${compiler}_O${opt}"
    mkdir -p "$dir"
    for src in "$SRC"/*.c "$SRC"/*.cpp; do
      name="$(basename "${src%.*}")"
      if [[ "$src" == *.cpp ]]; then
        real=$([ "$compiler" = gcc ] && echo g++ || echo clang++); wrapper="$ROOT/bin/gt-c++"
        export GT_REAL_CXX="$real"
      else
        real="$compiler"; wrapper="$ROOT/bin/gt-cc"
        export GT_REAL_CC="$real"
      fi
      flags="-O${opt} ${COMMON_FLAGS}"
      "$wrapper" $flags -c "$src" -o "$dir/$name.o"
      "$real" $flags "$dir/$name.o" -o "$dir/$name"
      uv run -q python -m recfg.gt.resolve "$dir/$name" -o "$dir/$name.gt.json"
      a=$(text_hash "$dir/$name"); b=$(text_hash "$PLAIN/${compiler}_O${opt}/$name")
      [ "$a" = "$b" ] && same=same || same=DIFFERENT
      echo "${compiler}_O${opt} $name text=$same"
    done
  done
done
