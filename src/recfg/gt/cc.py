#!/usr/bin/env python3
"""
Ground-truth compiler wrapper (`gt-cc` / `gt-c++`):  cc.py <real-compiler> <args...>

A compile-only invocation of one C/C++ source is turned into: compile to assembly with the same
flags, annotate (annotate.py), assemble with `-Wa,-L`. Everything else is passed through unchanged.

Environment:
  GT_KEEP_ASM=1   keep the annotated assembly as `<object>.gt.s`
  GT_LOG=<file>   append one statistics line per annotated translation unit
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from annotate import annotate

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".C"}
PASSTHROUGH_FLAGS = {"-E", "-S", "-M", "-MM", "-fsyntax-only", "-emit-llvm", "--version", "-v", "-###"}
FLAGS_WITH_ARG = {"-o", "-x", "-I", "-D", "-U", "-include", "-imacros", "-isystem", "-iquote", "-MF", "-MT", "-MQ",
                  "-idirafter", "-L", "-l", "-Xlinker", "-Xassembler", "-Xpreprocessor", "-target", "--target"}


def _parse(args: list[str]) -> tuple[list[str], str | None]:
    sources, out, i = [], None, 0
    while i < len(args):
        a = args[i]
        if a in FLAGS_WITH_ARG:
            if a == "-o" and i + 1 < len(args):
                out = args[i + 1]
            i += 2
            continue
        if not a.startswith("-") and Path(a).suffix in SOURCE_SUFFIXES:
            sources.append(a)
        i += 1
    return sources, out


def _opt_level(args: list[str]) -> str:
    level = "0"
    for a in args:
        if a.startswith("-O"):
            level = a[2:] or "1"
    return level


def _run(cmd: list[str]) -> int:
    return subprocess.run(cmd, check=False).returncode


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: cc.py <real-compiler> <args...>", file=sys.stderr)
        return 2
    real, args = argv[1], argv[2:]
    sources, out = _parse(args)
    if "-c" not in args or len(sources) != 1 or PASSTHROUGH_FLAGS & set(args) or any(a.startswith("-x") for a in args):
        return _run([real, *args])

    src = sources[0]
    obj = out or Path(src).with_suffix(".o").name
    tu = hashlib.sha1(f"{os.path.abspath(src)}|{os.path.abspath(obj)}".encode()).hexdigest()[:8]

    with tempfile.TemporaryDirectory(prefix="gtcc-") as tmp:
        raw_s, gt_s = Path(tmp) / "raw.s", Path(tmp) / "gt.s"

        s_args = ["-S" if a == "-c" else a for a in args]
        if out:
            s_args[s_args.index("-o") + 1] = str(raw_s)
        else:
            s_args += ["-o", str(raw_s)]
        if {"-MD", "-MMD"} & set(args):  # dependency file must name and sit next to the real object
            if "-MF" not in args:
                s_args += ["-MF", str(Path(obj).with_suffix(".d"))]
            if "-MT" not in args and "-MQ" not in args:
                s_args += ["-MT", obj]
        if rc := _run([real, *s_args]):
            return rc

        annotated, report = annotate(raw_s.read_text(errors="surrogateescape"), tu)
        gt_s.write_text(annotated, errors="surrogateescape")
        if os.environ.get("GT_KEEP_ASM"):
            Path(f"{obj}.gt.s").write_text(annotated, errors="surrogateescape")
        if log := os.environ.get("GT_LOG"):
            with open(log, "a") as fh:
                fh.write(f"{tu}\t{os.path.abspath(src)}\ttables={len(report.tables)}\tij={len(report.indirect_jumps)}"
                         f"\ttc={len(report.tail_calls)}\twarnings={'; '.join(report.warnings)}\n")
        for w in report.warnings:
            print(f"gt-cc: {src}: {w}", file=sys.stderr)

        # No -g here: the debug info is already in the assembly.
        asm_flags = [a for a in args if a.startswith(("-m", "--target", "-target"))]
        if "clang" in Path(real).name and _opt_level(args) == "0":
            asm_flags.append("-mrelax-all")  # what Clang uses implicitly when compiling directly at -O0
        return _run([real, *asm_flags, "-c", "-Wa,-L", str(gt_s), "-o", obj])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
