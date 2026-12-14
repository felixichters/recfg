"""
Print the ground-truth CFG of one function as blocks with instructions and outgoing edges.

    python -m recfg.gt.show <binary> <function>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from recfg.gt.resolve import GroundTruth


def show(gt: GroundTruth, name: str) -> str:
    f = next((f for f in gt.funcs if f.name == name), None)
    if f is None:
        raise SystemExit(f"no function {name!r}")
    if not f.covered:
        return f"{name}: masked (no ground truth)"
    blocks, unreachable, edges = gt.function_cfg(f)
    out_edges: dict[int, list[dict]] = {}
    for e in edges:
        out_edges.setdefault(e["src"], []).append(e)
    insns = gt.insns[f.entry]
    lines = [f"{name}  ranges={[(hex(s), hex(e)) for s, e in f.ranges]}  noreturn={f.entry in gt.noreturn}"]
    for start, end in blocks:
        tag = "  (unreachable)" if start in unreachable else ""
        lines.append(f"\n  block {start:#x}{tag}")
        addr = start
        while addr < end:
            ins = insns[addr]
            lines.append(f"    {addr:#x}  {ins.mnemonic} {ins.raw.op_str}")
            addr = ins.next
        for e in out_edges.get(ins.addr, []):
            dst = e["dst"]
            label = "-" if dst is None else gt.callee_name(dst) or hex(dst)
            lines.append(f"      -> {e['kind']:<18} {label}")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Print the ground-truth CFG of one function.")
    ap.add_argument("binary", type=Path)
    ap.add_argument("function")
    a = ap.parse_args(argv)
    print(show(GroundTruth(a.binary), a.function))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
