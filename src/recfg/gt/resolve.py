"""
Build the CFG ground truth (PLAN.md §2, §3.5) of a linked, unstripped ELF that was compiled with gt-cc.

    python -m recfg.gt.resolve <binary> [-o gt.json]
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from recfg.gt.annotate import MARKER_PREFIX, logical_function
from recfg.gt.elf import Binary, disasm, rip_target
from recfg.gt.noreturn import dwarf_noreturn, is_known_noreturn

_JT = re.compile(r"^\.Lgt_([0-9a-f]+)_JT_(\d+)_(R4|A8|A4)_(\d+)$")
_IJ = re.compile(r"^\.Lgt_([0-9a-f]+)_IJ_(\d+)_T(N|\d+)$")
_TC = re.compile(r"^\.Lgt_[0-9a-f]+_TC_\d+$")
_FN = re.compile(r"^\.Lgt_[0-9a-f]+_FN_\d+$")

INTRA = {"FALLTHROUGH", "JUMP", "COND_TAKEN", "JUMP_TABLE", "CALL_RETURN"}
_STOP = {"hlt", "ud2", "ud1", "ud0", "int3"}


@dataclass
class Function:
    name: str
    ranges: list[tuple[int, int]] = field(default_factory=list)  # [start, end), entry part first
    covered: bool = False

    @property
    def entry(self) -> int:
        return self.ranges[0][0]

    def contains(self, addr: int | None) -> bool:
        return addr is not None and any(s <= addr < e for s, e in self.ranges)


@dataclass
class Insn:
    addr: int
    size: int
    mnemonic: str
    kind: str  # other | jmp | jcc | ijmp | call | icall | ret | stop
    target: int | None
    raw: object

    @property
    def next(self) -> int:
        return self.addr + self.size


def _classify(insn) -> Insn:
    target = next((op.imm for op in insn.operands if op.type == X86_OP_IMM), None)
    if insn.group(CS_GRP_RET):
        kind = "ret"
    elif insn.group(CS_GRP_CALL):
        kind = "call" if target is not None else "icall"
    elif insn.group(CS_GRP_JUMP):
        if target is None:
            kind = "ijmp"
        else:
            kind = "jmp" if insn.mnemonic.endswith("jmp") else "jcc"
    elif insn.mnemonic in _STOP:
        kind = "stop"
    else:
        kind, target = "other", None
    return Insn(insn.address, insn.size, insn.mnemonic, kind, target, insn)


def _is_padding(ins: Insn) -> bool:
    return ins.mnemonic.startswith("nop") or ins.mnemonic == "int3" or (
        ins.mnemonic == "xchg" and ins.raw.op_str == "ax, ax")


def _functions(binary: Binary) -> list[Function]:
    parts = [
        (file if sym["st_info"]["bind"] == "STB_LOCAL" else None, sym.name, sym["st_value"], sym["st_value"] + sym["st_size"])
        for file, sym in binary.symbols()
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] > 0 and sym["st_value"]
    ]
    funcs: dict[tuple[str | None, str], Function] = {}
    # Entry parts first; a cold part joins the local function of its file, else the global one.
    for file, name, start, end in sorted(parts, key=lambda p: logical_function(p[1]) != p[1]):
        base = logical_function(name)
        key = (file, base) if base == name or (file, base) in funcs else (None, base)
        funcs.setdefault(key, Function(base)).ranges.append((start, end))
    return sorted(funcs.values(), key=lambda f: f.entry)


def _table_entry(binary: Binary, table: dict, i: int) -> int:
    base = table["addr"]
    if table["fmt"] == "R4":
        return base + struct.unpack("<i", binary.read(base + 4 * i, 4))[0]
    if table["fmt"] == "A4":
        return struct.unpack("<I", binary.read(base + 4 * i, 4))[0]
    slot = base + 8 * i
    if slot in binary.relative_relocs:  # PIE: filled in by the dynamic loader
        return binary.relative_relocs[slot]
    return struct.unpack("<Q", binary.read(slot, 8))[0]


def _references(ins: Insn, addr: int) -> bool:
    return rip_target(ins.raw) == addr or any(
        op.type == X86_OP_MEM and op.mem.disp == addr for op in ins.raw.operands)


class GroundTruth:
    def __init__(self, path: Path):
        self.binary = Binary(path)
        self.warnings: list[str] = []
        self.funcs = _functions(self.binary)
        self.by_entry = {f.entry: f for f in self.funcs}
        self._read_markers()
        self.insns = {f.entry: self._disassemble(f) for f in self.funcs if f.covered}
        self.jump_tables = self._jump_tables()
        self.noreturn = self._noreturn_fixpoint()

    def _read_markers(self):
        self.tables: dict[tuple[str, str], dict] = {}
        self.ijmps: dict[int, tuple[str, str]] = {}
        self.tcalls: set[int] = set()
        fn_starts: set[int] = set()
        for _, sym in self.binary.symbols():
            if not sym.name.startswith(MARKER_PREFIX):
                continue
            addr = sym["st_value"]
            if m := _JT.match(sym.name):
                self.tables[(m.group(1), m.group(2))] = {"addr": addr, "fmt": m.group(3), "count": int(m.group(4))}
            elif m := _IJ.match(sym.name):
                self.ijmps[addr] = (m.group(1), m.group(3))
            elif _TC.match(sym.name):
                self.tcalls.add(addr)
            elif _FN.match(sym.name):
                fn_starts.add(addr)
        for f in self.funcs:
            f.covered = all(s in fn_starts for s, _ in f.ranges)

    def _disassemble(self, f: Function) -> dict[int, Insn]:
        insns: dict[int, Insn] = {}
        for start, end in f.ranges:
            addr = start
            for insn in disasm(self.binary.read(start, end - start), start):
                insns[insn.address] = _classify(insn)
                addr = insn.address + insn.size
            if addr != end:
                self.warnings.append(f"{f.name}: undecodable bytes at {addr:#x}")
        return insns

    def _jump_tables(self) -> dict[int, list[int]]:
        result = {}
        for site, (tu, tag) in self.ijmps.items():
            if tag == "N":
                continue
            table = self.tables.get((tu, tag))
            if table is None:
                self.warnings.append(f"indirect jmp {site:#x}: table {tu}/{tag} not found")
                continue
            f = self.func_at(site)
            targets = sorted({_table_entry(self.binary, table, i) for i in range(table["count"])})
            if f is None or not all(f.contains(t) for t in targets):
                self.warnings.append(f"indirect jmp {site:#x}: table targets outside its function")
            elif not any(_references(ins, table["addr"]) for ins in self.insns[f.entry].values()):
                self.warnings.append(f"indirect jmp {site:#x}: its function never references table {table['addr']:#x}")
            result[site] = targets
        return result

    def func_at(self, addr: int) -> Function | None:
        return next((f for f in self.funcs if f.contains(addr)), None)

    def callee_name(self, target: int | None) -> str | None:
        if target in self.by_entry:
            return self.by_entry[target].name
        return self.binary.plt_names.get(target)

    # --- edges -------------------------------------------------------------------------------------------

    def edges(self, ins: Insn, f: Function, noreturn: set[int] | None = None) -> list[tuple[int | None, str]]:
        """Outgoing (dst, kind) of an instruction; ordinary instructions fall through."""
        noreturn = self.noreturn if noreturn is None else noreturn
        k = ins.kind
        if k == "ret":
            return [(None, "RET")]
        if k == "stop":
            return []
        if k in ("jmp", "jcc"):
            out = [(ins.target, ("JUMP" if k == "jmp" else "COND_TAKEN") if f.contains(ins.target) else "TAIL_CALL")]
            return out + [(ins.next, "FALLTHROUGH")] if k == "jcc" else out
        if k == "ijmp":
            if ins.addr in self.jump_tables:
                return [(t, "JUMP_TABLE") for t in self.jump_tables[ins.addr]]
            return [(None, "INDIRECT_TAIL_CALL")]
        if k == "call":
            return [(ins.target, "CALL")] + ([] if self._is_noreturn(ins.target, noreturn) else [(ins.next, "CALL_RETURN")])
        if k == "icall":
            return [(None, "INDIRECT_CALL"), (ins.next, "CALL_RETURN")]
        return [(ins.next, "FALLTHROUGH")]

    def _is_noreturn(self, target: int | None, noreturn: set[int]) -> bool:
        if target in noreturn:
            return True
        name = self.binary.plt_names.get(target)
        return name is not None and (is_known_noreturn(name) or name in self._dwarf_names)

    # --- non-returning functions -------------------------------------------------------------------------

    def _noreturn_fixpoint(self) -> set[int]:
        """Least fixpoint: a covered function returns if `ret` (or a returning tail call) is reachable."""
        dwarf_addrs, self._dwarf_names = dwarf_noreturn(self.binary)
        forced = {f.entry for f in self.funcs if f.entry in dwarf_addrs or is_known_noreturn(f.name)}
        covered = [f for f in self.funcs if f.covered and f.entry not in forced]
        returning: set[int] = set()
        changed = True
        while changed:
            changed = False
            assumed = forced | {f.entry for f in covered if f.entry not in returning}
            for f in covered:
                if f.entry not in returning and self._may_return(f, assumed):
                    returning.add(f.entry)
                    changed = True
        return forced | {f.entry for f in covered if f.entry not in returning}

    def _may_return(self, f: Function, noreturn: set[int]) -> bool:
        insns = self.insns[f.entry]
        seen, todo = {f.entry}, deque([f.entry])
        while todo:
            ins = insns.get(todo.popleft())
            if ins is None:
                continue
            for dst, kind in self.edges(ins, f, noreturn):
                if kind in ("RET", "INDIRECT_TAIL_CALL") or (kind == "TAIL_CALL" and not self._is_noreturn(dst, noreturn)):
                    return True
                if kind in INTRA and dst not in seen and f.contains(dst):
                    seen.add(dst)
                    todo.append(dst)
        return False

    # --- blocks ------------------------------------------------------------------------------------------

    def function_cfg(self, f: Function) -> tuple[list[tuple[int, int]], list[int], list[dict]]:
        """(blocks, unreachable block starts, edges) of one covered function. Padding blocks are dropped."""
        insns = self.insns[f.entry]
        leaders = {s for s, _ in f.ranges}
        for ins in insns.values():
            if ins.kind != "other":
                leaders.add(ins.next)
                leaders.update(d for d, k in self.edges(ins, f) if k in INTRA and f.contains(d))

        blocks: list[list[Insn]] = []
        for start, end in f.ranges:
            addr = start
            while addr < end and addr in insns:
                if addr in leaders or not blocks or blocks[-1][-1].next != addr:
                    blocks.append([])
                blocks[-1].append(insns[addr])
                addr = insns[addr].next

        succ = {b[0].addr: self.edges(b[-1], f) for b in blocks}
        reachable, todo = {f.entry}, deque([f.entry])
        while todo:
            for dst, kind in succ.get(todo.popleft(), []):
                if kind in INTRA and dst in succ and dst not in reachable:
                    reachable.add(dst)
                    todo.append(dst)

        kept, unreachable, edges = [], [], []
        for b in blocks:
            start = b[0].addr
            if start not in reachable:
                if all(_is_padding(i) for i in b):
                    continue
                unreachable.append(start)
            kept.append((start, b[-1].next))
            last = b[-1]
            for dst, kind in succ[start]:
                if kind == "FALLTHROUGH" and not f.contains(dst):
                    self.warnings.append(f"{f.name}: block {start:#x} falls off the function")
                    continue
                self._check_tail_call(last, kind)
                edges.append({"src": last.addr, "dst": dst, "kind": kind})
        return kept, unreachable, edges

    def _check_tail_call(self, ins: Insn, kind: str):
        marked = ins.addr in self.tcalls
        if ins.kind == "ijmp" and ins.addr not in self.ijmps:
            self.warnings.append(f"{ins.addr:#x}: indirect jmp without marker")
        elif kind == "TAIL_CALL" and not marked:
            self.warnings.append(f"{ins.addr:#x}: jump leaves its function without a tail-call marker")
        elif kind in ("JUMP", "COND_TAKEN") and marked:
            self.warnings.append(f"{ins.addr:#x}: tail-call marker on a jump inside its function")

    def to_json(self) -> dict:
        blocks, unreachable, edges = [], [], []
        for f in self.funcs:
            if f.covered:
                b, u, e = self.function_cfg(f)
                blocks += b
                unreachable += u
                edges += e
        for site in self.ijmps:
            if self.func_at(site) is None or not self.func_at(site).covered:
                self.warnings.append(f"indirect jmp marker {site:#x} outside covered code")
        return {
            "binary": self.binary.path.name,
            "producer": self.binary.comment(),
            "functions": [{"name": f.name, "ranges": f.ranges, "covered": f.covered,
                           "noreturn": f.entry in self.noreturn} for f in self.funcs],
            "masked_ranges": [r for f in self.funcs if not f.covered for r in f.ranges],
            "blocks": sorted(blocks),
            "unreachable_blocks": sorted(unreachable),
            "edges": sorted(edges, key=lambda e: (e["src"], e["kind"], e["dst"] or 0)),
            "warnings": self.warnings,
        }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Build the CFG ground truth of an unstripped ELF compiled with gt-cc.")
    ap.add_argument("binary", type=Path)
    ap.add_argument("-o", "--output", type=Path)
    a = ap.parse_args(argv)
    text = json.dumps(GroundTruth(a.binary).to_json(), indent=1)
    if a.output:
        a.output.write_text(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
