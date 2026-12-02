"""
Resolve ground-truth markers (see annotate.py) in a linked, unstripped ELF binary.

    python -m recfg.gt.resolve <binary> [-o gt.json]
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from operator import itemgetter
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from recfg.gt.annotate import MARKER_PREFIX, logical_function

_JT = re.compile(r"^\.Lgt_([0-9a-f]+)_JT_(\d+)_(R4|A8|A4)_(\d+)$")
_IJ = re.compile(r"^\.Lgt_([0-9a-f]+)_IJ_(\d+)_T(N|\d+)$")
_TC = re.compile(r"^\.Lgt_([0-9a-f]+)_TC_(\d+)$")
_PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got")
R_X86_64_RELATIVE = 8
_CS = Cs(CS_ARCH_X86, CS_MODE_64)


@dataclass
class Function:
    name: str
    ranges: list[tuple[int, int]] = field(default_factory=list)  # [start, end), entry part first

    @property
    def entry(self) -> int:
        return self.ranges[0][0]

    def contains(self, addr: int) -> bool:
        return any(s <= addr < e for s, e in self.ranges)


class Binary:
    def __init__(self, path: Path):
        self.path = path
        self._fh = open(path, "rb")  # noqa: SIM115 -- pyelftools reads sections lazily
        self.elf = ELFFile(self._fh)
        self.sections = [s for s in self.elf.iter_sections() if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]
        self.relative_relocs = {
            r["r_offset"]: r["r_addend"]
            for sec in self.elf.iter_sections() if isinstance(sec, RelocationSection) and sec.is_RELA()
            for r in sec.iter_relocations() if r["r_info_type"] == R_X86_64_RELATIVE
        }

    def section_at(self, addr: int):
        return next((s for s in self.sections if s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]), None)

    def read(self, addr: int, size: int, partial: bool = False) -> bytes:
        """Read at a virtual address; with `partial`, stop at the section end."""
        s = self.section_at(addr)
        if s is None or (not partial and addr + size > s["sh_addr"] + s["sh_size"]):
            raise ValueError(f"{addr:#x}+{size} not in a loaded section")
        off = addr - s["sh_addr"]
        return s.data()[off:off + size]

    def symbols(self):
        """Yield (file, symbol); `file` is the preceding STT_FILE, which scopes local symbols."""
        symtab = self.elf.get_section_by_name(".symtab")
        if symtab is None:
            raise ValueError(f"{self.path}: no .symtab (binary must be unstripped)")
        current_file = None
        for sym in symtab.iter_symbols():
            if sym["st_info"]["type"] == "STT_FILE":
                current_file = sym.name
            else:
                yield current_file, sym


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


def _branch_target(binary: Binary, site: int) -> int | None:
    insn = next(_CS.disasm(binary.read(site, 16, partial=True), site, 1), None)
    return int(insn.op_str, 16) if insn and insn.op_str.startswith("0x") else None


def resolve(path: Path) -> dict:
    binary = Binary(path)
    funcs = _functions(binary)
    entries = {f.entry: f for f in funcs}

    def func_name(addr: int) -> str | None:
        return next((f.name for f in funcs if f.contains(addr)), None)

    tables, ijmps, tcalls = {}, [], []
    for _, sym in binary.symbols():
        if not sym.name.startswith(MARKER_PREFIX):
            continue
        addr = sym["st_value"]
        if m := _JT.match(sym.name):
            tables[(m.group(1), m.group(2))] = {"addr": addr, "fmt": m.group(3), "count": int(m.group(4))}
        elif m := _IJ.match(sym.name):
            ijmps.append((m.group(1), m.group(3), addr))
        elif _TC.match(sym.name):
            tcalls.append(addr)

    warnings, jump_tables, indirect_tail_calls = [], [], []
    for tu, tag, site in ijmps:
        name = func_name(site)
        if tag == "N":
            indirect_tail_calls.append({"site": site, "function": name})
            continue
        table = tables.get((tu, tag))
        if table is None:
            warnings.append(f"indirect jmp {site:#x}: table {tu}/{tag} not found")
            continue
        targets = sorted({_table_entry(binary, table, i) for i in range(table["count"])})
        if outside := [hex(t) for t in targets if func_name(t) != name]:
            warnings.append(f"indirect jmp {site:#x}: targets outside its function: {outside}")
        jump_tables.append({"site": site, "table": table["addr"], "fmt": table["fmt"], "function": name,
                            "targets": targets})

    tail_calls = []
    for site in tcalls:
        target = _branch_target(binary, site)
        callee = entries.get(target)
        sec = binary.section_at(target) if target is not None else None
        plt = callee is None and sec is not None and sec.name in _PLT_SECTIONS
        if callee is None and not plt:
            warnings.append(f"tail call {site:#x}: target {target!r} is not a function entry")
        tail_calls.append({"site": site, "function": func_name(site), "target": target,
                           "callee": callee.name if callee else ("<plt>" if plt else None)})

    by_site = itemgetter("site")
    return {
        "binary": str(path),
        "functions": [{"name": f.name, "ranges": f.ranges} for f in funcs],
        "jump_tables": sorted(jump_tables, key=by_site),
        "tail_calls": sorted(tail_calls, key=by_site),
        "indirect_tail_calls": sorted(indirect_tail_calls, key=by_site),
        "warnings": warnings,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Resolve ground-truth markers in an unstripped ELF binary.")
    ap.add_argument("binary", type=Path)
    ap.add_argument("-o", "--output", type=Path)
    a = ap.parse_args(argv)
    text = json.dumps(resolve(a.binary), indent=1)
    if a.output:
        a.output.write_text(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
