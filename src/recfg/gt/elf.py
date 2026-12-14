"""Read access to an x86-64 ELF: sections, symbols, relocations, PLT stubs, disassembly."""
from __future__ import annotations

from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
PLT_SECTIONS = (".plt", ".plt.sec", ".plt.got")

_CS = Cs(CS_ARCH_X86, CS_MODE_64)
_CS.detail = True


def disasm(code: bytes, addr: int):
    return _CS.disasm(code, addr)


def rip_target(insn) -> int | None:
    """Address referenced by a RIP-relative memory operand, if any."""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return insn.address + insn.size + op.mem.disp
    return None


class Binary:
    def __init__(self, path: Path):
        self.path = path
        self._fh = open(path, "rb")  # noqa: SIM115 -- pyelftools reads sections lazily
        self.elf = ELFFile(self._fh)
        self.sections = [s for s in self.elf.iter_sections() if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]
        self.relative_relocs: dict[int, int] = {}
        self.slot_names: dict[int, str] = {}  # GOT slot -> imported symbol
        for sec in self.elf.iter_sections():
            if not (isinstance(sec, RelocationSection) and sec.is_RELA()):
                continue
            symtab = self.elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
            for r in sec.iter_relocations():
                kind = r["r_info_type"]
                if kind == R_X86_64_RELATIVE:
                    self.relative_relocs[r["r_offset"]] = r["r_addend"]
                elif kind in (R_X86_64_JUMP_SLOT, R_X86_64_GLOB_DAT) and symtab is not None:
                    self.slot_names[r["r_offset"]] = symtab.get_symbol(r["r_info_sym"]).name
        self.plt_names = self._plt_names()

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

    def comment(self) -> str:
        sec = self.elf.get_section_by_name(".comment")
        return sec.data().replace(b"\0", b"\n").decode(errors="replace").strip() if sec else ""

    def _plt_names(self) -> dict[int, str]:
        """PLT stub address -> imported symbol, via the GOT slot each stub jumps through."""
        names: dict[int, str] = {}
        for sec in self.elf.iter_sections():
            if sec.name not in PLT_SECTIONS:
                continue
            prev = None
            for insn in disasm(sec.data(), sec["sh_addr"]):
                if insn.mnemonic.endswith("jmp") and (slot := rip_target(insn)) in self.slot_names:
                    names[insn.address] = self.slot_names[slot]
                    if prev is not None and prev.mnemonic == "endbr64":
                        names[prev.address] = self.slot_names[slot]
                prev = insn
        return names
