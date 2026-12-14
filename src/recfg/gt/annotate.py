"""
Annotate compiler assembly (GCC/Clang, AT&T syntax) with ground-truth marker labels.

Markers are zero-size local labels and do not change the generated code. Assembled with `-Wa,-L`
they end up in `.symtab`, so the linked binary carries its own ground truth.

    .Lgt_<tu>_JT_<k>_<fmt>_<count>   at jump table k; fmt R4 = `.long L-TABLE`, A8 = `.quad L`, A4 = `.long L`
    .Lgt_<tu>_IJ_<n>_T<k>            before an indirect jmp through jump table k
    .Lgt_<tu>_IJ_<n>_TN              before an indirect jmp without a table (indirect tail call)
    .Lgt_<tu>_TC_<n>                 before a direct jmp/jcc to another function (tail call)
    .Lgt_<tu>_FN_<n>                 at the start of every function part (marks code we have ground truth for)

Standard library only, since it runs inside the compiler wrapper.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MARKER_PREFIX = ".Lgt_"

_LABEL_DEF = re.compile(r"^([A-Za-z_.$][\w.$@]*):")
_SECTION = re.compile(r"^\s*\.(?:section|pushsection)\s+([^\s,]+)")
_SIMPLE_SECTION = re.compile(r"^\s*\.(text|data|bss)\b")
_PREV_SECTION = re.compile(r"^\s*\.(previous|popsection)\b")
_TYPE_FUNC = re.compile(r"^\s*\.type\s+([^\s,]+)\s*,\s*[@%]function")
_REL_ENTRY = re.compile(r"^\s*\.long\s+(\.L[\w.$]+)\s*-\s*(\.L[\w.$]+)\s*(#.*)?$")
_ABS_ENTRY = re.compile(r"^\s*\.(quad|long)\s+(\.L[\w.$]+)\s*(#.*)?$")
_SYMBOL_REF = re.compile(r"[A-Za-z_.$][\w.$]*")
_ALIGN = re.compile(r"^\s*\.(p2align|align|balign)\b")
_COLD = re.compile(r"^(.+?)\.cold(\.\d+)?$")

_NON_TABLE_SECTIONS = (".debug", ".eh_frame", ".gcc_except_table", ".note", ".comment", ".stack")
_PREFIXES = ("notrack", "rep", "repz", "repnz", "lock", "bnd", "ds", "cs")


def logical_function(name: str) -> str:
    """`foo.cold` and `foo.cold.3` are parts of `foo`."""
    m = _COLD.match(name)
    return m.group(1) if m else name


def _is_code_section(sec: str) -> bool:
    return sec == ".text" or sec.startswith(".text.")


@dataclass
class Instruction:
    line_no: int
    mnemonic: str
    operands: str
    comment: str
    function: str | None


@dataclass
class JumpTable:
    label: str
    line_no: int
    fmt: str
    entries: list[str] = field(default_factory=list)
    function: str | None = None
    index: int = -1


@dataclass
class AnnotationReport:
    tables: list[JumpTable]
    indirect_jumps: list[tuple[int, int | None]]  # (line, table index | None)
    tail_calls: list[tuple[int, str]]  # (line, target symbol)
    warnings: list[str]


def _split_instruction(line: str) -> tuple[str, str, str] | None:
    """(mnemonic, operands, comment) of an instruction line, None for anything else."""
    stripped = line.strip()
    if not stripped or stripped.startswith((".", "#")) or _LABEL_DEF.match(stripped):
        return None
    code, _, comment = stripped.partition("#")
    parts = code.split(None, 1)
    if not parts:
        return None
    mnemonic, operands = parts[0], parts[1].strip() if len(parts) > 1 else ""
    if mnemonic in _PREFIXES and operands:
        sub = operands.split(None, 1)
        mnemonic, operands = f"{mnemonic} {sub[0]}", sub[1].strip() if len(sub) > 1 else ""
    return mnemonic, operands, comment.strip()


def _is_jmp(mnemonic: str) -> bool:
    return mnemonic.split()[-1] in ("jmp", "jmpq")


def _is_jcc(mnemonic: str) -> bool:
    return mnemonic.split()[-1].startswith("j") and not _is_jmp(mnemonic)


def _scan(lines: list[str]) -> tuple[list[Instruction], list[JumpTable], list[int]]:
    """Collect instructions (with their logical function), jump tables and function-start lines."""
    section, prev_section, stack = ".text", ".text", []
    declared_funcs: set[str] = set()
    func_starts: list[int] = []
    func: str | None = None
    code_labels: dict[str, str | None] = {}
    instructions: list[Instruction] = []
    tables: list[JumpTable] = []
    table: JumpTable | None = None
    data_label: tuple[str, int] | None = None

    for i, line in enumerate(lines):
        new_section = None
        if m := _SECTION.match(line):
            if line.lstrip().startswith(".pushsection"):
                stack.append(section)
            new_section = m.group(1)
        elif m := _SIMPLE_SECTION.match(line):
            new_section = "." + m.group(1)
        elif m := _PREV_SECTION.match(line):
            new_section = stack.pop() if m.group(1) == "popsection" and stack else prev_section
        if new_section is not None:
            prev_section, section = section, new_section
            table = data_label = None
            continue

        if m := _TYPE_FUNC.match(line):
            declared_funcs.add(m.group(1))
            func = logical_function(m.group(1))
            continue

        if m := _LABEL_DEF.match(line.strip()):
            label = m.group(1)
            if _is_code_section(section):
                if not label.startswith(".L"):
                    func = logical_function(label)
                    if label in declared_funcs:
                        func_starts.append(i)
                code_labels[label] = func
            elif not section.startswith(_NON_TABLE_SECTIONS):
                table, data_label = None, (label, i)
            continue

        if _is_code_section(section):
            if parsed := _split_instruction(line):
                instructions.append(Instruction(i, *parsed, func))
            continue

        if section.startswith(_NON_TABLE_SECTIONS) or _ALIGN.match(line):
            continue
        rel, ab = _REL_ENTRY.match(line), _ABS_ENTRY.match(line)
        if not (rel or ab):
            table = data_label = None
            continue
        if table is None and data_label is not None:
            label, line_no = data_label
            if rel:
                fmt = "R4" if rel.group(2) == label else "R4X"
            else:
                fmt = "A8" if ab.group(1) == "quad" else "A4"
            table, data_label = JumpTable(label, line_no, fmt), None
            tables.append(table)
        if table is not None:
            table.entries.append(rel.group(1) if rel else ab.group(2))

    # A jump table's entries are all code labels of one function; this excludes function-pointer tables.
    jump_tables = []
    for t in tables:
        funcs = {code_labels.get(e, "<missing>") for e in t.entries}
        if len(funcs) == 1 and "<missing>" not in funcs:
            t.function, t.index = funcs.pop(), len(jump_tables)
            jump_tables.append(t)
    return instructions, jump_tables, func_starts


def annotate(asm: str, tu: str) -> tuple[str, AnnotationReport]:
    """Insert marker labels into assembly text."""
    lines = asm.splitlines()
    is_clang = any(".ident" in line and "clang" in line for line in lines)  # only Clang writes `# TAILCALL`
    instructions, tables, func_starts = _scan(lines)
    by_label = {t.label: t for t in tables}
    before: dict[int, list[str]] = {}
    after: dict[int, list[str]] = {}
    warnings: list[str] = []

    for n, line_no in enumerate(func_starts):
        after.setdefault(line_no, []).append(f"{MARKER_PREFIX}{tu}_FN_{n}")
    for t in tables:
        if t.fmt == "R4X":
            warnings.append(f"table {t.label}: entries relative to another label, unsupported")
        else:
            after.setdefault(t.line_no, []).append(f"{MARKER_PREFIX}{tu}_JT_{t.index}_{t.fmt}_{len(t.entries)}")

    indirect_jumps: list[tuple[int, int | None]] = []
    tail_calls: list[tuple[int, str]] = []
    last_table: dict[str | None, JumpTable] = {}

    for ins in instructions:
        refs = [by_label[r] for r in _SYMBOL_REF.findall(ins.operands) if r in by_label]
        if refs:
            last_table[ins.function] = refs[-1]

        if _is_jmp(ins.mnemonic) and ins.operands.startswith("*"):
            table = refs[-1] if refs else last_table.get(ins.function)
            if table is not None and (table.function != ins.function or "TAILCALL" in ins.comment):
                table = None
            tag = f"T{table.index}" if table else "TN"
            before.setdefault(ins.line_no, []).append(f"{MARKER_PREFIX}{tu}_IJ_{len(indirect_jumps)}_{tag}")
            indirect_jumps.append((ins.line_no, table.index if table else None))

        elif _is_jmp(ins.mnemonic) or _is_jcc(ins.mnemonic):
            target = ins.operands.split(",")[0].strip()
            is_tail = not target.startswith((".L", "$"))
            if is_tail:
                before.setdefault(ins.line_no, []).append(f"{MARKER_PREFIX}{tu}_TC_{len(tail_calls)}")
                tail_calls.append((ins.line_no, target))
            if is_clang and ("TAILCALL" in ins.comment) != is_tail:
                warnings.append(f"line {ins.line_no + 1}: TAILCALL comment disagrees for `{ins.operands}`")

    out: list[str] = []
    for i, line in enumerate(lines):
        out.extend(f"{label}:" for label in before.get(i, []))
        out.append(line)
        out.extend(f"{label}:" for label in after.get(i, []))
    return "\n".join(out) + "\n", AnnotationReport(tables, indirect_jumps, tail_calls, warnings)
