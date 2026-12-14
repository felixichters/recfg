"""
Semantic non-return information (PLAN.md §3.2): a function is non-returning if it cannot return,
independent of what the compiler assumed at a given optimization level.
"""
from __future__ import annotations

import re

from recfg.gt.elf import Binary

LIBC_NORETURN = {
    "exit", "_exit", "_Exit", "quick_exit", "abort", "pthread_exit", "thrd_exit",
    "__assert_fail", "__assert_perror_fail", "__assert", "__stack_chk_fail", "__fortify_fail", "__chk_fail",
    "__libc_fatal", "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk",
    "err", "errx", "verr", "verrx",
    "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual",
    "__cxa_deleted_virtual", "__cxa_call_unexpected", "__cxa_throw_bad_array_new_length",
    "_Unwind_Resume", "_ZSt9terminatev",
}
_STD_THROW = re.compile(r"^_ZSt\d+__throw_")  # std::__throw_length_error, ...


def is_known_noreturn(name: str) -> bool:
    base = name.split("@")[0]
    return base in LIBC_NORETURN or bool(_STD_THROW.match(base))


def dwarf_noreturn(binary: Binary) -> tuple[set[int], set[str]]:
    """Subprograms with DW_AT_noreturn: (entry addresses of definitions, names of declarations)."""
    addrs: set[int] = set()
    names: set[str] = set()
    if not binary.elf.has_dwarf_info():
        return addrs, names
    dwarf = binary.elf.get_dwarf_info()
    for cu in dwarf.iter_CUs():
        for die in cu.iter_DIEs():
            if die.tag != "DW_TAG_subprogram" or "DW_AT_noreturn" not in die.attributes:
                continue
            if "DW_AT_low_pc" in die.attributes:
                addrs.add(die.attributes["DW_AT_low_pc"].value)
            for attr in ("DW_AT_linkage_name", "DW_AT_name"):
                if attr in die.attributes:
                    names.add(die.attributes[attr].value.decode(errors="replace"))
                    break
    return addrs, names
