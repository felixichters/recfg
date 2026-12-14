"""Unit tests for the assembly annotator (cases taken from real GCC/Clang output of testprogs/)."""
from recfg.gt.annotate import annotate, logical_function

GCC_SWITCH_WITH_COLD = """\
\t.text
\t.type\tdispatch, @function
dispatch:
\tcmpl\t$7, %edi
\tja\t.L12
\tleaq\t.L4(%rip), %rax
\tmovslq\t(%rax,%rdi,4), %rdi
\taddq\t%rax, %rdi
\tjmp\t*%rdi
\t.section\t.rodata
\t.align 4
.L4:
\t.long\t.L3-.L4
\t.long\t.L5-.L4
\t.text
.L3:
\tret
.L5:
\tjmp\tcallee
\t.section\t.text.unlikely
\t.type\tdispatch.cold, @function
dispatch.cold:
.L12:
\tmovl\t$-1, %eax
\tret
\t.ident\t"GCC: (Debian 12.2.0-14+deb12u1) 12.2.0"
"""

GCC_COMPUTED_GOTO_AND_FPTR = """\
\t.text
\t.type\tapply_tail, @function
apply_tail:
\tleaq\tops(%rip), %rdx
\tjmp\t*(%rdx,%rax,8)
\t.type\tinterp, @function
interp:
\tleaq\tlabels.0(%rip), %rcx
\tmovq\t(%rcx,%rax,8), %rdx
\tjmp\t*%rdx
.L14:
\tret
.L15:
\tmovq\t(%rcx,%rdx,8), %rdx
\tjmp\t*%rdx
\t.section\t.data.rel.ro.local,"aw"
\t.type\tlabels.0, @object
labels.0:
\t.quad\t.L14
\t.quad\t.L15
\t.data
ops:
\t.quad\tinc
\t.quad\tdbl
"""

CLANG_TAILCALLS = """\
\t.text
\t.type\tarea_of,@function
area_of:
\tmovq\t(%rdi), %rax
\tjmpq\t*16(%rax)                       # TAILCALL
\t.type\tdirect_tail,@function
direct_tail:
\tjmp\tcallee                          # TAILCALL
\t.ident\t"Debian clang version 14.0.6"
"""


def _markers(asm: str) -> list[str]:
    return [line[:-1] for line in asm.splitlines() if line.startswith(".Lgt_")]


def test_logical_function():
    assert logical_function("dispatch.cold") == "dispatch"
    assert logical_function("foo.cold.3") == "foo"
    assert logical_function("fatal.constprop.0") == "fatal.constprop.0"
    assert logical_function("coldstart") == "coldstart"


def test_gcc_jump_table_cold_part_and_tail_call():
    out, rep = annotate(GCC_SWITCH_WITH_COLD, "t")
    assert _markers(out) == [".Lgt_t_FN_0", ".Lgt_t_IJ_0_T0", ".Lgt_t_JT_0_R4_2", ".Lgt_t_TC_0", ".Lgt_t_FN_1"]
    assert rep.tables[0].function == "dispatch"
    # `ja .L12` into dispatch.cold is intra-procedural, not a tail call
    assert [t for _, t in rep.tail_calls] == ["callee"]
    assert rep.warnings == []


def test_markers_are_placed_at_the_right_lines():
    out, _ = annotate(GCC_SWITCH_WITH_COLD, "t")
    lines = out.splitlines()
    assert lines[lines.index(".Lgt_t_FN_0:") - 1] == "dispatch:"
    assert lines[lines.index(".Lgt_t_FN_1:") - 1] == "dispatch.cold:"
    assert lines[lines.index(".Lgt_t_IJ_0_T0:") + 1] == "\tjmp\t*%rdi"
    assert lines[lines.index(".Lgt_t_JT_0_R4_2:") - 1] == ".L4:"


def test_shared_computed_goto_table_and_function_pointer_table():
    out, rep = annotate(GCC_COMPUTED_GOTO_AND_FPTR, "t")
    # ops[] holds function symbols -> not a jump table -> apply_tail is an indirect tail call
    assert [t.label for t in rep.tables] == ["labels.0"]
    assert [t for _, t in rep.indirect_jumps] == [None, 0, 0]
    assert ".Lgt_t_IJ_0_TN" in _markers(out)
    assert ".Lgt_t_JT_0_A8_2" in _markers(out)


def test_clang_tailcall_comments_agree():
    _, rep = annotate(CLANG_TAILCALLS, "t")
    assert [t for _, t in rep.indirect_jumps] == [None]
    assert [t for _, t in rep.tail_calls] == ["callee"]
    assert rep.warnings == []
