# Test programs: expectations vs. what the compilers emit

Each program isolates one hard-edge pattern from PLAN.md §2. The table records what was
**actually observed** in `build/testprogs/<cc>_O<n>/<prog>.dis`.
Toolchain: GCC 12.2.0 (Debian 12.2.0-14+deb12u1), Clang 14.0.6, GNU as 2.40.

Legend: ✔ = pattern present · ✘ = not emitted · ? = not yet checked. Columns are O0 O1 O2 O3.
Next step: generate address-level expected edges and check them by hand. They become the
regression tests for `gt-cc`.

| Program | Function | Pattern | Edge kind / task | gcc O0–O3 | clang O0–O3 | Notes |
|---|---|---|---|---|---|---|
| switch_dense | `dispatch` | jump table | `JUMP_TABLE` (T1) | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | gcc O2+: `default` moved to `dispatch.cold` (`ja dispatch.cold`) |
| switch_dense | `two_tables` | two jump tables | `JUMP_TABLE` ×2 | ✔ ✔ ½ ½ | ✔ ✘ ✘ ✘ | O2+/clang O1+: switches become **data lookup tables** (same `lea`/`movsxd` pattern, but no indirect jmp) |
| switch_sparse | `classify` | compare tree | negative for T1 | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | never an indirect jmp |
| tailcall | `direct_tail` | `jmp callee` | `TAIL_CALL` (T2) | ✘ ✘ ✔ ✔ | ✘ ✘ ✔ ✔ | tail calls only from O2 |
| tailcall | `cond_tail` | `jne callee` | `TAIL_CALL` via `jcc` | ✘ ✘ ✘ ✘ | ✘ ✘ ✘ ✘ | both emit `jcc` + separate `jmp callee` block instead |
| tailcall | `choose_tail` | two tail-call targets | `TAIL_CALL` ×2 | ✘ ✘ ✔ ✔ | ✘ ✘ ✔ ✔ | |
| tailcall | `not_tail` | loop + normal call | negative for T2 | ? ? ? ? | ? ? ? ? | |
| noreturn | `check` → `die` | attributed noreturn | no `CALL_RETURN` (T3) | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | O1+: instruction after the call belongs to another block |
| noreturn | `check` → `fatal_inferred` | inferred noreturn | no `CALL_RETURN` (T3) | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | gcc O2+ calls a clone `fatal_inferred.constprop.0`; see open question below |
| noreturn | `check` → `__assert_fail` | libc noreturn | no `CALL_RETURN` | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | |
| noreturn | `copy_name` → `__stack_chk_fail` | stack protector | no `CALL_RETURN` | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | |
| noreturn | `main` → `exit` | libc noreturn | no `CALL_RETURN` | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | |
| cold_split | `process` → `process.cold` | hot/cold split | intra-procedural, not `TAIL_CALL` | ✘ ✘ ✘ ✘ | n/a | no split here, but gcc O2+ splits `dispatch`, `checked_area`, `main` instead |
| indirect | `apply_twice` | `call *reg` | `INDIRECT_CALL` (T4) | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | |
| indirect | `apply_tail` | `jmp *reg` without table | `INDIRECT_TAIL_CALL` (T1a) | ✘ ✘ ✔ ✔ | ✘ ✘ ✔ ✔ | |
| indirect | `interp` | computed goto | indirect jmp via table of local addresses | ✔ ✔ ✔ ✔ | ✔ ✔ ✔ ✔ | O2+ (clang O1+): **4 indirect jmps share one table** `labels.0` in `.data.rel.ro` (absolute pointers) |
| cpp_virtual | `area_of` | virtual tail call | `INDIRECT_TAIL_CALL` (T1a) | ✘ ✘ ✔ ✔ | ✘ ✘ ✔ ✔ | |
| cpp_virtual | `checked_area` | virtual call + `__cxa_throw` | `INDIRECT_CALL`, noreturn | ? ? ? ? | ? ? ? ? | gcc O2+: throw path moved to `checked_area.cold` |
| cpp_virtual | `main` | try/catch | `EH` (optional) | ? ? ? ? | ? ? ? ? | gcc O2+: catch handler in `main.cold` |

## Findings that affect the plan

1. **No `endbr64` in compiled code.** Debian's GCC/Clang do not enable `-fcf-protection`; only
   crt functions have `endbr64`. The CET/no-CET question only matters if we deliberately add the flag.
2. **`.cold` parts are placed *before* the hot function** in `.text` (e.g. `dispatch.cold` at
   0x1070, `dispatch` at 0x1230). A conditional jump into `.cold` looks like a conditional tail
   call. Ground truth must group hot+cold parts into one function (PLAN.md §3.4). A feature like
   "target outside the function's address range" would be wrong here. This is probably also a
   place where Ghidra makes mistakes: a hard case worth reporting.
3. **Jump-table look-alikes without indirect jumps.** Switches turned into data lookup tables use
   the same instruction pattern but have no indirect `jmp`. Good negative examples for T1 features.
4. **Shared tables:** several indirect jumps can use the same table (computed goto at O2+). The
   ground-truth table association must allow N jumps : 1 table.
5. **Conditional tail calls (`jcc` directly to a function) do not occur** with these compiler
   versions in this test. Keep `jcc` in T2's candidate set anyway and count it in the dataset.
6. **Tail calls and indirect tail calls only appear from O2.** O0/O1 will have almost no T2/T1a
   positives, which matters for RQ2 and class balancing.
7. **Compiler clones** (`.constprop.0`, also expected: `.isra.0`, `.part.0`) are separate
   functions in the binary and must be handled by the ground-truth function list.

## Decision: what "non-returning" means in the ground truth

**Semantic labels** (decided 2026-12-02): a call is non-returning if the callee cannot return
(DWARF `noreturn` + libc list + fixpoint over the callee's CFG). The same call gets the same label
at every opt level, even where the compiler at O0 still emits a dead fall-through path
(e.g. `call fatal_inferred`).
