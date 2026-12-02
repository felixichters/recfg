/* Indirect control flow that is NOT a jump table:
 *  - indirect call through a function pointer          (INDIRECT_CALL, stretch)
 *  - indirect tail call `jmp *reg`                      (INDIRECT_TAIL_CALL, task T1a negative)
 *  - computed goto (GNU labels-as-values)               (table of code addresses, like a jump table) */
#include <stdio.h>
#include <stdlib.h>

typedef int (*op_fn)(int);

__attribute__((noinline)) int inc(int x) { return x + 1; }
__attribute__((noinline)) int dbl(int x) { return x * 2; }
__attribute__((noinline)) int neg(int x) { return -x; }

static op_fn ops[] = {inc, dbl, neg};

/* Indirect call, result used afterwards: `call *reg`. */
__attribute__((noinline)) int apply_twice(op_fn f, int x) {
    int y = f(x);
    return f(y) + 1;
}

/* Indirect tail call: expected `jmp *reg` at O2/O3. */
__attribute__((noinline)) int apply_tail(int i, int x) {
    return ops[i % 3](x);
}

/* Computed goto: an indirect jmp through a table of local code addresses. */
__attribute__((noinline)) int interp(const unsigned char *code) {
    static void *labels[] = {&&op_halt, &&op_inc, &&op_dbl, &&op_dec};
    int acc = 0;
#define NEXT goto *labels[*code++ & 3]
    NEXT;
op_inc: acc += 1; NEXT;
op_dbl: acc *= 2; NEXT;
op_dec: acc -= 1; NEXT;
op_halt:
    return acc;
#undef NEXT
}

int main(int argc, char **argv) {
    int x = argc > 1 ? atoi(argv[1]) : argc;
    const unsigned char prog[] = {1, 2, 2, 3, 1, 0};
    printf("%d %d %d\n", apply_twice(ops[x % 3], x), apply_tail(x, x), interp(prog));
    return 0;
}
