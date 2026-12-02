/* Tail calls: direct, conditional, and a jmp that stays inside the function (negative example). */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int callee(int x) {
    printf("callee %d\n", x);
    return x * 3;
}

/* Direct tail call: expected `jmp callee` at O2/O3 (possibly O1). */
__attribute__((noinline)) int direct_tail(int x) {
    return callee(x + 1);
}

/* Conditional tail call: Clang often emits `jne callee`; GCC usually a jcc + jmp. */
__attribute__((noinline)) int cond_tail(int x) {
    if (x)
        return callee(x);
    return 0;
}

/* Tail call to one of two functions. */
__attribute__((noinline)) int other(int x) {
    printf("other %d\n", x);
    return x - 1;
}

__attribute__((noinline)) int choose_tail(int x) {
    if (x > 10)
        return callee(x);
    return other(x);
}

/* Not a tail call: the result is used after the call. Loop jmps are intra-procedural. */
__attribute__((noinline)) int not_tail(int x) {
    int s = 0;
    for (int i = 0; i < x; i++)
        s += callee(i);
    return s + 1;
}

int main(int argc, char **argv) {
    int x = argc > 1 ? atoi(argv[1]) : argc;
    printf("%d %d %d %d\n", direct_tail(x), cond_tail(x), choose_tail(x), not_tail(x));
    return 0;
}
