/* Dense switch: expected to be lowered to a jump table (indirect jmp) at all opt levels. */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int dispatch(int op, int a, int b) {
    int r;
    switch (op) {
    case 0: r = a + b; break;
    case 1: r = a - b; break;
    case 2: r = a * b; break;
    case 3: r = b ? a / b : 0; break;
    case 4: r = a & b; break;
    case 5: r = a | b; break;
    case 6: r = a ^ b; break;
    case 7: r = a << (b & 31); break;
    default: r = -1; break;
    }
    return r;
}

/* Two switches in one function: two jump tables, each must be tied to its own dispatch. */
__attribute__((noinline)) int two_tables(int x, int y) {
    int r = 0;
    switch (x) {
    case 0: r = 10; break;
    case 1: r = 21; break;
    case 2: r = 32; break;
    case 3: r = 43; break;
    case 4: r = 54; break;
    case 5: r = 65; break;
    }
    switch (y) {
    case 10: puts("ten"); break;
    case 11: puts("eleven"); break;
    case 12: puts("twelve"); break;
    case 13: puts("thirteen"); break;
    case 14: puts("fourteen"); break;
    case 15: puts("fifteen"); break;
    }
    return r;
}

int main(int argc, char **argv) {
    int op = argc > 1 ? atoi(argv[1]) : argc;
    int a = argc > 2 ? atoi(argv[2]) : 7;
    int b = argc > 3 ? atoi(argv[3]) : 3;
    printf("%d\n", dispatch(op, a, b));
    printf("%d\n", two_tables(op, a));
    return 0;
}
