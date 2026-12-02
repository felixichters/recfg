/* Hot/cold splitting: GCC -O2 moves unlikely paths into `<fn>.cold`.
 * A jmp from `process` into `process.cold` is INTRA-procedural, NOT a tail call. */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int process(int *v, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (__builtin_expect(v[i] < 0, 0)) {
            fprintf(stderr, "negative value at %d\n", i);
            abort();
        }
        s += v[i];
    }
    return s;
}

int main(int argc, char **argv) {
    int v[16];
    int n = argc < 16 ? argc : 16;
    for (int i = 0; i < n; i++)
        v[i] = atoi(argv[i]) - 1;
    printf("%d\n", process(v, n));
    return 0;
}
