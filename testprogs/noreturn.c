/* Non-returning calls: libc noreturn functions, an attributed own function,
 * an un-attributed one the compiler may infer as noreturn, and a stack-protector check. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noreturn, noinline)) void die(const char *msg) {
    fprintf(stderr, "fatal: %s\n", msg);
    exit(2);
}

/* No attribute: GCC/Clang can infer noreturn at -O1+ for this static function. */
static __attribute__((noinline)) void fatal_inferred(int code) {
    fprintf(stderr, "code %d\n", code);
    abort();
}

__attribute__((noinline)) int check(int x) {
    if (x < 0)
        die("negative");          /* call die: no CALL_RETURN edge */
    if (x == 42)
        fatal_inferred(x);        /* no CALL_RETURN edge (inferred) */
    assert(x != 7);               /* __assert_fail: no CALL_RETURN edge */
    return x * 2;                 /* the printf-style calls above DO return */
}

/* Stack-protector check: __stack_chk_fail is noreturn (built with -fstack-protector-strong). */
__attribute__((noinline)) int copy_name(const char *s) {
    char buf[32];
    strncpy(buf, s, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    return (int)strlen(buf);
}

int main(int argc, char **argv) {
    int x = argc > 1 ? atoi(argv[1]) : argc;
    printf("%d %d\n", check(x), copy_name(argv[0]));
    if (x > 1000)
        exit(0);
    return 0;
}
