/* Sparse switch: expected to become a compare/branch tree, NOT a jump table (negative example). */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) const char *classify(int code) {
    switch (code) {
    case 1:      return "one";
    case 100:    return "hundred";
    case 1000:   return "thousand";
    case 4711:   return "cologne";
    case 65535:  return "u16max";
    case 1 << 20: return "mega";
    default:     return "other";
    }
}

int main(int argc, char **argv) {
    int code = argc > 1 ? atoi(argv[1]) : argc;
    puts(classify(code));
    return 0;
}
