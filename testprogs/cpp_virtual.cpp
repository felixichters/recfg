// C++: virtual calls (indirect calls through vtables), a virtual tail call,
// and exceptions (landing pads -> EH edges, __cxa_throw is noreturn).
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <stdexcept>

struct Shape {
    virtual ~Shape() = default;
    virtual int area() const = 0;
};

struct Square : Shape {
    int s;
    explicit Square(int s) : s(s) {}
    int area() const override { return s * s; }
};

struct Rect : Shape {
    int w, h;
    Rect(int w, int h) : w(w), h(h) {}
    int area() const override { return w * h; }
};

__attribute__((noinline)) std::unique_ptr<Shape> make(int k) {
    if (k % 2)
        return std::make_unique<Square>(k);
    return std::make_unique<Rect>(k, k + 1);
}

// Virtual call in tail position: expected `jmp *off(reg)` at O2/O3.
__attribute__((noinline)) int area_of(const Shape &s) {
    return s.area();
}

__attribute__((noinline)) int checked_area(int k) {
    if (k < 0)
        throw std::invalid_argument("negative");  // __cxa_throw: noreturn
    auto s = make(k);
    return area_of(*s) + 1;                       // virtual call, then use result
}

int main(int argc, char **argv) {
    int k = argc > 1 ? std::atoi(argv[1]) : argc;
    try {
        std::printf("%d\n", checked_area(k));
    } catch (const std::exception &e) {         // landing pad
        std::printf("error: %s\n", e.what());
        return 1;
    }
    return 0;
}
