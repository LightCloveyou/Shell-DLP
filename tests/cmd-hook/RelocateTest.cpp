#include "Relocate.h"
#include <cstdio>
#include <functional>
using namespace bootstrap;
void expect(bool b) {
    if (!b)
        throw std::runtime_error("test assertion");
}
void rejects(const std::function<void()>& f) {
    bool failed = false;
    try {
        f();
    } catch (...) {
        failed = true;
    }
    expect(failed);
}
int main() {
    try {
        Prologue call({0x48, 0x83, 0xec, 0x28, 0xe8, 0x10, 0, 0, 0});
        auto b = call.relocate(0x140000000, 0x13ffff000);
        int32_t d{};
        memcpy(&d, b.data() + 5, 4);
        expect(call.original.size() == 9 && 0x13ffff009LL + d == 0x140000019LL && b[9] == 0xe9);
        Prologue rip({0x48, 0x8b, 0x05, 0x30, 0, 0, 0});
        b = rip.relocate(0x140000000, 0x13ffff000);
        memcpy(&d, b.data() + 3, 4);
        expect(0x13ffff007LL + d == 0x140000037LL);
        Prologue internal({0xe9, 0xfb, 0xff, 0xff, 0xff});
        b = internal.relocate(0x140000000, 0x13ffff000);
        memcpy(&d, b.data() + 1, 4);
        expect(d == -5);
        rejects([] { Prologue p({0xeb, 0x01, 0x90, 0x90, 0x90}); });
        rejects([] { Prologue p({0x48}); });
        rejects([] { Prologue p({0xc3, 0x90, 0x90, 0x90, 0x90}); });
        rejects([&] { call.relocate(0x140000000, 0x10000); });
        rejects([] {
            Prologue p({0xe9, 0xfc, 0xff, 0xff, 0xff});
            p.relocate(0x140000000, 0x13ffff000);
        });
        puts("PASS rel32-call RIP-relative internal-branch bounds short-branch truncated RET interior-target");
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
