#include <windows.h>
#include <safetyhook.hpp>
namespace {
SafetyHookInline* hook;
int value(int input) {
    return hook->call<int>(input) + 100;
}
} // namespace
extern "C" __declspec(dllexport) int GuardInitialize() {
    if (IsDebuggerPresent())
        return -1;
    auto target = GetProcAddress(GetModuleHandleW(nullptr), "ProbeValue");
    if (!target)
        return -1;
    auto made = safetyhook::InlineHook::create(reinterpret_cast<void*>(target), reinterpret_cast<void*>(&value));
    if (!made)
        return -1;
    hook = new SafetyHookInline(std::move(*made));
    return 1;
}
