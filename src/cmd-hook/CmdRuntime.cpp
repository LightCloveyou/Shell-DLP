#include <windows.h>
#include <string>

namespace {
using PolicyEntry = int(__cdecl*)(void*, int);
PolicyEntry scan{};
HMODULE policyModule{};
struct LastError {
    DWORD value = GetLastError();
    ~LastError() {
        SetLastError(value);
    }
};
template <size_t N> bool Fail(const char (&message)[N]) {
    const auto error = GetStdHandle(STD_ERROR_HANDLE);
    DWORD written = 0;
    if (error && error != INVALID_HANDLE_VALUE)
        WriteFile(error, message, N - 1, &written, nullptr);
    return false;
}
bool Open(const wchar_t* directory) {
    if (scan)
        return true;
    const auto path = std::wstring(directory) + L"GuardCmdPolicy.dll";
    // Native AOT exports: no nethost, hostfxr, CoreCLR hosting, or runtime JIT.
    // Keep the library mapped for process lifetime; Native AOT DLLs do not
    // support FreeLibrary, even on an initialization failure.
    if (!policyModule)
        policyModule =
            LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!policyModule)
        return Fail("GuardCmdHooks: native policy DLL load failed.\r\n");
    const auto ready = reinterpret_cast<PolicyEntry>(GetProcAddress(policyModule, "GuardCmdPolicyReady"));
    const auto candidate = reinterpret_cast<PolicyEntry>(GetProcAddress(policyModule, "GuardCmdPolicyScan"));
    if (!ready || !candidate)
        return Fail("GuardCmdHooks: native policy exports missing.\r\n");
    if (ready(nullptr, 0) != 1)
        return Fail("GuardCmdHooks: policy initialization or configuration unavailable.\r\n");
    scan = candidate;
    return true;
}
} // namespace
extern "C" __declspec(dllexport) int __stdcall GuardOpenPolicy(const wchar_t* directory) {
    LastError restore;
    try {
        return directory && Open(directory) ? 1 : -1;
    } catch (...) {
        return -1;
    }
}
extern "C" __declspec(dllexport) int __stdcall GuardScanPolicy(void* frame, int length) {
    LastError restore;
    return scan ? scan(frame, length) : -1;
}
