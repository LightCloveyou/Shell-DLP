#include <string>
#include <vector>
namespace W {
#include <windows.h>
}
#include <coreclr_delegates.h>
#include <hostfxr.h>
#include <nethost.h>

namespace {
using W::DWORD;
using W::HANDLE;
using W::LONG_PTR;
component_entry_point_fn scan;
struct LastError {
    DWORD value = W::GetLastError();
    ~LastError() {
        W::SetLastError(value);
    }
};

template <class T> T Export(W::HMODULE module, const char* name) {
    return reinterpret_cast<T>(W::GetProcAddress(module, name));
}

W::HMODULE Load(const wchar_t* path) {
    return W::LoadLibraryExW(path, 0, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
}

template <size_t N> bool Fail(const char (&message)[N]) {
    const auto error = W::GetStdHandle(STD_ERROR_HANDLE);
    W::DWORD written = 0;
    if (error && error != INVALID_HANDLE_VALUE)
        W::WriteFile(error, message, N - 1, &written, 0);
    return false;
}
} // namespace

bool Open(const std::wstring& directory) {
    // The .NET runtime and policy load in the current cmd process. Nothing is spawned.
    const auto assembly = directory + L"GuardCmdPolicy.dll";
    const auto config = directory + L"GuardCmdPolicy.runtimeconfig.json";
    const auto resolver = Load((directory + L"nethost.dll").c_str());
    if (!resolver)
        return Fail("GuardCmdPin: missing nethost.dll; rebuild the Pintool.\r\n");
    const auto locate = Export<decltype(&get_hostfxr_path)>(resolver, "get_hostfxr_path");
    std::vector<wchar_t> runtime(32768);
    size_t capacity = runtime.size();
    get_hostfxr_parameters params{sizeof(params), assembly.c_str(), 0};
    const bool found = locate && locate(&runtime[0], &capacity, &params) == 0;
    W::FreeLibrary(resolver);
    if (!found)
        return Fail("GuardCmdPin: .NET x64 runtime discovery failed.\r\n");

    const auto library = Load(&runtime[0]);
    if (!library)
        return Fail("GuardCmdPin: runtime library load failed.\r\n");
    // Keep the runtime library loaded for as long as cmd can call the policy.
    const auto init =
        Export<hostfxr_initialize_for_runtime_config_fn>(library, "hostfxr_initialize_for_runtime_config");
    const auto get = Export<hostfxr_get_runtime_delegate_fn>(library, "hostfxr_get_runtime_delegate");
    const auto close = Export<hostfxr_close_fn>(library, "hostfxr_close");
    if (!init || !get || !close)
        return Fail("GuardCmdPin: runtime exports missing.\r\n");
    hostfxr_handle ctx = 0;
    if (init(config.c_str(), 0, &ctx) < 0 || !ctx) {
        if (ctx)
            close(ctx);
        return Fail("GuardCmdPin: policy runtime initialization failed.\r\n");
    }
    void* load = 0;
    const int status = get(ctx, hdt_load_assembly_and_get_function_pointer, &load);
    close(ctx);
    if (status != 0 || !load)
        return Fail("GuardCmdPin: runtime delegate unavailable.\r\n");

    const auto bind = reinterpret_cast<load_assembly_and_get_function_pointer_fn>(load);
    const wchar_t* type = L"PowerShell7Guard.CmdPolicy.Entry, GuardCmdPolicy";
    void* ready = 0;
    void* entry = 0;
    if (bind(assembly.c_str(), type, L"Ready", UNMANAGEDCALLERSONLY_METHOD, 0, &ready) != 0 || !ready ||
        bind(assembly.c_str(), type, L"Scan", UNMANAGEDCALLERSONLY_METHOD, 0, &entry) != 0 || !entry ||
        reinterpret_cast<component_entry_point_fn>(ready)(0, 0) != 1)
        return Fail("GuardCmdPin: policy component or configuration unavailable.\r\n");
    scan = reinterpret_cast<component_entry_point_fn>(entry);
    return true;
}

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
