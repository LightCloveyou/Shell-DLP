#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <map>
#include <string>
#include "Relocate.h"

namespace {
using bootstrap::Bytes;
using Address = uintptr_t;
// A debugger-free waiter is still necessary for shared-console applications:
// otherwise the parent shell resumes reading the very same console input queue.
BOOL WINAPI waitControlHandler(DWORD event) {
    return event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT;
}
struct ConsoleState {
    struct Mode {
        HANDLE handle;
        DWORD value;
        bool valid;
    };
    Mode modes[3]{};
    UINT inputCP = GetConsoleCP(), outputCP = GetConsoleOutputCP();
    bool handler = false;
    ConsoleState() {
        const DWORD ids[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
        for (size_t i = 0; i < 3; ++i) {
            modes[i].handle = GetStdHandle(ids[i]);
            modes[i].valid = GetConsoleMode(modes[i].handle, &modes[i].value) != FALSE;
        }
    }
    ~ConsoleState() {
        // Only restore after the child exits (or startup has been aborted).
        if (inputCP)
            SetConsoleCP(inputCP);
        if (outputCP)
            SetConsoleOutputCP(outputCP);
        for (auto& mode : modes)
            if (mode.valid)
                SetConsoleMode(mode.handle, mode.value);
        if (handler)
            SetConsoleCtrlHandler(waitControlHandler, FALSE);
    }
};
[[noreturn]] void fail(const char* message) {
    throw std::runtime_error(std::string(message) + " (Win32=" + std::to_string(GetLastError()) + ")");
}
void check(bool ok, const char* message) {
    if (!ok)
        fail(message);
}
template <class T> T read(HANDLE process, Address address) {
    T value{};
    SIZE_T n{};
    check(ReadProcessMemory(process, reinterpret_cast<void*>(address), &value, sizeof(value), &n) && n == sizeof(value),
          "ReadProcessMemory");
    return value;
}
Bytes readBytes(HANDLE p, Address a, size_t size) {
    Bytes bytes(size);
    SIZE_T n{};
    check(ReadProcessMemory(p, reinterpret_cast<void*>(a), bytes.data(), size, &n) && n == size, "read bytes");
    return bytes;
}
void write(HANDLE p, Address a, const Bytes& bytes) {
    SIZE_T n{};
    check(WriteProcessMemory(p, reinterpret_cast<void*>(a), bytes.data(), bytes.size(), &n) && n == bytes.size(),
          "WriteProcessMemory");
    check(readBytes(p, a, bytes.size()) == bytes, "remote write verification");
}
IMAGE_NT_HEADERS64 headers(HANDLE p, Address base) {
    auto dos = read<IMAGE_DOS_HEADER>(p, base);
    check(dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 65536, "DOS header");
    auto nt = read<IMAGE_NT_HEADERS64>(p, base + dos.e_lfanew);
    check(nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
              nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC,
          "x64 PE required");
    return nt;
}
std::wstring lower(std::wstring s) {
    for (auto& c : s)
        c = static_cast<wchar_t>(towlower(c));
    return s;
}
std::wstring fileName(HANDLE file) {
    wchar_t path[32768];
    auto n = GetFinalPathNameByHandleW(file, path, 32768, FILE_NAME_NORMALIZED);
    check(n && n < 32768, "module filename");
    return lower(std::filesystem::path(std::wstring(path, n)).filename().wstring());
}
struct Module {
    Address base;
    IMAGE_NT_HEADERS64 nt;
};
using Modules = std::map<std::wstring, Module>;
Address remoteApi(const Modules& modules, const char* name) {
    auto function = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), name);
    check(function != nullptr, "local API");
    HMODULE owner{};
    check(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCWSTR>(function), &owner),
          "API owner");
    wchar_t path[32768];
    check(GetModuleFileNameW(owner, path, 32768) != 0, "API owner filename");
    const auto it = modules.find(lower(std::filesystem::path(path).filename().wstring()));
    check(it != modules.end(), "remote API owner not mapped");
    const auto local = headers(GetCurrentProcess(), reinterpret_cast<Address>(owner));
    check(local.FileHeader.TimeDateStamp == it->second.nt.FileHeader.TimeDateStamp &&
              local.OptionalHeader.SizeOfImage == it->second.nt.OptionalHeader.SizeOfImage,
          "API image identity");
    auto rva = reinterpret_cast<Address>(function) - reinterpret_cast<Address>(owner);
    check(rva < local.OptionalHeader.SizeOfImage, "API RVA");
    return it->second.base + rva; // Never assume identical ASLR bases across processes.
}
Address allocateNear(HANDLE process, Address imageBase, Address patch) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const Address step = si.dwAllocationGranularity;
    const Address lo = std::max<Address>(step, patch > 0x7fff0000ULL ? patch - 0x7fff0000ULL : step);
    const Address hi =
        std::min<Address>(reinterpret_cast<Address>(si.lpMaximumApplicationAddress), imageBase + 0x7fff0000ULL);
    for (Address distance = step; distance < 0x7fff0000ULL; distance += step) {
        for (auto at : {((patch & ~(step - 1)) + distance), ((patch & ~(step - 1)) - distance)}) {
            if (at >= lo && at <= hi) {
                if (auto p = VirtualAllocEx(process, reinterpret_cast<void*>(at), 4096, MEM_RESERVE | MEM_COMMIT,
                                            PAGE_EXECUTE_READWRITE))
                    return reinterpret_cast<Address>(p);
            }
        }
    }
    for (Address at = (lo + step - 1) & ~(step - 1); at < hi;) {
        MEMORY_BASIC_INFORMATION info{};
        check(VirtualQueryEx(process, reinterpret_cast<void*>(at), &info, sizeof(info)) == sizeof(info),
              "VirtualQueryEx");
        auto end = reinterpret_cast<Address>(info.BaseAddress) + info.RegionSize;
        if (info.State == MEM_FREE && end - at >= 4096) {
            if (auto p = VirtualAllocEx(process, reinterpret_cast<void*>(at), 4096, MEM_RESERVE | MEM_COMMIT,
                                        PAGE_EXECUTE_READWRITE))
                return reinterpret_cast<Address>(p);
        }
        check(end > at, "VM region overflow");
        at = (end + step - 1) & ~(step - 1);
    }
    fail("no near trampoline page");
}
struct Emitter {
    Bytes b;
    void op(std::initializer_list<uint8_t> x) {
        b.insert(b.end(), x);
    }
    void imm64(Address value) {
        auto p = reinterpret_cast<uint8_t*>(&value);
        b.insert(b.end(), p, p + 8);
    }
    void movRax(Address x) {
        op({0x48, 0xb8});
        imm64(x);
    }
    void movRcx(Address x) {
        op({0x48, 0xb9});
        imm64(x);
    }
    void call(Address x) {
        movRax(x);
        op({0xff, 0xd0});
    }
    size_t branch(uint8_t condition) {
        op({0x0f, condition});
        auto at = b.size();
        bootstrap::append32(b, 0);
        return at;
    }
    void bind(size_t field, size_t target) {
        auto d = bootstrap::rel32(field + 4, target);
        memcpy(b.data() + field, &d, 4);
    }
};
Bytes bootstrapCode(Address page, Address entry, const bootstrap::Prologue& prologue, Address load, Address get,
                    Address exitProcess, const std::wstring& dll) {
    Emitter e;
    // Save flags and all GPRs, then x87/MXCSR/XMM0..15. No AVX code is emitted.
    e.op({0x9c, 0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57});
    for (uint8_t i = 0; i < 8; ++i)
        e.op({0x41, static_cast<uint8_t>(0x50 + i)});
    e.op({0x49, 0x89, 0xe4, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x81, 0xec, 0x20, 0x02, 0x00,
          0x00});                                     // r12=rsp; align; shadow + FXSAVE
    e.op({0x48, 0x0f, 0xae, 0x44, 0x24, 0x20, 0xfc}); // fxsave64 [rsp+32]; cld
    e.movRcx(page + 2048);
    e.op({0x31, 0xd2, 0x41, 0xb8, 0x00, 0x09, 0x00, 0x00}); // secure DLL search flags 0x900
    e.call(load);
    e.op({0x48, 0x85, 0xc0});
    auto noDll = e.branch(0x84);
    e.op({0x48, 0x89, 0xc1, 0x48, 0xba});
    e.imm64(page + 1024);
    e.call(get);
    e.op({0x48, 0x85, 0xc0});
    auto noExport = e.branch(0x84);
    e.op({0xff, 0xd0, 0x83, 0xf8, 0x01});
    auto failed = e.branch(0x85);                                 // GuardInitialize() == 1
    e.op({0x48, 0x0f, 0xae, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0xe4}); // fxrstor64; rsp=r12
    for (int i = 7; i >= 0; --i)
        e.op({0x41, static_cast<uint8_t>(0x58 + i)});
    e.op({0x5f, 0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x58, 0x9d});
    auto relocated = prologue.relocate(entry, page + e.b.size());
    e.b.insert(e.b.end(), relocated.begin(), relocated.end());
    auto failure = e.b.size();
    e.bind(noDll, failure);
    e.bind(noExport, failure);
    e.bind(failed, failure);
    e.movRcx(125);
    e.call(exitProcess);
    e.op({0x0f, 0x0b});
    check(e.b.size() < 1024 && (dll.size() + 1) * 2 <= 2048, "bootstrap page capacity");
    e.b.resize(4096, 0);
    memcpy(e.b.data() + 1024, "GuardInitialize", 16);
    memcpy(e.b.data() + 2048, dll.c_str(), (dll.size() + 1) * sizeof(wchar_t));
    return e.b;
}
// Locate the untouched command tail: preserve Bash command strings and quotes; do
// not reconstruct its arguments from CRT argv (that loses quotes and empty args).
const wchar_t* skipArgument(const wchar_t* p) {
    while (*p == L' ' || *p == L'\t')
        ++p;
    bool quoted = false;
    while (*p && (quoted || (*p != L' ' && *p != L'\t'))) {
        unsigned slashes = 0;
        while (*p == L'\\') {
            ++slashes;
            ++p;
        }
        if (*p == L'"') {
            if (!(slashes & 1))
                quoted = !quoted;
            ++p;
        } else if (*p && (quoted || (*p != L' ' && *p != L'\t')))
            ++p;
    }
    return p;
}
} // namespace
int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        fwprintf(stderr, L"Usage: bash-loader.exe \"target.exe\" [original arguments]\n");
        return 2;
    }
    PROCESS_INFORMATION pi{};
    bool pending = false, attached = false, patched = false;
    // Keep debug-event process/thread handles valid until detach. Windows also
    // maintains debugger bookkeeping for these handles; pi owns separate ones.
    HANDLE debugProcess{};
    std::map<DWORD, HANDLE> debugThreads;
    auto closeDebugHandles = [&] {
        for (auto& [id, h] : debugThreads)
            if (h && h != pi.hThread)
                CloseHandle(h);
        debugThreads.clear();
        if (debugProcess && debugProcess != pi.hProcess)
            CloseHandle(debugProcess);
        debugProcess = nullptr;
    };
    DEBUG_EVENT event{};
    Address entry = 0, page = 0;
    Bytes original;
    DWORD oldProtect = 0;
    ConsoleState console;
    try {
        wchar_t full[32768], self[32768];
        auto n = GetFullPathNameW(argv[1], 32768, full, nullptr);
        check(n && n < 32768, "target path");
        check(GetModuleFileNameW(nullptr, self, 32768) != 0, "loader path");
        auto dll = (std::filesystem::path(self).parent_path() / L"GuardBashHooks.dll").wstring();
        check(GetFileAttributesW(dll.c_str()) != INVALID_FILE_ATTRIBUTES, "GuardBashHooks.dll missing");
        // Use a process-local handler, NOT SetConsoleCtrlHandler(nullptr,TRUE):
        // the latter's ignore-Ctrl+C flag would be inherited by the child.
        check(SetConsoleCtrlHandler(waitControlHandler, TRUE), "install wait control handler");
        console.handler = true;
        std::wstring command = L"\"" + std::wstring(full) + L"\"" + skipArgument(skipArgument(GetCommandLineW()));
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        // Required for IFEO debugger dispatch: do not launch recursively through IFEO.
        check(CreateProcessW(full, command.data(), nullptr, nullptr, TRUE, DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr,
                             &si, &pi),
              "CreateProcessW DEBUG_ONLY_THIS_PROCESS");
        attached = true;
        Modules modules;
        Address base = 0;
        IMAGE_NT_HEADERS64 mainNt{};
        const auto deadline = GetTickCount64() + 15000;
        for (;;) {
            check(GetTickCount64() < deadline, "loader breakpoint timeout");
            if (!WaitForDebugEvent(&event, 1000)) {
                if (GetLastError() == ERROR_SEM_TIMEOUT)
                    continue;
                fail("WaitForDebugEvent");
            }
            pending = true;
            DWORD status = DBG_CONTINUE;
            if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
                debugProcess = event.u.CreateProcessInfo.hProcess;
                debugThreads[event.dwThreadId] = event.u.CreateProcessInfo.hThread;
                base = reinterpret_cast<Address>(event.u.CreateProcessInfo.lpBaseOfImage);
                mainNt = headers(pi.hProcess, base);
                check(mainNt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
                          mainNt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size == 0,
                      "TLS-bearing main image needs earlier initialization");
                entry = base + mainNt.OptionalHeader.AddressOfEntryPoint;
                check(mainNt.OptionalHeader.AddressOfEntryPoint &&
                          mainNt.OptionalHeader.AddressOfEntryPoint + 32 < mainNt.OptionalHeader.SizeOfImage,
                      "entry RVA");
                if (event.u.CreateProcessInfo.hFile)
                    CloseHandle(event.u.CreateProcessInfo.hFile);
            } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
                auto& info = event.u.LoadDll;
                if (info.hFile) {
                    auto b = reinterpret_cast<Address>(info.lpBaseOfDll);
                    auto name = fileName(info.hFile);
                    CloseHandle(info.hFile);
                    modules[name] = {b, headers(pi.hProcess, b)};
                }
            } else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
                debugThreads[event.dwThreadId] = event.u.CreateThread.hThread;
            } else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
                debugThreads.erase(event.dwThreadId); // ContinueDebugEvent closes this handle.
            } else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                fail("target exited before initial breakpoint");
            } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                auto& ex = event.u.Exception;
                auto ntdll = modules.find(L"ntdll.dll");
                auto address = reinterpret_cast<Address>(ex.ExceptionRecord.ExceptionAddress);
                if (ex.dwFirstChance && ex.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT &&
                    event.dwThreadId == pi.dwThreadId && ntdll != modules.end() && address >= ntdll->second.base &&
                    address < ntdll->second.base + ntdll->second.nt.OptionalHeader.SizeOfImage) {
                    check(entry != 0, "missing main module");
                    bootstrap::Prologue prologue(readBytes(pi.hProcess, entry, 32));
                    original = prologue.original;
                    page = allocateNear(pi.hProcess, base, entry);
                    auto code =
                        bootstrapCode(page, entry, prologue, remoteApi(modules, "LoadLibraryExW"),
                                      remoteApi(modules, "GetProcAddress"), remoteApi(modules, "ExitProcess"), dll);
                    write(pi.hProcess, page, code);
                    DWORD previous{};
                    check(VirtualProtectEx(pi.hProcess, reinterpret_cast<void*>(page), 4096, PAGE_EXECUTE_READ,
                                           &previous),
                          "protect trampoline RX");
                    check(FlushInstructionCache(pi.hProcess, reinterpret_cast<void*>(page), 4096), "flush trampoline");
                    Bytes patch;
                    bootstrap::jump(patch, entry, page);
                    patch.resize(original.size(), 0x90);
                    check(VirtualProtectEx(pi.hProcess, reinterpret_cast<void*>(entry), patch.size(),
                                           PAGE_EXECUTE_READWRITE, &oldProtect),
                          "protect entry");
                    patched = true;
                    write(pi.hProcess, entry, patch);
                    check(VirtualProtectEx(pi.hProcess, reinterpret_cast<void*>(entry), patch.size(), oldProtect,
                                           &previous),
                          "restore entry protection");
                    check(FlushInstructionCache(pi.hProcess, reinterpret_cast<void*>(entry), patch.size()),
                          "flush entry");
                    // Balance the event while the main thread remains explicitly suspended.
                    // Thus entry bootstrap and user code first execute AFTER detachment.
                    check(SuspendThread(pi.hThread) != DWORD(-1), "suspend before detach");
                    check(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE),
                          "continue initial breakpoint");
                    pending = false;
                    check(DebugSetProcessKillOnExit(FALSE), "DebugSetProcessKillOnExit(FALSE)");
                    check(DebugActiveProcessStop(pi.dwProcessId), "DebugActiveProcessStop");
                    attached = false;
                    check(ResumeThread(pi.hThread) != DWORD(-1), "resume detached target");

                    closeDebugHandles();
                    CloseHandle(pi.hThread);
                    pi.hThread = nullptr;
                    // No debug loop, polling, or input forwarding after detach.
                    // Keep PowerShell blocked on this console executable until
                    // Bash is finished; the original 32-bit exit status survives.
                    check(WaitForSingleObject(pi.hProcess, INFINITE) == WAIT_OBJECT_0, "wait for detached target");
                    DWORD exitCode{};
                    check(GetExitCodeProcess(pi.hProcess, &exitCode), "target exit status");
                    CloseHandle(pi.hProcess);
                    pi.hProcess = nullptr;
                    return static_cast<int>(exitCode);
                }
                status = DBG_EXCEPTION_NOT_HANDLED;
            }
            check(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status), "ContinueDebugEvent");
            pending = false;
        }
    } catch (const std::exception& error) {
        fprintf(stderr, "loader: %s\n", error.what());
        // No half-configured target is released. Roll back a partial entry write
        // while stopped, then terminate this newly created child only.
        if (pi.hProcess) {
            if (pending && patched) {
                DWORD p{};
                SIZE_T n{};
                VirtualProtectEx(pi.hProcess, reinterpret_cast<void*>(entry), original.size(), PAGE_EXECUTE_READWRITE,
                                 &p);
                WriteProcessMemory(pi.hProcess, reinterpret_cast<void*>(entry), original.data(), original.size(), &n);
                VirtualProtectEx(pi.hProcess, reinterpret_cast<void*>(entry), original.size(), oldProtect, &p);
                FlushInstructionCache(pi.hProcess, reinterpret_cast<void*>(entry), original.size());
            }
            TerminateProcess(pi.hProcess, 125);
            if (pending)
                ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
            if (attached)
                DebugActiveProcessStop(pi.dwProcessId);
            closeDebugHandles();
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return 125;
    }
}
