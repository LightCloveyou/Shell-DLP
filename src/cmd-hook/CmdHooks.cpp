// Native SafetyHook adaptation of the existing CmdGate packet/policy semantics.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <safetyhook.hpp>
#include <mutex>
#include <cstdio>
#include "Paths.h"
#include "SiteBytes.h"
#include <cstring>
#include <string>
#include <vector>
#include <set>
#include <utility>
namespace {
using ADDRINT = uintptr_t;
using THREADID = DWORD;
using std::wstring;
const UINT32 MaxChars = 1048576, MaxPacket = 8388608;
const ADDRINT ParserRva = 0x589c, SubVarRva = 0x73c0, Collect = 0x6df0, LexHead = 0x4b132;
const ADDRINT BatchOpenReturn = 0xa88f, BatchSwitchReturn = 0xb2ff;
const ADDRINT DelayedFlag = 0x5bb4c, CurrentCP = 0x4b0d4, BatchState = 0x5bb38;
enum Origin { Startup = 1, Interactive = 2, Batch = 3, Call = 4 };
struct Edge {
    ADDRINT call;
    Origin origin;
};
const Edge edges[] = {{0x339bc, Startup}, {0x33b1c, Interactive}, {0xb154, Batch}, {0x1b813, Call}};
ADDRINT base, entry;
std::mutex serial;
UINT64 sequence;
wstring toolDir;
using ScanPolicy = int(__stdcall*)(void*, int);
ScanPolicy scanPolicy = nullptr;
extern "C" int __stdcall GuardOpenPolicy(const wchar_t*);
extern "C" int __stdcall GuardScanPolicy(void*, int);
#define require(x)                                                                                                     \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "GuardCmdHooks: check failed at line %d: %s\n", __LINE__, #x);                             \
            ExitProcess(125);                                                                                          \
        }                                                                                                              \
    } while (0)
struct LastError {
    DWORD value = GetLastError();
    ~LastError() {
        SetLastError(value);
    }
};
void warnBlocked() noexcept {
    // Only the no-execution branch calls this. No logger, stream formatting,
    // sensitive command text, or policy literal is initialized/emitted on allow.
    LastError restore;
    const HANDLE error = GetStdHandle(STD_ERROR_HANDLE);
    if (!error || error == INVALID_HANDLE_VALUE)
        return;
    DWORD mode = 0, written = 0;
    if (GetConsoleMode(error, &mode)) {
        constexpr wchar_t message[] =
            L"This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information.\r\n";
        if (WriteConsoleW(error, message, static_cast<DWORD>(sizeof(message) / sizeof(wchar_t) - 1), &written, nullptr))
            return;
    }
    // Redirected stderr is UTF-8 (/utf-8 at build time). An unavailable output
    // handle must never turn a denied command into an allowed command.
    constexpr char message[] =
        "This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information.\r\n";
    WriteFile(error, message, static_cast<DWORD>(sizeof(message) - 1), &written, nullptr);
}
struct PolicyLock {
    std::unique_lock<std::mutex> lock;
    explicit PolicyLock(THREADID) : lock(serial) {}
};
size_t safeCopy(void* to, const void* from, size_t count) {
    SIZE_T n = 0;
    ReadProcessMemory(GetCurrentProcess(), from, to, count, &n);
    return n;
}
template <class T> bool rd(ADDRINT a, T& v) {
    return a && safeCopy(&v, (void*)a, sizeof(v)) == sizeof(v);
}
template <class T> bool readImage(ADDRINT a, T& v) {
    SIZE_T n = 0;
    return ReadProcessMemory(GetCurrentProcess(), (const void*)a, &v, sizeof(v), &n) && n == sizeof(v);
}
bool wide(ADDRINT a, wstring& out, size_t bound = 8194) {
    out.clear();
    if (!a)
        return true;
    // Never cross a VM page in one copy; the final terminator can be on the last page.
    while (out.size() <= bound) {
        wchar_t tmp[128];
        size_t count = (4096 - (a & 4095)) / 2;
        if (!count)
            return false;
        if (count > 128)
            count = 128;
        if (count > bound + 1 - out.size())
            count = bound + 1 - out.size();
        size_t got = safeCopy(tmp, (void*)a, count * 2) / 2;
        if (!got)
            return false;
        size_t j = 0;
        while (j < got && tmp[j])
            ++j;
        out.append(tmp, j);
        if (j < got)
            return true;
        a += j * 2;
    }
    return false;
}
struct Packet {
    std::vector<char> b;
    bool ok = true;
    void add(const void* p, size_t n) {
        if (!ok || n > MaxPacket - b.size()) {
            ok = false;
            return;
        }
        if (n) {
            auto s = (const char*)p;
            b.insert(b.end(), s, s + n);
        }
    }
    void u(UINT32 n) {
        add(&n, 4);
    }
    void q(UINT64 n) {
        add(&n, 8);
    }
    void str(const wstring& s) {
        u(static_cast<UINT32>(s.size()));
        add(s.data(), s.size() * 2);
    }
};
struct Frame {
    UINT32 origin;
    UINT64 epoch;
    bool good = true;
    size_t chars = 0;
    std::vector<wstring> fragments;
    Frame(UINT32 o, UINT64 e) : origin(o), epoch(e) {}
};
struct ThreadState {
    UINT64 batchEpoch = 0;
    std::vector<Frame> parses;
};
ThreadState& state(THREADID) {
    thread_local ThreadState value;
    return value;
}
bool same(const wstring& a, const wstring& b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
wstring dir() {
    std::vector<wchar_t> b(32768);
    auto n = GetCurrentDirectoryW(32768, &b[0]);
    require(n && n < 32768);
    return wstring(&b[0], n);
}
wstring imagePath() {
    std::vector<wchar_t> b(32768);
    auto n = GetModuleFileNameW(0, &b[0], 32768);
    require(n && n < 32768);
    return wstring(&b[0], n);
}
void identify() {
    wchar_t expected[32768];
    require(GetFullPathNameW(GUARD_TARGET_PATH, 32768, expected, nullptr));
    require(same(imagePath(), expected));
    HMODULE self = nullptr;
    require(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(&identify), &self));
    wchar_t path[32768];
    require(GetModuleFileNameW(self, path, 32768));
    wstring dll(path);
    toolDir = dll.substr(0, dll.find_last_of(L'\\') + 1);
}
void validateImage() {
    // Runs after debugger detach, before the original executable entry point.
    identify();
    const ADDRINT module = base;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    require(module == (ADDRINT)GetModuleHandleW(0));
    require(readImage(module, dos) && dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 65536);
    require(readImage(module + dos.e_lfanew, nt) && nt.Signature == IMAGE_NT_SIGNATURE &&
            nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 && nt.FileHeader.TimeDateStamp == 0x0f287b86 &&
            nt.OptionalHeader.SizeOfImage == 0x6f000);
    const auto size = nt.OptionalHeader.SizeOfImage;
    const auto inImage = [&](DWORD offset, DWORD length) { return offset < size && length <= size - offset; };
    require(nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
            nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG &&
            inImage(nt.OptionalHeader.AddressOfEntryPoint, 1) &&
            entry == module + nt.OptionalHeader.AddressOfEntryPoint);
    const auto& debug = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    bool pdb = false;
    require(inImage(debug.VirtualAddress, debug.Size) && debug.Size <= 4096);
    const unsigned char cv[] = {0x52, 0x53, 0x44, 0x53, 0x61, 0x64, 0xd3, 0xe4, 0x80, 0x66, 0xf5, 0x64,
                                0x8c, 0x4f, 0x53, 0x09, 0x57, 0xd3, 0x79, 0x91, 1,    0,    0,    0};
    for (unsigned i = 0; i + sizeof(IMAGE_DEBUG_DIRECTORY) <= debug.Size; i += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        IMAGE_DEBUG_DIRECTORY item;
        require(readImage(module + debug.VirtualAddress + i, item));
        if (item.Type == IMAGE_DEBUG_TYPE_CODEVIEW && item.SizeOfData >= sizeof(cv) &&
            inImage(item.AddressOfRawData, sizeof(cv))) {
            unsigned char got[sizeof(cv)];
            if (readImage(module + item.AddressOfRawData, got) && !memcmp(got, cv, sizeof(cv)))
                pdb = true;
        }
    }
    require(pdb);
    auto call = [&](ADDRINT site, ADDRINT dest) {
        unsigned char op;
        INT32 rel;
        return readImage(module + site, op) && op == 0xe8 && readImage(module + site + 1, rel) &&
               site + 5 + rel == dest;
    };
    require(call(Collect, SubVarRva));
    for (auto& e : edges)
        require(call(e.call, ParserRva));
    for (auto& site : ExpectedSites) {
        unsigned char got[16];
        require(readImage(module + site.rva, got) && !memcmp(got, site.bytes, 16));
    }
}
void start(THREADID t, UINT32 kind) {
    LastError restore;
    require(scanPolicy);
    auto& s = state(t);
    require(s.parses.size() < 16);
    s.parses.push_back(Frame(kind, s.batchEpoch));
}
void batchBound(THREADID t, ADDRINT status) {
    if (static_cast<UINT32>(status) == 0)
        ++state(t).batchEpoch;
}
void collect(THREADID t) {
    auto& frames = state(t).parses;
    if (frames.empty() || !frames.back().good)
        return;
    LastError restore;
    auto& f = frames.back();
    wstring value;
    // FillBuf just selected LexBuffer+1. Only consume cmd's pre-expansion segment, never keyboard events.
    if (!wide(base + LexHead, value) || f.chars + value.size() > MaxChars || f.fragments.size() >= 16384) {
        f.good = false;
        return;
    }
    if (!value.empty()) {
        f.chars += value.size();
        f.fragments.push_back(value);
    }
}
bool keychar(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'_';
}
typedef std::set<wstring> Keys;
void addKey(Keys& keys, wstring k) {
    for (auto& c : k)
        if (c >= L'a' && c <= L'z')
            c -= L'a' - L'A';
    keys.insert(k);
}
void keysIn(const wstring& s, Keys& keys) {
    for (size_t i = 0; i < s.size() && keys.size() < 256; ++i) {
        if (s[i] != L'!')
            continue;
        size_t j = i + 1;
        while (j < s.size() && j - i <= 256 && keychar(s[j]))
            ++j;
        if (j > i + 1 && j < s.size() && s[j] == L'!') {
            addKey(keys, s.substr(i + 1, j - i - 1));
            i = j;
        }
    }
}
void env(Packet& p, const Keys& keys) {
    std::vector<std::pair<wstring, wstring>> found;
    std::vector<wchar_t> b(32768);
    size_t chars = 0;
    for (const auto& k : keys) {
        SetLastError(0);
        auto n = GetEnvironmentVariableW(k.c_str(), &b[0], 32768);
        if (!n && GetLastError() == ERROR_ENVVAR_NOT_FOUND)
            continue;
        if ((!n && GetLastError() != 0) || n >= 32768 || n > MaxChars - chars) {
            p.ok = false;
            return;
        }
        chars += n;
        found.push_back(std::make_pair(k, wstring(&b[0], n)));
    }
    p.u(static_cast<UINT32>(found.size()));
    for (auto& v : found) {
        p.str(v.first);
        p.str(v.second);
    }
}
bool header(Packet& p, UINT32 kind, bool complete, UINT32 cp, const wstring& batch, UINT64 epoch, UINT32 tid) {
    UINT8 delayed = 0;
    require(rd(base + DelayedFlag, delayed));
    if (!cp)
        cp = GetConsoleCP();
    p.q(++sequence);
    p.u(kind);
    p.u(tid);
    p.u(complete ? 1 : 0);
    p.u(delayed ? 1 : 0);
    p.u(cp ? cp : GetOEMCP());
    p.str(dir());
    p.str(batch);
    p.q(epoch);
    return delayed != 0;
}
struct Tree {
    Packet p;
    Keys& keys;
    std::set<ADDRINT> seen;
    explicit Tree(Keys& k) : keys(k) {}
    bool node(ADDRINT a, unsigned depth) {
        if (!a || depth > 64 || seen.size() >= 4096 || !seen.insert(a).second)
            return false;
        UINT32 type = 0, meta = 0;
        ADDRINT children[3] = {};
        UINT32 nc = 0;
        wstring head, tail;
        auto stringField = [&](unsigned slot, wstring& s) {
            ADDRINT v = 0;
            return rd(a + slot * 8, v) && wide(v, s);
        };
        auto child = [&](unsigned slot, bool optional = false) {
            ADDRINT v = 0;
            if (!rd(a + slot * 8, v))
                return false;
            if (v) {
                children[nc++] = v;
                return true;
            }
            return optional;
        };
        if (!rd(a, type))
            return false;
        switch (type) {
        case 0:
        case 45:
        case 52:
        case 53:
        case 54:
        case 55:
        case 57:
        case 58:
            if (!stringField(14, head) || !stringField(15, tail))
                return false;
            break;
        case 43:
            if (!stringField(14, head) || !stringField(15, tail) || !child(16) || !rd(a + 140, meta))
                return false;
            break;
        case 44:
            if (!stringField(14, head) || !child(15) || !child(16) || !child(18, true))
                return false;
            break;
        case 46:
        case 47:
        case 48:
        case 49:
        case 50:
            if (!child(14) || !child(15))
                return false;
            break;
        case 51:
        case 59:
            if (!child(14))
                return false;
            break;
        case 56:
            if (!stringField(14, head) || !child(15))
                return false;
            break;
        default:
            break; // Unknown kinds stay explicit; don't dereference unverified fields.
        }
        keysIn(head, keys);
        keysIn(tail, keys);
        p.u(type);
        p.u(meta);
        p.str(head);
        p.str(tail);
        // Only node kinds verified by UnBuild/UnDuRd to carry a redirect list.
        ADDRINT next = 0;
        if ((type == 0 || (type >= 45 && type <= 55) || type == 59) && !rd(a + 104, next))
            return false;
        Packet rr;
        UINT32 nr = 0;
        while (next) {
            UINT16 fd, op;
            UINT32 append;
            ADDRINT target, link;
            wstring dest;
            if (++nr > 64 || !rd(next, fd) || !rd(next + 24, op) || !rd(next + 20, append) || !rd(next + 8, target) ||
                !wide(target, dest) || !rd(next + 32, link))
                return false;
            rr.u(fd);
            rr.u(op == '<' ? 0 : append ? 2 : 1);
            rr.str(dest);
            next = link;
        }
        p.u(nr);
        if (!rr.b.empty())
            p.add(&rr.b[0], rr.b.size());
        p.u(nc);
        if (!rr.ok || !p.ok)
            return false;
        for (UINT32 i = 0; i < nc; i++)
            if (!node(children[i], depth + 1))
                return false;
        return true;
    }
};
ADDRINT finish(ADDRINT root, THREADID t, UINT32 kind) {
    auto& frames = state(t).parses;
    require(!frames.empty() && frames.back().origin == kind);
    Frame f(kind, frames.back().epoch);
    f.good = frames.back().good;
    f.fragments.swap(frames.back().fragments);
    frames.pop_back();
    if (!root || root == 1 || root == ~ADDRINT(0))
        return root; // native syntax/EOF/no-command outcomes
    LastError restore;
    const auto tid = static_cast<UINT32>(GetCurrentThreadId());
    Keys keys;
    Tree tree(keys);
    bool good = f.good && !f.fragments.empty() && tree.node(root, 0);
    UINT32 cp = 0;
    wstring batch;
    if (kind == Batch) { // FillBuf decodes batch files using cmd's CurrentCP.
        ADDRINT b, path;
        require(rd(base + CurrentCP, cp) && rd(base + BatchState, b) && rd(b, path) && wide(path, batch, 32767));
    }
    Packet p;
    bool delayed;
    {
        PolicyLock lock(t);
        delayed = header(p, kind, good, cp, batch, kind == Batch ? f.epoch : 0, tid);
    }
    if (!delayed || !good)
        keys.clear();
    p.u(static_cast<UINT32>(f.fragments.size()));
    for (auto& s : f.fragments)
        p.str(s);
    env(p, keys);
    if (good)
        p.add(&tree.p.b[0], tree.p.b.size());
    require(p.ok && !p.b.empty());
    int verdict = scanPolicy(p.b.data(), static_cast<int>(p.b.size()));
    require(verdict == 1 || verdict == 2);
    if (verdict == 1)
        return root;
    warnBlocked();
    // Use only existing caller-specific no-execution outcomes: retry interactive,
    // no startup tree, end this batch, or fail this CALL expansion.
    if (kind == Batch)
        return ~ADDRINT(0);
    if (kind == Startup)
        return 0;
    return 1;
}
// Each callback is exception-contained: nothing unwinds across a generated stub.
template <Origin Kind, bool After> void parserHook(SafetyHookContext& context) {
    LastError restore;
    try {
        if constexpr (After)
            context.rax = finish(context.rax, GetCurrentThreadId(), Kind);
        else
            start(GetCurrentThreadId(), Kind);
    } catch (...) {
        ExitProcess(125);
    }
}
void collectHook(SafetyHookContext&) {
    LastError restore;
    try {
        collect(GetCurrentThreadId());
    } catch (...) {
        ExitProcess(125);
    }
}
void batchHook(SafetyHookContext& c) {
    LastError restore;
    try {
        batchBound(GetCurrentThreadId(), c.rax);
    } catch (...) {
        ExitProcess(125);
    }
}
struct Site {
    ADDRINT rva;
    safetyhook::MidHookFn fn;
};
const Site sites[] = {{0x339bc, parserHook<Startup, false>},
                      {0x339c1, parserHook<Startup, true>},
                      {0x33b1c, parserHook<Interactive, false>},
                      {0x33b21, parserHook<Interactive, true>},
                      {0xb154, parserHook<Batch, false>},
                      {0xb159, parserHook<Batch, true>},
                      {0x1b813, parserHook<Call, false>},
                      {0x1b818, parserHook<Call, true>},
                      {Collect, collectHook},
                      {BatchOpenReturn, batchHook},
                      {BatchSwitchReturn, batchHook}};
} // namespace
extern "C" __declspec(dllexport) int __stdcall GuardInitialize() {
    LastError restore;
    try {
        base = reinterpret_cast<ADDRINT>(GetModuleHandleW(nullptr));
        const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        entry = base + nt->OptionalHeader.AddressOfEntryPoint;
        validateImage();
        if (GuardOpenPolicy(toolDir.c_str()) != 1)
            return -1;
        scanPolicy = GuardScanPolicy;
        // Process-lifetime ownership: unloading this DLL would invalidate live hooks.
        // Prepare every trampoline first, reject overlap, then enable as a transaction.
        auto pending = std::make_unique<std::vector<SafetyHookMid>>();
        for (auto& site : sites) {
            auto hook = safetyhook::MidHook::create(reinterpret_cast<void*>(base + site.rva), site.fn,
                                                    safetyhook::MidHook::StartDisabled);
            if (!hook) {
                fprintf(stderr, "GuardCmdHooks: prepare RVA 0x%llx failed\n",
                        static_cast<unsigned long long>(site.rva));
                return -1;
            }
            auto begin = hook->target_address(), end = begin + hook->original_bytes().size();
            for (auto& prior : *pending) {
                auto p = prior.target_address();
                if (begin < p + prior.original_bytes().size() && p < end)
                    return -1;
            }
            pending->push_back(std::move(*hook));
        }
        for (auto& hook : *pending) {
            if (!hook.enable())
                return -1;
            // Require the 5-byte near-jump form, not the 14-byte fallback.
            if (*hook.target() != 0xe9)
                return -1;
        }
        if (!FlushInstructionCache(GetCurrentProcess(), nullptr, 0))
            return -1;
        pending.release();
        return 1;
    } catch (...) {
        return -1;
    }
}
