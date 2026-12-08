// Pin loads this tool at launch. It instruments only the identified workspace cmd
// in JIT mode; it does not modify cmd.exe on disk or attach to an existing shell.
#include "pin.H"
#include <cstring>
#include <string>
#include <vector>
#include <set>
#include <utility>
namespace W {
#include <windows.h>
}
namespace {
using std::wstring;
using W::DWORD;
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
TLS_KEY key;
PIN_LOCK serial;
UINT64 sequence;
wstring toolDir;
AFUNPTR scanPolicy = 0;
#define require(x)                                                                                                     \
    do {                                                                                                               \
        if (!(x))                                                                                                      \
            PIN_ExitProcess(125);                                                                                      \
    } while (0)
struct LastError {
    DWORD value = W::GetLastError();
    ~LastError() {
        W::SetLastError(value);
    }
};
struct PolicyLock {
    explicit PolicyLock(THREADID t) {
        PIN_GetLock(&serial, t + 1);
    }
    ~PolicyLock() {
        PIN_ReleaseLock(&serial);
    }
};
template <class T> bool rd(ADDRINT a, T& v) {
    return a && PIN_SafeCopy(&v, (void*)a, sizeof(v)) == sizeof(v);
}
template <class T> bool readImage(ADDRINT a, T& v) {
    W::SIZE_T n = 0;
    return W::ReadProcessMemory(W::GetCurrentProcess(), (const void*)a, &v, sizeof(v), &n) && n == sizeof(v);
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
        size_t got = PIN_SafeCopy(tmp, (void*)a, count * 2) / 2;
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
ThreadState& state(THREADID t) {
    auto* s = static_cast<ThreadState*>(PIN_GetThreadData(key, t));
    require(s);
    return *s;
}
void threadStart(THREADID t, CONTEXT*, INT32, void*) {
    require(PIN_SetThreadData(key, new ThreadState, t));
}
void threadEnd(THREADID t, const CONTEXT*, INT32, void*) {
    delete &state(t);
}
bool same(const wstring& a, const wstring& b) {
    return W::CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
wstring dir() {
    std::vector<wchar_t> b(32768);
    auto n = W::GetCurrentDirectoryW(32768, &b[0]);
    require(n && n < 32768);
    return wstring(&b[0], n);
}
wstring imagePath() {
    std::vector<wchar_t> b(32768);
    auto n = W::GetModuleFileNameW(0, &b[0], 32768);
    require(n && n < 32768);
    return wstring(&b[0], n);
}
void identify() {
    // The tool must be the project build; do not accept an arbitrary cmd image.
    const char* name = PIN_ToolFullPath();
    require(name && *name);
    std::vector<wchar_t> b(32768), full(32768);
    require(W::MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, name, -1, &b[0], 32768) > 0);
    auto n = W::GetFullPathNameW(&b[0], 32768, &full[0], 0);
    require(n && n < 32768);
    wstring tool(&full[0], n), suffix = L"\\build\\cmdguard\\tool\\GuardCmdPin.dll";
    require(tool.size() > suffix.size() && same(tool.substr(tool.size() - suffix.size()), suffix));
    require(same(imagePath(), tool.substr(0, tool.size() - suffix.size()) + L"\\shell\\cmd.exe"));
    toolDir = tool.substr(0, tool.find_last_of(L'\\') + 1);
}
void image(IMG im, void*) {
    if (IMG_IsMainExecutable(im)) {
        require(!base);
        base = IMG_LowAddress(im);
        entry = IMG_EntryAddress(im);
    }
}
void validateImage() {
    // Validate after mapping, before releasing application threads. Use a
    // same-process PE read here; PIN_SafeCopy is reserved for running cmd callbacks.
    identify();
    const ADDRINT module = base;
    W::IMAGE_DOS_HEADER dos;
    W::IMAGE_NT_HEADERS64 nt;
    require(module == (ADDRINT)W::GetModuleHandleW(0));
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
    for (unsigned i = 0; i + sizeof(W::IMAGE_DEBUG_DIRECTORY) <= debug.Size; i += sizeof(W::IMAGE_DEBUG_DIRECTORY)) {
        W::IMAGE_DEBUG_DIRECTORY entry;
        require(readImage(module + debug.VirtualAddress + i, entry));
        if (entry.Type == IMAGE_DEBUG_TYPE_CODEVIEW && entry.SizeOfData >= sizeof(cv) &&
            inImage(entry.AddressOfRawData, sizeof(cv))) {
            unsigned char got[sizeof(cv)];
            if (readImage(module + entry.AddressOfRawData, got) && !memcmp(got, cv, sizeof(cv)))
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
}
void ready(void*) {
    require(base);
    validateImage();
}
void initialize(const CONTEXT* context, THREADID t) {
    LastError restore;
    if (scanPolicy)
        return;
    // Load and invoke a normal Windows DLL in the application's native context
    // instead of running CoreCLR against the Pintool CRT's thread state.
    const auto runtime = toolDir + L"GuardCmdRuntime.dll";
    CALL_APPLICATION_FUNCTION_PARAM native = {};
    native.native = 1;
    W::HMODULE dll = 0;
    PIN_CallApplicationFunction(
        context, t, CALLINGSTD_DEFAULT, AFUNPTR(W::LoadLibraryExW), &native, PIN_PARG(W::HMODULE), &dll,
        PIN_PARG(const wchar_t*), runtime.c_str(), PIN_PARG(W::HANDLE), static_cast<W::HANDLE>(0), PIN_PARG(DWORD),
        static_cast<DWORD>(LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32), PIN_PARG_END());
    require(dll);
    const auto open = AFUNPTR(W::GetProcAddress(dll, "GuardOpenPolicy"));
    const auto scan = AFUNPTR(W::GetProcAddress(dll, "GuardScanPolicy"));
    require(open && scan);
    int status = -1;
    PIN_CallApplicationFunction(context, t, CALLINGSTD_DEFAULT, open, &native, PIN_PARG(int), &status,
                                PIN_PARG(const wchar_t*), toolDir.c_str(), PIN_PARG_END());
    require(status == 1);
    scanPolicy = scan;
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
        W::SetLastError(0);
        auto n = W::GetEnvironmentVariableW(k.c_str(), &b[0], 32768);
        if (!n && W::GetLastError() == ERROR_ENVVAR_NOT_FOUND)
            continue;
        if ((!n && W::GetLastError() != 0) || n >= 32768 || n > MaxChars - chars) {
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
        cp = W::GetConsoleCP();
    p.q(++sequence);
    p.u(kind);
    p.u(tid);
    p.u(complete ? 1 : 0);
    p.u(delayed ? 1 : 0);
    p.u(cp ? cp : W::GetOEMCP());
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
ADDRINT finish(ADDRINT root, THREADID t, UINT32 kind, const CONTEXT* context) {
    auto& frames = state(t).parses;
    require(!frames.empty() && frames.back().origin == kind);
    Frame f(kind, frames.back().epoch);
    f.good = frames.back().good;
    f.fragments.swap(frames.back().fragments);
    frames.pop_back();
    if (!root || root == 1 || root == ~ADDRINT(0))
        return root; // native syntax/EOF/no-command outcomes
    LastError restore;
    const auto tid = static_cast<UINT32>(PIN_GetTid());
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
    CALL_APPLICATION_FUNCTION_PARAM native = {};
    native.native = 1;
    int verdict = -1;
    PIN_CallApplicationFunction(context, t, CALLINGSTD_DEFAULT, scanPolicy, &native, PIN_PARG(int), &verdict,
                                PIN_PARG(void*), static_cast<void*>(&p.b[0]), PIN_PARG(int),
                                static_cast<int>(p.b.size()), PIN_PARG_END());
    require(verdict == 1 || verdict == 2);
    if (verdict == 1)
        return root;
    // Use only existing caller-specific no-execution outcomes: retry interactive,
    // no startup tree, end this batch, or fail this CALL expansion.
    if (kind == Batch)
        return ~ADDRINT(0);
    if (kind == Startup)
        return 0;
    return 1;
}
void instrument(INS i, void*) {
    ADDRINT a = INS_Address(i);
    if (a == entry && entry) {
        INS_InsertCall(i, IPOINT_BEFORE, AFUNPTR(initialize), IARG_CONST_CONTEXT, IARG_THREAD_ID, IARG_END);
        return;
    }
    if (!base || a < base || a - base > 0x33b21)
        return;
    ADDRINT r = a - base;
    if (r == BatchOpenReturn || r == BatchSwitchReturn) {
        INS_InsertCall(i, IPOINT_BEFORE, AFUNPTR(batchBound), IARG_THREAD_ID, IARG_REG_VALUE, REG_RAX, IARG_END);
        return;
    }
    if (r == Collect) {
        require(INS_IsDirectCall(i) && INS_DirectControlFlowTargetAddress(i) == base + SubVarRva);
        INS_InsertCall(i, IPOINT_BEFORE, AFUNPTR(collect), IARG_THREAD_ID, IARG_END);
        return;
    }
    for (auto& e : edges) {
        if (r == e.call) {
            require(INS_IsDirectCall(i) && INS_Size(i) == 5 &&
                    INS_DirectControlFlowTargetAddress(i) == base + ParserRva);
            INS_InsertCall(i, IPOINT_BEFORE, AFUNPTR(start), IARG_THREAD_ID, IARG_UINT32, e.origin, IARG_END);
            return;
        }
        if (r == e.call + 5) {
            INS_InsertCall(i, IPOINT_BEFORE, AFUNPTR(finish), IARG_REG_VALUE, REG_RAX, IARG_THREAD_ID, IARG_UINT32,
                           e.origin, IARG_CONST_CONTEXT, IARG_RETURN_REGS, REG_RAX, IARG_END);
            return;
        }
    }
}
} // namespace
int main(int argc, char** argv) {
    if (PIN_Init(argc, argv) || PIN_IsProbeMode())
        return 125;
    PIN_InitLock(&serial);
    key = PIN_CreateThreadDataKey(0);
    require(key != INVALID_TLS_KEY);
    PIN_AddThreadStartFunction(threadStart, 0);
    PIN_AddThreadFiniFunction(threadEnd, 0);
    IMG_AddInstrumentFunction(image, 0);
    INS_AddInstrumentFunction(instrument, 0);
    PIN_AddApplicationStartFunction(ready, 0);
    PIN_StartProgram();
    return 125;
}
