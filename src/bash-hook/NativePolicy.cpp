#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "NativePolicy.h"
#include "Paths.h"
#include <bcrypt.h>
#pragma warning(push)
#pragma warning(disable : 5311) // Fixed upstream header uses pre-C++23 literal spelling.
#include <toml.hpp>
#pragma warning(pop)
#include <algorithm>
#include <array>
#include <filesystem>
#include <stdexcept>
#include <cctype>

namespace guard {
namespace {
struct Rule {
    bool block;
    std::vector<std::string> texts;
    std::vector<std::wstring> files, folders;
};
std::vector<Rule> rules;
bool missingBlock = false;
struct Handle {
    HANDLE h;
    ~Handle() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};
std::wstring canonical(const std::wstring& path) {
    wchar_t full[32768];
    auto n = GetFullPathNameW(path.c_str(), 32768, full, nullptr);
    if (!n || n >= 32768)
        throw std::runtime_error("path normalization failed");
    std::wstring out(full, n);
    Handle h{CreateFileW(out.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    if (h.h != INVALID_HANDLE_VALUE) {
        n = GetFinalPathNameByHandleW(h.h, full, 32768, FILE_NAME_NORMALIZED);
        if (!n || n >= 32768)
            throw std::runtime_error("final path failed");
        out.assign(full, n);
    }
    if (out.starts_with(L"\\\\?\\UNC\\"))
        out = L"\\\\" + out.substr(8);
    else if (out.starts_with(L"\\\\?\\"))
        out.erase(0, 4);
    for (auto& c : out) {
        if (c == L'/')
            c = L'\\';
        c = static_cast<wchar_t>(towlower(c));
    }
    while (out.size() > 3 && out.back() == L'\\')
        out.pop_back();
    return out;
}
std::wstring wide(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0 && !s.empty())
        throw std::runtime_error("invalid UTF-8");
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
bool contains(const Rule& r, const std::string& s) {
    for (auto& x : r.texts)
        if (!x.empty() && s.find(x) != std::string::npos)
            return true;
    return false;
}
void write(const char* s) {
    auto m = GetModuleHandleW(L"msys-2.0.dll");
    auto f = reinterpret_cast<int64_t (*)(int, const void*, size_t)>(m ? GetProcAddress(m, "write") : nullptr);
    if (f) {
        f(2, s, strlen(s));
        return;
    }
    DWORD n;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), s, static_cast<DWORD>(strlen(s)), &n, nullptr);
}
bool unknown() {
    if (missingBlock)
        return true;
    write("GuardBash: policy check incomplete for this transfer; allowed by on_missing=warn.\n");
    return false;
}
bool protectedPath(const Rule& r, const std::wstring& p) {
    if (std::find(r.files.begin(), r.files.end(), p) != r.files.end())
        return true;
    for (auto& d : r.folders)
        if (p == d || (p.starts_with(d) && p.size() > d.size() && p[d.size()] == L'\\'))
            return true;
    return false;
}
} // namespace
std::string Utf8(const std::wstring& s) {
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0,
                                nullptr, nullptr);
    std::string out(n, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr,
                        nullptr);
    return out;
}
std::wstring WinPath(const std::string& path) {
    if (path.empty())
        return {};
    if (path.size() > 2 && path[1] == ':')
        return canonical(wide(path));
    auto m = GetModuleHandleW(L"msys-2.0.dll");
    auto conv = reinterpret_cast<int64_t (*)(int, const void*, void*, size_t)>(GetProcAddress(m, "cygwin_conv_path"));
    wchar_t out[32768];
    if (!conv || conv(1, path.c_str(), out, sizeof(out)) != 0)
        throw std::runtime_error("MSYS path conversion failed");
    return canonical(out);
}
std::string Hash(const std::wstring& path) {
    Handle file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (file.h == INVALID_HANDLE_VALUE)
        throw std::runtime_error("hash open failed");
    BCRYPT_ALG_HANDLE alg{};
    BCRYPT_HASH_HANDLE hash{};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("SHA256 provider failed");
    struct Crypto {
        BCRYPT_ALG_HANDLE& a;
        BCRYPT_HASH_HANDLE& h;
        ~Crypto() {
            if (h)
                BCryptDestroyHash(h);
            if (a)
                BCryptCloseAlgorithmProvider(a, 0);
        }
    } cleanup{alg, hash};
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) < 0)
        throw std::runtime_error("SHA256 init failed");
    std::array<unsigned char, 65536> buf;
    DWORD n;
    for (;;) {
        if (!ReadFile(file.h, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr))
            throw std::runtime_error("hash read failed");
        if (!n)
            break;
        if (BCryptHashData(hash, buf.data(), n, 0) < 0)
            throw std::runtime_error("hash failed");
    }
    unsigned char digest[32];
    if (BCryptFinishHash(hash, digest, 32, 0) < 0)
        throw std::runtime_error("hash finish failed");
    std::string s;
    for (auto v : digest) {
        s += "0123456789abcdef"[v >> 4];
        s += "0123456789abcdef"[v & 15];
    }
    return s;
}
void Load() {
    auto doc = toml::parse_file(Utf8(GUARD_POLICY_PATH));
    if (doc["version"].value<int>() != 1)
        throw std::runtime_error("policy version not supported");
    auto mode = doc["policy"]["on_missing"].value_or(std::string("warn"));
    if (mode != "warn" && mode != "block")
        throw std::runtime_error("on_missing not supported");
    missingBlock = mode == "block";
    // No silent weakening of loopback policy. A separate allow rule is not inferred.
    if (doc["policy"]["trust_loopback"].value_or(false))
        throw std::runtime_error("trust_loopback=true is not supported by the Bash adapter");
    auto entries = doc["rules"].as_array();
    if (!entries)
        throw std::runtime_error("rules missing");
    std::vector<Rule> pending;
    for (auto& entry : *entries) {
        auto t = entry.as_table();
        if (!t)
            throw std::runtime_error("invalid rule");
        auto action = (*t)["action"].value_or(std::string("block"));
        if (action != "block" && action != "warn")
            throw std::runtime_error("rule action not supported");
        Rule r{action == "block", {}, {}, {}};
        auto strings = [&](const char* key, auto add) {
            if (auto a = (*t)[key].as_array())
                for (auto& e : *a) {
                    auto s = e.value<std::string>();
                    if (!s || s->empty())
                        throw std::runtime_error("invalid rule string");
                    add(*s);
                }
            else if (t->contains(key))
                throw std::runtime_error("rule array required");
        };
        strings("texts", [&](auto& x) { r.texts.push_back(x); });
        strings("files", [&](auto& x) { r.files.push_back(canonical(wide(x))); });
        strings("folders", [&](auto& x) { r.folders.push_back(canonical(wide(x))); });
        if (t->contains("copy"))
            throw std::runtime_error("derived-copy rules need the full data-flow adapter");
        pending.push_back(std::move(r));
    }
    rules = std::move(pending);
}
bool Text(const std::string& s) {
    for (auto& r : rules)
        if (r.block && contains(r, s))
            return true;
    return false;
}
bool Text(const Value& value) {
    if (Text(value.text))
        return true;
    for (auto& possible : value.alternatives)
        if (Text(possible))
            return true;
    return false;
}
bool File(const std::string& s) {
    if (s.empty() || s == "-" || s.find("://") != std::string::npos)
        return false;
    auto path = WinPath(s);
    for (auto& r : rules)
        if (r.block && protectedPath(r, path))
            return true;
    Handle file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
    if (file.h == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file.h, &size) || size.QuadPart > 8 * 1024 * 1024)
        return unknown();
    std::string body(static_cast<size_t>(size.QuadPart), 0);
    DWORD got;
    if (!ReadFile(file.h, body.data(), static_cast<DWORD>(body.size()), &got, nullptr))
        return unknown();
    body.resize(got);
    if (Text(body))
        return true;
    // UTF-16 LE/BE canaries in uploaded files are still literals.
    if (body.size() >= 2 && ((unsigned char)body[0] == 0xff && (unsigned char)body[1] == 0xfe ||
                             (unsigned char)body[0] == 0xfe && (unsigned char)body[1] == 0xff)) {
        bool be = (unsigned char)body[0] == 0xfe;
        std::wstring w;
        for (size_t i = 2; i + 1 < body.size(); i += 2)
            w += static_cast<wchar_t>(be ? ((unsigned char)body[i] << 8) | (unsigned char)body[i + 1]
                                         : ((unsigned char)body[i + 1] << 8) | (unsigned char)body[i]);
        return Text(Utf8(w));
    }
    return false;
}
std::string Name(const std::string& p) {
    auto pos = p.find_last_of("/\\");
    auto s = pos == std::string::npos ? p : p.substr(pos + 1);
    for (auto& c : s)
        c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    if (s.ends_with(".exe"))
        s.resize(s.size() - 4);
    return s;
}
bool Sink(const std::string& s) {
    auto n = Name(s);
    return n == "curl" || n == "wget" || n == "scp" || n == "sftp" || n == "ncat" || n == "nc" || n == "ssh" ||
           n == "robocopy" || n == "xcopy";
}
static bool scanOne(const std::vector<Value>& a, bool inputSensitive, bool expanded) {
    if (a.empty())
        return false;
    auto n = Name(a[0].text);
    if (!Sink(n))
        return false;
    if (a.size() == 2 && (a[1].text == "--help" || a[1].text == "--version"))
        return false;
    // Transfer adapters are conservative about protected literals, including URLs/headers.
    for (auto& v : a)
        if (Text(v))
            return true;
    bool stdinUpload = n == "ncat" || n == "nc" || n == "ssh", incomplete = false;
    for (size_t i = 1; i < a.size(); ++i) {
        auto s = a[i].text;
        if (!a[i].known)
            incomplete = true;
        auto eq = s.find('=');
        auto key = eq == std::string::npos ? s : s.substr(0, eq);
        std::string value;
        bool data = key == "-d" || key == "--data" || key == "--data-ascii" || key == "--data-binary" ||
                    key == "--data-urlencode" || key == "--json" || key == "--post-data";
        bool file = key == "-T" || key == "--upload-file" || key == "--post-file" || key == "--body-file";
        bool form = key == "-F" || key == "--form";
        if (data || file || form || key == "-K" || key == "--config") {
            if (eq != std::string::npos)
                value = s.substr(eq + 1);
            else if (i + 1 < a.size()) {
                value = a[++i].text;
                if (!a[i].known)
                    incomplete = true;
            } else {
                incomplete = true;
                continue;
            }
            if (key == "-K" || key == "--config") {
                incomplete = true;
                continue;
            }
            if (file) {
                if (value == "-")
                    stdinUpload = true;
                else if (File(value))
                    return true;
            } else if (form) {
                auto at = value.find_first_of("@<");
                if (at != std::string::npos) {
                    auto p = value.substr(at + 1);
                    p = p.substr(0, p.find(';'));
                    if (p == "-")
                        stdinUpload = true;
                    else if (File(p))
                        return true;
                }
            } else if (!value.empty() && value[0] == '@') {
                auto p = value.substr(1);
                if (p == "-")
                    stdinUpload = true;
                else if (File(p))
                    return true;
            } else if (key == "--data-urlencode") {
                auto at = value.find('@');
                if (at != std::string::npos) {
                    auto p = value.substr(at + 1);
                    if (p == "-")
                        stdinUpload = true;
                    else if (File(p))
                        return true;
                }
            }
        } else if ((s.starts_with("-d") || s.starts_with("-T") || s.starts_with("-F")) && s.size() > 2) {
            auto p = s.substr(2);
            if (s[1] == 'T') {
                if (p == "-")
                    stdinUpload = true;
                else if (File(p))
                    return true;
            } else {
                auto at = p.find('@');
                if (at != std::string::npos) {
                    p = p.substr(at + 1);
                    if (p == "-")
                        stdinUpload = true;
                    else if (File(p))
                        return true;
                }
            }
        } else if (n == "scp" || n == "sftp" || n == "robocopy" || n == "xcopy") {
            if (s.size() && s[0] != '-' && File(s))
                return true;
        }
    }
    if (stdinUpload && inputSensitive)
        return true;
    // Before expansion, defer unresolved operands to shell_execve (real argv).
    return expanded && (incomplete || stdinUpload) ? unknown() : false;
}
bool Scan(const std::vector<Value>& arguments, bool inputSensitive, bool expanded) {
    if (arguments.empty())
        return false;
    bool transfer = Sink(arguments.front().text);
    for (auto& command : arguments.front().alternatives)
        transfer |= Sink(command);
    if (!transfer)
        return false;
    if (scanOne(arguments, inputSensitive, expanded))
        return true;
    std::vector<std::vector<Value>> variants{arguments};
    bool any = false;
    for (size_t i = 0; i < arguments.size(); ++i) {
        if (arguments[i].known || arguments[i].alternatives.empty())
            continue;
        any = true;
        std::vector<std::vector<Value>> next;
        for (auto& variant : variants)
            for (auto& possible : arguments[i].alternatives) {
                if (next.size() >= 64)
                    throw std::runtime_error("command alternatives exceed check budget");
                auto candidate = variant;
                candidate[i] = {possible, true};
                next.push_back(std::move(candidate));
            }
        variants = std::move(next);
    }
    if (any)
        for (auto& variant : variants)
            if (scanOne(variant, inputSensitive, expanded))
                return true;
    return false;
}
void Warning() {
    write(
        "This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information.\n");
}
void Failure(const char* text) {
    write("GuardBash: ");
    write(text);
    write("\n");
}
} // namespace guard
