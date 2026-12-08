#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <safetyhook.hpp>
#include "BashAbi.h"
#include "BashVariables.h"
#include "NativePolicy.h"
#include "Paths.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <cstring>
#include <stdexcept>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <optional>
#include <limits>
#include <algorithm>
#include <cctype>
#include <utility>

namespace {
SafetyHookMid commandHook, execHook;
HMODULE self;
bool registered;
using Vars = std::unordered_map<std::string, guard::Value>;
template <class T> T api(HMODULE h, const char* name) {
    auto p = GetProcAddress(h, name);
    if (!p)
        throw std::runtime_error("required Bash/MSYS export missing");
    return reinterpret_cast<T>(p);
}
bash::Variables variableReader;
std::string bounded(const char* p) {
    if (!p)
        return {};
    auto n = strnlen(p, 1024 * 1024);
    if (n >= 1024 * 1024)
        throw std::runtime_error("Bash argument exceeds check budget");
    return {p, n};
}
bool namechar(char c) {
    return isalnum(static_cast<unsigned char>(c)) || c == '_';
}
std::vector<std::string> candidates(const guard::Value& value) {
    return value.known ? std::vector<std::string>{value.text} : value.alternatives;
}
void addCandidate(std::vector<std::string>& values, std::string value) {
    if (value.size() > 1024 * 1024)
        throw std::runtime_error("variable candidate exceeds check budget");
    if (std::find(values.begin(), values.end(), value) != values.end())
        return;
    if (values.size() >= 32)
        throw std::runtime_error("variable alternatives exceed check budget");
    values.push_back(std::move(value));
}
void appendValue(guard::Value& target, const guard::Value& value) {
    auto left = candidates(target), right = candidates(value);
    std::vector<std::string> variants;
    if (!target.known || !value.known)
        for (auto& a : left)
            for (auto& b : right)
                addCandidate(variants, a + b);
    target.text += value.text;
    target.known &= value.known;
    target.alternatives = std::move(variants);
    if (target.text.size() > 1024 * 1024)
        throw std::runtime_error("expanded check budget exceeded");
}
void appendCharacter(guard::Value& target, char value) {
    target.text += value;
    if (target.text.size() > 1024 * 1024)
        throw std::runtime_error("expanded check budget exceeded");
    for (auto& candidate : target.alternatives) {
        candidate += value;
        if (candidate.size() > 1024 * 1024)
            throw std::runtime_error("variable candidate exceeds check budget");
    }
}
void unknownValue(guard::Value& value) {
    value.known = false;
    value.alternatives.clear();
}
guard::Value assignmentValue(const guard::Value& assignment) {
    auto result = assignment;
    auto equal = result.text.find('=');
    if (equal == std::string::npos)
        return {{}, false};
    result.text.erase(0, equal + 1);
    for (auto& candidate : result.alternatives) {
        auto at = candidate.find('=');
        if (at == std::string::npos)
            throw std::runtime_error("assignment candidate layout mismatch");
        candidate.erase(0, at + 1);
    }
    return result;
}
guard::Value literal(const char* raw, Vars& vars, bool hereDocument = false) {
    auto s = bounded(raw);
    guard::Value out;
    char quote = hereDocument ? '"' : 0;
    for (size_t i = 0; i < s.size(); ++i) {
        auto c = s[i];
        if (!hereDocument && c == '\'' && quote != '"') {
            quote = quote ? 0 : '\'';
            continue;
        }
        if (!hereDocument && c == '"' && quote != '\'') {
            quote = quote ? 0 : '"';
            continue;
        }
        if (c == '\\' && quote != '\'' && i + 1 < s.size()) {
            auto next = s[i + 1];
            auto escaped = hereDocument ? "$`\\\n" : "$`\"\\\n";
            if (quote == '"' && std::string(escaped).find(next) == std::string::npos) {
                appendCharacter(out, c);
                continue;
            }
            if (next != '\n')
                appendCharacter(out, next);
            ++i;
            continue;
        }
        if (c == '$' && quote != '\'') {
            size_t start = i + 1, end = start;
            bool brace = start < s.size() && s[start] == '{';
            if (brace)
                end = ++start;
            if (start < s.size() && (isalpha(static_cast<unsigned char>(s[start])) || s[start] == '_')) {
                while (end < s.size() && namechar(s[end]))
                    ++end;
                if (!brace || (end < s.size() && s[end] == '}')) {
                    auto k = s.substr(start, end - start);
                    auto it = vars.find(k);
                    guard::Value v;
                    if (it != vars.end())
                        v = it->second;
                    else
                        v = variableReader.read(k);
                    // subst.c: shell_expand_word_list splits unquoted parameter results;
                    // preserve the evidence, but don't label a multiword result one exact argv.
                    if (!quote) {
                        auto possible = candidates(v);
                        for (auto& candidate : possible)
                            if (candidate.empty() || candidate.find_first_of(" \t\r\n*?[") != std::string::npos) {
                                unknownValue(v);
                                break;
                            }
                    }
                    appendValue(out, v);
                    i = brace ? end : end - 1;
                    continue;
                }
            }
            unknownValue(out);
        }
        if ((quote != '\'' && c == '`') || (!quote && (c == '*' || c == '?' || c == '[' || c == '~')))
            unknownValue(out);
        if (c == 1 && i + 1 < s.size()) {
            appendCharacter(out, s[++i]);
            continue;
        }
        if (c == 127)
            continue;
        appendCharacter(out, c);
        if (out.text.size() > 1024 * 1024)
            throw std::runtime_error("expanded check budget exceeded");
    }
    if (!hereDocument && quote != 0)
        unknownValue(out);
    return out;
}
struct Evidence {
    bool block = false, sensitive = false;
};
struct Walker {
    size_t nodes = 0, words = 0;
    Vars vars;
    using Descriptors = std::unordered_map<int, bool>;
    Descriptors fds;
    struct DescriptorScope {
        Descriptors& active;
        Descriptors previous;
        ~DescriptorScope() {
            active = std::move(previous);
        }
    };
    // These are facts about the *prospective* command, not writes to Bash state.
    // Duplicate/move redirections are ordered operations, not a union of sources.
    bool redirectInput(bash::Redirect* redirects, bool incoming) {
        fds[0] = incoming;
        auto get = [&](int fd) {
            auto it = fds.find(fd);
            return it != fds.end() && it->second;
        };
        auto fdNumber = [](const std::string& text) -> std::optional<int> {
            if (text.empty())
                return {};
            int fd = 0;
            for (unsigned char c : text) {
                if (c < '0' || c > '9' || fd > (std::numeric_limits<int>::max() - (c - '0')) / 10)
                    return {};
                fd = fd * 10 + (c - '0');
            }
            return fd;
        };
        for (auto r = redirects; r; r = r->next) {
            if (++nodes > 16384)
                throw std::runtime_error("redirect check budget exceeded");
            // REDIR_VARASSIGN uses redirector.filename, not redirector.dest.
            if (r->privateFlags & bash::RedirectVariableAssign)
                continue;
            const int destination = r->from.fd;
            if (destination < 0)
                continue;
            switch (r->kind) {
            case bash::Input:
            case bash::InputAppend:
            case bash::InputOutput: {
                if (!r->to.word)
                    throw std::runtime_error("input redirect word missing");
                auto value = literal(r->to.word->text, vars);
                fds[destination] = guard::Text(value);
                for (auto& path : candidates(value))
                    fds[destination] |= guard::File(path);
                break;
            }
            case bash::HereDocument:
            case bash::HereDocumentStripTabs: {
                if (!r->to.word)
                    throw std::runtime_error("here-document word missing");
                // Quoting the delimiter suppresses expansion of the entire body. Quotes
                // *inside* an unquoted here-document are ordinary payload characters.
                auto value = (r->to.word->flags & bash::WordQuoted) ? guard::Value{bounded(r->to.word->text), true}
                                                                    : literal(r->to.word->text, vars, true);
                fds[destination] = guard::Text(value);
                break;
            }
            case bash::HereString: {
                if (!r->to.word)
                    throw std::runtime_error("here-string word missing");
                fds[destination] = guard::Text(literal(r->to.word->text, vars));
                break;
            }
            case bash::DuplicateInput:
            case bash::DuplicateOutput:
                fds[destination] = get(r->to.fd);
                break;
            case bash::MoveInput:
            case bash::MoveOutput: {
                const int source = r->to.fd;
                const bool sensitive = get(source);
                fds[destination] = sensitive;
                fds[source] = false;
                break;
            }
            case bash::DuplicateInputWord:
            case bash::DuplicateOutputWord:
            case bash::MoveInputWord:
            case bash::MoveOutputWord: {
                if (!r->to.word)
                    throw std::runtime_error("descriptor redirect word missing");
                auto value = literal(r->to.word->text, vars);
                bool move = r->kind == bash::MoveInputWord || r->kind == bash::MoveOutputWord;
                if (value.text.size() > 1 && value.text.back() == '-') {
                    move = true;
                    value.text.pop_back();
                }
                auto source = value.known ? fdNumber(value.text) : std::optional<int>{};
                fds[destination] = source ? get(*source) : false;
                if (move && source)
                    fds[*source] = false;
                break;
            }
            case bash::Output:
            case bash::Append:
            case bash::OutputForce:
            case bash::Close:
                fds[destination] = false;
                break;
            case bash::ErrorAndOutput:
            case bash::AppendErrorAndOutput:
                fds[1] = false;
                fds[2] = false;
                break;
            default:
                throw std::runtime_error("unrecognized Bash redirect kind");
            }
        }
        return get(0);
    }
    Vars joined(const Vars& left, const Vars& right) {
        Vars result = left;
        for (auto& [key, value] : right)
            result.try_emplace(key, value);
        for (auto& [key, value] : result) {
            auto l = left.find(key), r = right.find(key);
            auto lv = l != left.end() ? l->second : variableReader.read(key);
            auto rv = r != right.end() ? r->second : variableReader.read(key);
            if (lv.known && rv.known && lv.text == rv.text)
                value = lv;
            else {
                value = {{}, false};
                for (auto& possible : candidates(lv))
                    addCandidate(value.alternatives, possible);
                for (auto& possible : candidates(rv))
                    addCandidate(value.alternatives, possible);
            }
        }
        return result;
    }
    Evidence visit(bash::Command* c, unsigned depth = 0, bool input = false) {
        if (!c)
            return {};
        if (++nodes > 16384 || depth > 128)
            throw std::runtime_error("Bash AST exceeds check budget");
        // Group fd 3<file followed by a child 0<&3 must retain the inherited fd 3
        // fact, while a child's temporary redirects must not escape into its sibling.
        DescriptorScope descriptorScope{fds, fds};
        Evidence e;
        auto merge = [&](Evidence x) {
            e.block |= x.block;
            e.sensitive |= x.sensitive;
        };
        input = redirectInput(c->redirects, input);
        if (!c->value)
            return e;
        switch (c->kind) {
        case bash::CmSimple: {
            auto s = static_cast<bash::Simple*>(c->value);
            input = redirectInput(s->redirects, input);
            std::vector<guard::Value> args;
            const bool expanded = ((c->flags | s->flags) & bash::CommandInhibitExpansion) != 0;
            bool assignments = !expanded;
            std::vector<const bash::Word*> pending;
            for (auto w = s->words; w; w = w->next) {
                if (++words > 65536 || !w->word)
                    throw std::runtime_error("word check budget exceeded");
                if (assignments && (w->word->flags & bash::WordAssignment)) {
                    pending.push_back(w->word);
                    continue;
                }
                assignments = false;
                args.push_back(expanded ? guard::Value{bounded(w->word->text), true} : literal(w->word->text, vars));
            }
            // subst.c:expand_word_list_internal separates assignment words first,
            // expands command argv, and only then performs the assignments. Thus
            // X=new cmd "$X" must not substitute the prospective X=new into "$X".
            if (args.empty()) {
                for (auto word : pending) {
                    auto v = literal(word->text, vars);
                    auto eq = v.text.find('=');
                    if (eq != std::string::npos)
                        vars[v.text.substr(0, eq)] = assignmentValue(v);
                }
                break;
            }
            while (!args.empty() && (guard::Name(args[0].text) == "command" || guard::Name(args[0].text) == "builtin" ||
                                     guard::Name(args[0].text) == "exec")) {
                args.erase(args.begin());
                if (!args.empty() && args[0].text == "--")
                    args.erase(args.begin());
            }
            if (args.empty())
                break;
            auto name = guard::Name(args[0].text);
            if (name == "export" || name == "readonly" || name == "local" || name == "declare" || name == "typeset")
                for (size_t i = 1; i < args.size(); ++i) {
                    auto eq = args[i].text.find('=');
                    if (eq != std::string::npos)
                        vars[args[i].text.substr(0, eq)] = assignmentValue(args[i]);
                }
            e.block = guard::Scan(args, input, false);
            if (name == "printf" || name == "echo" || name == "cat" || name == "head" || name == "tail" ||
                name == "sed" || name == "awk") {
                e.sensitive = input;
                for (size_t i = 1; i < args.size(); ++i) {
                    e.sensitive |= guard::Text(args[i]);
                    if (name == "cat" || name == "head" || name == "tail")
                        for (auto& path : candidates(args[i]))
                            if (!path.empty() && path[0] != '-')
                                e.sensitive |= guard::File(path);
                }
            }
            break;
        }
        case bash::CmConnection: {
            auto s = static_cast<bash::Connection*>(c->value);
            auto before = vars;
            auto left = visit(s->first, depth + 1, input);
            merge(left);
            if (s->connector == '|' || s->connector == '&')
                vars = before;
            auto afterLeft = vars;
            merge(visit(s->second, depth + 1, s->connector == '|' ? left.sensitive : input));
            if (s->connector == '|')
                vars = joined(before, vars); // lastpipe is option-dependent.
            else if (s->connector != ';' && s->connector != '&')
                vars = joined(afterLeft, vars); // && / || may skip the right side.
            break;
        }
        case bash::CmFor:
        case bash::CmSelect: {
            auto s = static_cast<bash::Loop*>(c->value);
            auto before = vars;
            if (s->name)
                vars[bounded(s->name->text)] = {{}, false};
            merge(visit(s->body, depth + 1, input));
            vars = joined(before, vars);
            break;
        }
        case bash::CmWhile:
        case bash::CmUntil: {
            auto s = static_cast<bash::While*>(c->value);
            merge(visit(s->test, depth + 1, input));
            auto before = vars;
            merge(visit(s->body, depth + 1, input));
            vars = joined(before, vars);
            break;
        }
        case bash::CmIf: {
            auto s = static_cast<bash::Conditional*>(c->value);
            merge(visit(s->test, depth + 1, input));
            auto branch = vars;
            merge(visit(s->yes, depth + 1, input));
            auto yes = vars;
            vars = branch;
            merge(visit(s->no, depth + 1, input));
            vars = joined(yes, vars);
            break;
        }
        case bash::CmGroup:
            merge(visit(static_cast<bash::Group*>(c->value)->body, depth + 1, input));
            break;
        case bash::CmSubshell: {
            auto before = vars;
            merge(visit(static_cast<bash::Subshell*>(c->value)->body, depth + 1, input));
            vars = std::move(before);
            break;
        }
        case bash::CmArithmeticFor: {
            auto before = vars;
            merge(visit(static_cast<bash::ArithmeticLoop*>(c->value)->body, depth + 1, input));
            vars = joined(before, vars);
            break;
        }
        case bash::CmCoproc: {
            auto before = vars;
            merge(visit(static_cast<bash::Coproc*>(c->value)->body, depth + 1, input));
            vars = std::move(before);
            break;
        }
        case bash::CmCase: {
            auto s = static_cast<bash::Case*>(c->value);
            auto before = vars, combined = vars;
            for (auto p = s->patterns; p; p = p->next) {
                if (++nodes > 16384)
                    throw std::runtime_error("case check budget exceeded");
                vars = joined(before, combined);
                merge(visit(p->body, depth + 1, input));
                combined = joined(combined, vars);
            }
            vars = std::move(combined);
            break;
        }
        // Definitions are checked when invoked, not merely when defined.
        case bash::CmFunctionDef:
        case bash::CmArithmetic:
        case bash::CmConditional:
            break;
        default:
            throw std::runtime_error("unrecognized Bash AST kind");
        }
        return e;
    }
};
[[noreturn]] void fatal(const char* why) {
    guard::Failure(why);
    ExitProcess(125);
}
__declspec(noinline) int denied() {
    return 126;
}
void reject(SafetyHookContext& c) {
    auto b = GetModuleHandleW(nullptr);
    *api<int*>(b, "last_command_exit_value") = 126;
    *api<int*>(b, "last_command_exit_signal") = 0;
    api<void (*)(int)>(b, "set_pipestatus_from_exit")(126);
    guard::Warning();
    c.rip = reinterpret_cast<uintptr_t>(denied);
}
void install();
void prepare() {
    if (!commandHook.disable() || !execHook.disable())
        fatal("fork hook suspension failed");
}
void parent() {
    if (!commandHook.enable() || !execHook.enable())
        fatal("parent hook restoration failed");
}
void child() {
    try {
        registered = true;
        guard::Load();
        install();
    } catch (const std::exception& e) {
        fatal(e.what());
    } catch (...) {
        fatal("child initialization failed");
    }
}
void ensure() {
    if (registered)
        return;
    auto m = GetModuleHandleW(L"msys-2.0.dll");
    wchar_t path[32768];
    if (!GetModuleFileNameW(self, path, 32768))
        throw std::runtime_error("hook path missing");
    auto p = guard::Utf8(path);
    for (auto& c : p)
        if (c == '\\')
            c = '/';
    auto dlopen = api<void* (*)(const char*, int)>(m, "dlopen");
    if (dlopen(p.c_str(), 2) != self)
        throw std::runtime_error("MSYS fork registration failed");
    if (api<int (*)(void (*)(), void (*)(), void (*)())>(m, "pthread_atfork")(prepare, parent, child))
        throw std::runtime_error("pthread_atfork failed");
    registered = true;
}
void command(SafetyHookContext& c) {
    try {
        ensure();
        Walker walk;
        if (walk.visit(reinterpret_cast<bash::Command*>(c.rcx)).block)
            reject(c);
    } catch (const std::exception& e) {
        fatal(e.what());
    } catch (...) {
        fatal("AST scan failed");
    }
}
void wrapShell(SafetyHookContext& c, char** argv, const std::string& file) {
    auto name = guard::Name(file);
    auto target = guard::WinPath(file);
    std::vector<std::string> script;
    if (name != "bash" && name != "sh") {
        std::ifstream input(std::filesystem::path(target), std::ios::binary);
        char prefix[4096]{};
        input.read(prefix, sizeof(prefix) - 1);
        std::string line(prefix, static_cast<size_t>(input.gcount()));
        if (!line.starts_with("#!"))
            return;
        line.resize(line.find('\n') == std::string::npos ? line.size() : line.find('\n'));
        if (line.size() && line.back() == '\r')
            line.pop_back();
        std::istringstream fields(line.substr(2));
        std::string interpreter, option;
        fields >> interpreter;
        name = guard::Name(interpreter);
        if (name == "env") {
            fields >> interpreter;
            name = guard::Name(interpreter);
            if (name == "-S")
                throw std::runtime_error("env -S shebang requires an explicit guarded Bash invocation");
            if (name == "bash" || name == "sh")
                interpreter = "/usr/bin/" + name;
        }
        if (name != "bash" && name != "sh")
            return;
        target = guard::WinPath(interpreter);
        while (fields >> option)
            script.push_back(option);
        script.push_back(file);
    }
    if (guard::Hash(target) != GUARD_BASH_SHA256)
        throw std::runtime_error("nested Bash version mismatch");
    auto m = GetModuleHandleW(L"msys-2.0.dll");
    auto allocate = api<void* (*)(size_t)>(m, "malloc");
    wchar_t path[32768];
    GetModuleFileNameW(self, path, 32768);
    auto loader = guard::Utf8((std::filesystem::path(path).parent_path() / L"bash-loader.exe").wstring());
    for (auto& x : loader)
        if (x == '\\')
            x = '/';
    std::vector<std::string> values{loader, guard::Utf8(target)};
    values.insert(values.end(), script.begin(), script.end());
    for (size_t i = 1; argv && argv[i]; ++i) {
        if (i > 65536)
            throw std::runtime_error("nested argv budget exceeded");
        values.push_back(bounded(argv[i]));
    }
    size_t bytes = (values.size() + 1) * sizeof(char*);
    for (auto& x : values)
        bytes += x.size() + 1;
    if (bytes > 8 * 1024 * 1024)
        throw std::runtime_error("nested argv too large");
    auto block = static_cast<char**>(allocate(bytes));
    if (!block)
        throw std::runtime_error("nested argv allocation failed");
    auto p = reinterpret_cast<char*>(block + values.size() + 1);
    for (size_t i = 0; i < values.size(); ++i) {
        block[i] = p;
        memcpy(p, values[i].c_str(), values[i].size() + 1);
        p += values[i].size() + 1;
    }
    block[values.size()] = nullptr;
    // Owned by the MSYS heap. Successful exec replaces the process; on exec error
    // Bash's normal error path exits. No C++ frame remains across exec/fork.
    c.rcx = reinterpret_cast<uintptr_t>(block[0]);
    c.rdx = reinterpret_cast<uintptr_t>(block);
}
void exec(SafetyHookContext& c) {
    try {
        ensure();
        auto argv = reinterpret_cast<char**>(c.rdx);
        std::vector<guard::Value> args;
        auto file = bounded(reinterpret_cast<const char*>(c.rcx));
        args.push_back({file, true});
        for (size_t i = 1; argv && argv[i]; ++i) {
            if (i > 65536)
                throw std::runtime_error("argv budget exceeded");
            args.push_back({bounded(argv[i]), true});
        }
        if (guard::Scan(args, false, true)) {
            reject(c);
            return;
        }
        wrapShell(c, argv, file);
    } catch (const std::exception& e) {
        fatal(e.what());
    } catch (...) {
        fatal("argv scan failed");
    }
}
void install() {
    auto b = GetModuleHandleW(nullptr);
    variableReader.bind(b);
    auto command = GetProcAddress(b, "execute_command_internal"), exec = GetProcAddress(b, "shell_execve");
    if (reinterpret_cast<uintptr_t>(command) - reinterpret_cast<uintptr_t>(b) != 0x1ada0 ||
        reinterpret_cast<uintptr_t>(exec) - reinterpret_cast<uintptr_t>(b) != 0x19e10)
        throw std::runtime_error("Bash export profile mismatch");
    commandHook = safetyhook::create_mid(command, ::command);
    execHook = safetyhook::create_mid(exec, ::exec);
    if (!commandHook || !execHook)
        throw std::runtime_error("SafetyHook installation failed");
}
} // namespace
extern "C" __declspec(dllexport) int GuardInitialize() {
    try {
        wchar_t path[32768];
        GetModuleFileNameW(nullptr, path, 32768);
        if (guard::Hash(path) != GUARD_BASH_SHA256)
            throw std::runtime_error("unsupported Bash image");
        auto msys = GetModuleHandleW(L"msys-2.0.dll");
        if (!msys)
            throw std::runtime_error("MSYS runtime missing");
        GetModuleFileNameW(msys, path, 32768);
        if (guard::Hash(path) != GUARD_MSYS_SHA256)
            throw std::runtime_error("unsupported MSYS runtime");
        guard::Load();
        install();
        return 1;
    } catch (const std::exception& e) {
        DWORD n;
        std::string s = "GuardBash: " + std::string(e.what()) + "\n";
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), s.data(), static_cast<DWORD>(s.size()), &n, nullptr);
        return -1;
    } catch (...) {
        return -1;
    }
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID) {
    if (why == DLL_PROCESS_ATTACH)
        self = h;
    return TRUE;
}
