#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "BashVariables.h"
#include <cstring>
#include <stdexcept>
#include <unordered_set>

namespace bash {
namespace {
constexpr std::size_t TextLimit = 1024 * 1024;
constexpr std::size_t LookupLimit = 65536;

template <class T> T symbol(HMODULE module, const char* name) {
    auto address = GetProcAddress(module, name);
    if (!address)
        throw std::runtime_error("Bash variable ABI export missing");
    return reinterpret_cast<T>(address);
}

std::string_view text(const char* value) {
    if (!value)
        return {};
    auto size = strnlen(value, TextLimit);
    if (size == TextLimit)
        throw std::runtime_error("Bash variable exceeds check budget");
    return {value, size};
}

bool identifier(std::string_view name) {
    auto initial = [](unsigned char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'; };
    if (name.empty() || !initial(static_cast<unsigned char>(name.front())))
        return false;
    for (unsigned char c : name)
        if (!initial(c) && !(c >= '0' && c <= '9'))
            return false;
    return true;
}
} // namespace

void Variables::bind(HMODULE module) {
    contexts_ = symbol<VariableContext**>(module, "shell_variables");
    temporary_ = symbol<HashTable**>(module, "temporary_env");
    expandingRedirect_ = symbol<int*>(module, "expanding_redir");
    assigningEnvironment_ = symbol<int*>(module, "assigning_in_environment");
    executingBuiltin_ = symbol<int*>(module, "executing_builtin");
    subshellEnvironment_ = symbol<int*>(module, "subshell_environment");
    // variables.c:get_variable_value only selects scalar/array[0]/assoc["0"].
    // We call it only after rejecting dynamic callbacks and unresolved namerefs.
    value_ = symbol<decltype(value_)>(module, "get_variable_value");
}

Variable* Variables::inTable(std::string_view name, const HashTable* table, std::size_t& budget) {
    if (!table)
        return nullptr;
    if (table->bucketCount <= 0 || table->bucketCount > static_cast<int>(LookupLimit) || table->entryCount < 0 ||
        !table->buckets)
        throw std::runtime_error("Bash variable table layout mismatch");
    // Do not call hash_search/var_lookup: hash_search updates times_found and
    // hash_lookup updates last_table_searched. Read the native buckets instead.
    for (int i = 0; i < table->bucketCount; ++i) {
        if (!budget)
            throw std::runtime_error("Bash variable lookup budget exceeded");
        --budget;
        for (auto entry = table->buckets[i]; entry; entry = entry->next) {
            if (!budget)
                throw std::runtime_error("Bash variable lookup budget exceeded");
            --budget;
            if (text(entry->key) == name)
                return static_cast<Variable*>(entry->data);
        }
    }
    return nullptr;
}

Variable* Variables::lookup(std::string_view name) const {
    if (!contexts_ || !temporary_)
        throw std::runtime_error("Bash variable reader not bound");
    std::size_t budget = LookupLimit;
    // variables.c:find_variable + find_variable_internal: reproduce lookup
    // precedence, but stop before their dynamic_value callback invocation.
    bool temporary =
        *expandingRedirect_ == 0 && (*assigningEnvironment_ || *executingBuiltin_ || *subshellEnvironment_);
    if (temporary)
        if (auto variable = inTable(name, *temporary_, budget))
            return variable;
    unsigned contexts = 0;
    for (auto context = *contexts_; context; context = context->down) {
        if (++contexts > 128)
            throw std::runtime_error("Bash variable context budget exceeded");
        if (auto variable = inTable(name, context->table, budget))
            return variable;
    }
    return nullptr;
}

guard::Value Variables::read(const std::string& initialName) const {
    std::string name = initialName;
    std::unordered_set<const Variable*> visited;
    unsigned references = 0;
    for (;;) {
        // Array subscript arithmetic is executable Bash input; never evaluate
        // it here merely to resolve a nameref. Ordinary scalar/array variables
        // and simple nameref chains are still checked before execution.
        if (!identifier(name))
            return {{}, false};
        auto variable = lookup(name);
        if (!variable || variable->dynamicValue || (variable->attributes & (VariableFunction | VariableInvisible)))
            return {{}, false};
        if (!visited.insert(variable).second)
            return {{}, false};
        if (!(variable->attributes & VariableNameRef)) {
            auto value = value_(variable);
            return {std::string(text(value)), value != nullptr};
        }
        if (++references > NameRefLimit)
            return {{}, false};
        name = text(variable->value);
    }
}
} // namespace bash
