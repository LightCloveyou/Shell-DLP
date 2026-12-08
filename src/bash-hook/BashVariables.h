#pragma once
#include "BashAbi.h"
#include "NativePolicy.h"
#include <string_view>

namespace bash {
// A borrowed view, valid only during a synchronous mid-hook callback. This is
// deliberately not find_variable/get_string_value: those invoke dynamic_value.
class Variables {
  public:
    void bind(HMODULE module);
    guard::Value read(const std::string& name) const;

  private:
    VariableContext** contexts_{};
    HashTable** temporary_{};
    int *expandingRedirect_{}, *assigningEnvironment_{}, *executingBuiltin_{}, *subshellEnvironment_{};
    char* (*value_)(Variable*){};
    Variable* lookup(std::string_view name) const;
    static Variable* inTable(std::string_view name, const HashTable* table, std::size_t& budget);
};
} // namespace bash
