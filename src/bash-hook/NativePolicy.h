#pragma once
#include <windows.h>
#include <string>
#include <vector>
namespace guard {
struct Value {
    std::string text;
    bool known = true;
    // Exact possible values at a control-flow join. Keep evidence from both
    // branches instead of erasing it when a single value is no longer certain.
    std::vector<std::string> alternatives;
};
void Load();
bool Text(const std::string& text);
bool Text(const Value& value);
bool File(const std::string& path);
bool Scan(const std::vector<Value>& args, bool inputSensitive = false, bool expanded = false);
bool Sink(const std::string& command);
std::wstring WinPath(const std::string& path);
std::string Utf8(const std::wstring& text);
std::string Hash(const std::wstring& path);
std::string Name(const std::string& path);
void Warning();
void Failure(const char* message);
} // namespace guard
