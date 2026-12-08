#include "Policy.h"

namespace guard {
namespace {
using Text = std::wstring_view;
constexpr Text Horizontal = L" \t";

wchar_t ToLowerAscii(wchar_t c) noexcept {
    return c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c;
}

bool EqualsIgnoringCase(Text a, Text b) noexcept {
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (ToLowerAscii(a[i]) != ToLowerAscii(b[i]))
            return false;
    return true;
}

bool StartsWithIgnoringCase(Text s, Text prefix) noexcept {
    return EqualsIgnoringCase(s.substr(0, prefix.size()), prefix);
}

void TrimLeadingHorizontalWhitespace(Text& s) noexcept {
    const auto pos = s.find_first_not_of(Horizontal);
    s.remove_prefix(pos == Text::npos ? s.size() : pos);
}

Text ConsumeWord(Text& s) noexcept {
    const auto word = s.substr(0, s.find_first_of(Horizontal));
    s.remove_prefix(word.size());
    TrimLeadingHorizontalWhitespace(s);
    return word;
}

// Only a standalone, ASCII-single-quoted literal is in scope.
bool TryConsumeQuotedLiteral(Text& s, Text& out) noexcept {
    if (s.empty() || s.front() != L'\'')
        return false;
    const auto end = s.find(L'\'', 1);
    if (end == Text::npos)
        return false;
    out = s.substr(1, end - 1);
    if (out.find_first_of(L"\u2018\u2019\u201a\u201b") != Text::npos)
        return false;
    s.remove_prefix(end + 1);
    if (!s.empty() && Horizontal.find(s.front()) == Text::npos)
        return false;
    TrimLeadingHorizontalWhitespace(s);
    return true;
}

bool IsSupportedHttpUri(Text uri) noexcept {
    if (StartsWithIgnoringCase(uri, L"https://"))
        uri.remove_prefix(8);
    else if (StartsWithIgnoringCase(uri, L"http://"))
        uri.remove_prefix(7);
    else
        return false;
    const auto authority = uri.substr(0, uri.find_first_of(L"/?#"));
    if (authority.empty())
        return false;
    for (auto c : authority) {
        c = ToLowerAscii(c);
        if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' || c == L':'))
            return false;
    }
    for (auto c : uri)
        if (c <= L' ' || c >= 127 || c == L'\\')
            return false;
    return true;
}
} // namespace

bool IsPowerShell7(std::wstring_view app) noexcept {
    constexpr Text prefix = L"PowerShell_";
    if (!StartsWithIgnoringCase(app, prefix))
        return false;
    app.remove_prefix(prefix.size());
    const auto slash = app.find_last_of(L"\\/");
    if (slash != Text::npos)
        app.remove_prefix(slash + 1);
    constexpr Text image = L"pwsh.exe_7.";
    return StartsWithIgnoringCase(app, image) && app.size() > image.size() && app[image.size()] >= L'0' &&
           app[image.size()] <= L'9';
}

Decision ClassifyFallbackCommand(std::wstring_view s) noexcept {
    const auto last = s.find_last_not_of(L" \t\r\n");
    if (last == Text::npos)
        return Decision::Uncovered;
    s = s.substr(0, last + 1);
    const auto first = s.find_first_not_of(L" \t\r\n");
    s.remove_prefix(first);
    for (const auto c : s)
        if (c < L' ' && c != L'\t')
            return Decision::Uncovered;

    const auto cmd = ConsumeWord(s);
    if (EqualsIgnoringCase(cmd, L"curl") || EqualsIgnoringCase(cmd, L"curl.exe") || EqualsIgnoringCase(cmd, L"scp") ||
        EqualsIgnoringCase(cmd, L"scp.exe") || EqualsIgnoringCase(cmd, L"wget") ||
        EqualsIgnoringCase(cmd, L"wget.exe") || EqualsIgnoringCase(cmd, L"ncat") ||
        EqualsIgnoringCase(cmd, L"ncat.exe") || EqualsIgnoringCase(cmd, L"sftp") ||
        EqualsIgnoringCase(cmd, L"sftp.exe") || EqualsIgnoringCase(cmd, L"Start-BitsTransfer") ||
        EqualsIgnoringCase(cmd, L"robocopy") || EqualsIgnoringCase(cmd, L"robocopy.exe") ||
        EqualsIgnoringCase(cmd, L"xcopy") || EqualsIgnoringCase(cmd, L"xcopy.exe") || EqualsIgnoringCase(cmd, L"iwr") ||
        EqualsIgnoringCase(cmd, L"irm") ||
        ((EqualsIgnoringCase(cmd, L"git") || EqualsIgnoringCase(cmd, L"git.exe")) &&
         EqualsIgnoringCase(ConsumeWord(s), L"push")))
        return Decision::InformationMissing;
    if (!EqualsIgnoringCase(cmd, L"Invoke-WebRequest") && !EqualsIgnoringCase(cmd, L"Invoke-RestMethod"))
        return Decision::Uncovered;

    Text method, uri, body;
    bool hasMethod = false, hasUri = false, hasBody = false;
    while (!s.empty()) {
        const auto key = ConsumeWord(s);
        if (EqualsIgnoringCase(key, L"-Method") && !hasMethod) {
            hasMethod = true;
            if (!s.empty() && s.front() == L'\'') {
                if (!TryConsumeQuotedLiteral(s, method))
                    return Decision::InformationMissing;
            } else {
                method = ConsumeWord(s);
                if (method.empty() || method.find_first_of(L"$\x60\"") != Text::npos)
                    return Decision::InformationMissing;
            }
        } else if (EqualsIgnoringCase(key, L"-Uri") && !hasUri) {
            hasUri = true;
            if (!TryConsumeQuotedLiteral(s, uri))
                return Decision::InformationMissing;
        } else if (EqualsIgnoringCase(key, L"-Body") && !hasBody) {
            hasBody = true;
            if (!TryConsumeQuotedLiteral(s, body))
                return Decision::InformationMissing;
        } else
            return Decision::Uncovered;
    }
    if (!hasMethod || !hasUri || !hasBody)
        return Decision::InformationMissing;
    if (!IsSupportedHttpUri(uri) || !(EqualsIgnoringCase(method, L"Post") || EqualsIgnoringCase(method, L"Put") ||
                                      EqualsIgnoringCase(method, L"Patch")))
        return Decision::Uncovered;
    return Decision::InformationMissing; // the native fallback never applies policy
}
} // namespace guard
