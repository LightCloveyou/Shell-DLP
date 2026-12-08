using System;
using System.Text.RegularExpressions;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static bool SafeName(string name) => name.Length <= Limits.MaxVariableName &&
            Regex.IsMatch(name, @"^(?:(?:global|local|env):)?[a-z0-9_][a-z0-9_.-]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static bool EnvName(string s) => s.StartsWith("env:", StringComparison.OrdinalIgnoreCase);
        static bool GlobalName(string s) => s.StartsWith("global:", StringComparison.OrdinalIgnoreCase);
        static string BaseName(string s) => s.Substring(s.IndexOf(':') + 1);
        static string Canonical(string s) => EnvName(s) ? "env:" + BaseName(s) : "global:" + BaseName(s);
        static bool SafeStableVariable(string name)
        {
            return !EnvName(name) && !Regex.IsMatch(BaseName(name),
                @"^(?:\d+|null|true|false|args|input|error|host|pwd|home|pid|pscmdlet|psitem|myinvocation|executioncontext|lastexitcode|matches|_)$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

    }
}
