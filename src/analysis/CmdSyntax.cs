using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace PowerShell7Guard
{
    // Lossless cmd concrete syntax; offsets are UTF-16 indices into ONE immutable
    // submission. No PowerShell parser, shell invocation or environment lookup here.
    public sealed class CmdSyntax
    {
        public sealed class Part
        {
            public string Kind
            {
                get;
            }
            public int Start
            {
                get;
            }
            public int Length
            {
                get;
            }
            public IReadOnlyList<Part> Children
            {
                get;
            }
            internal Part(string kind, int start, int end, List<Part>? children = null)
            {
                Kind = kind;
                Start = start;
                Length = end - start;
                Children = children == null ? Array.Empty<Part>() : new ReadOnlyCollection<Part>(children);
            }
        }
        public string Source
        {
            get;
        }
        public Part Root
        {
            get;
        }
        public string Issue
        {
            get;
        }
        public bool NeedsContinuation
        {
            get;
        }
        CmdSyntax(string source, Part root, string issue, bool more)
        {
            Source = source;
            Root = root;
            Issue = issue;
            NeedsContinuation = more;
        }
        public string Slice(Part part) => Source.Substring(part.Start, part.Length);
        public const int HardChars = 1024 * 1024;

        public static CmdSyntax Parse(string source)
        {
            if (source == null)
                throw new ArgumentNullException(nameof(source));
            if (source.Length > HardChars || source.IndexOf('\0') >= 0)
                return new CmdSyntax(source, new Part("opaque", 0, source.Length), "cmd-input-invalid-or-oversize", false);
            var stack = new Stack<(int Open, List<Part> Parent)>();
            var parts = new List<Part>();
            int count = 0, i = 0, text = 0;
            int literalParenSegment = -1;
            bool quoted = false, continuation = false;
            string issue = "";
            void Flush(int end)
            {
                if (end > text)
                {
                    parts.Add(new Part("text", text, end));
                    ++count;
                }
            }
            void Token(string kind, int pos, int end)
            {
                Flush(pos);
                parts.Add(new Part(kind, pos, end));
                ++count;
                i = text = end;
            }
            while (i < source.Length)
            {
                if (count > 16384 || stack.Count > 64)
                    return new CmdSyntax(source, new Part("opaque", 0, source.Length), "cmd-syntax-budget", false);
                char c = source[i];
                if (!quoted && c == '^')
                {
                    if (++i == source.Length)
                    {
                        continuation = true;
                        break;
                    }
                    bool joined = source[i] == '\r' || source[i] == '\n';
                    if (source[i] == '\r' && i + 1 < source.Length && source[i + 1] == '\n')
                        ++i;
                    ++i;
                    if (joined && i == source.Length)
                        continuation = true;
                    continue;
                }
                if (c == '"')
                {
                    quoted = !quoted;
                    ++i;
                    continue;
                }
                if (c == '\r' || c == '\n')
                {
                    int end = i + (c == '\r' && i + 1 < source.Length && source[i + 1] == '\n' ? 2 : 1);
                    Token("newline", i, end);
                    quoted = false;
                    continue;
                }
                if (quoted)
                {
                    ++i;
                    continue;
                }
                if (c == '>' || c == '<')
                {
                    int start = i, end = i + 1;
                    if (i > text && source[i - 1] >= '0' && source[i - 1] <= '9' &&
                        (i == text + 1 || char.IsWhiteSpace(source[i - 2])))
                        --start;
                    if (c == '>' && end < source.Length && source[end] == '>')
                        ++end;
                    // The ampersand in 2>&1 is part of the redirect, not a command separator.
                    if (end < source.Length && source[end] == '&')
                    {
                        ++end;
                        if (end < source.Length && (source[end] == '-' || source[end] >= '0' && source[end] <= '9'))
                            ++end;
                        else
                            issue = "cmd-redirection-operand";
                    }
                    else
                    {
                        while (end < source.Length && (source[end] == ' ' || source[end] == '\t'))
                            ++end;
                        int operand = end;
                        bool q = false;
                        while (end < source.Length)
                        {
                            char v = source[end];
                            if (!q && v == '^' && end + 1 < source.Length)
                            {
                                end += 2;
                                continue;
                            }
                            if (v == '"')
                                q = !q;
                            else if (v == '\r' || v == '\n' || !q && (" \t&|<>()".IndexOf(v) >= 0))
                                break;
                            ++end;
                        }
                        if (operand == end || q)
                            issue = "cmd-redirection-operand";
                    }
                    Token("redirect", start, end);
                    continue;
                }
                if (c == '&' || c == '|')
                {
                    bool twice = i + 1 < source.Length && source[i + 1] == c;
                    Token(c == '&' ? twice ? "and" : "sequence" : twice ? "or" : "pipe", i, i + (twice ? 2 : 1));
                    continue;
                }
                if (c == '(')
                {
                    // '(' at command position is a group. Inside ordinary arguments
                    // (including ECHO( and paths) it is not a request for another line.
                    if (literalParenSegment == text)
                    {
                        ++i;
                        continue;
                    }
                    var prefix = source.AsSpan(text, i - text).TrimStart();
                    if (!prefix.IsEmpty && prefix[0] == '@')
                        prefix = prefix.Slice(1).TrimStart();
                    if (!prefix.IsEmpty && !ControlPrefix(prefix))
                    {
                        literalParenSegment = text;
                        ++i;
                        continue;
                    }
                    Flush(i);
                    stack.Push((i, parts));
                    parts = new List<Part>();
                    text = ++i;
                    ++count;
                    continue;
                }
                if (c == ')' && stack.Count != 0)
                {
                    Flush(i);
                    var children = parts;
                    var frame = stack.Pop();
                    parts = frame.Parent;
                    parts.Add(new Part("group", frame.Open, i + 1, children));
                    text = ++i;
                    continue;
                }
                ++i;
            }
            Flush(i);
            if (stack.Count > 0)
                continuation = true;
            while (stack.Count > 0)
            {
                var children = parts;
                var frame = stack.Pop();
                parts = frame.Parent;
                parts.Add(new Part("open-group", frame.Open, i, children));
            }
            for (int k = parts.Count - 1; k >= 0; k--)
            {
                var last = parts[k];
                if (last.Kind == "newline" || last.Kind == "text" && source.AsSpan(last.Start, last.Length).Trim().IsEmpty)
                    continue;
                if (last.Kind is "and" or "or" or "pipe")
                    continuation = true;
                break;
            }
            return new CmdSyntax(source, new Part("submission", 0, source.Length, parts), issue, continuation);
        }
        static bool ControlPrefix(ReadOnlySpan<char> s)
        {
            int n = 0;
            while (n < s.Length && s[n] != ' ' && s[n] != '\t')
            {
                if (++n > 4)
                    return false;
            }
            var head = s.Slice(0, n);
            return head.Equals("if".AsSpan(), StringComparison.OrdinalIgnoreCase) ||
                   head.Equals("for".AsSpan(), StringComparison.OrdinalIgnoreCase) ||
                   head.Equals("do".AsSpan(), StringComparison.OrdinalIgnoreCase) ||
                   head.Equals("else".AsSpan(), StringComparison.OrdinalIgnoreCase);
        }
    }
}
