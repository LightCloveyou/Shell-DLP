using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace PowerShell7Guard
{
    // Snapshot from the target, NOT Environment.CurrentDirectory / process state in the scanner.
    public sealed class CmdProcessContext
    {
        public int ProcessId
        {
            get;
        }
        public int ThreadId
        {
            get;
        }
        public int? ParentProcessId
        {
            get;
        }
        public long CreationFileTime
        {
            get;
        }
        public int WindowsSessionId
        {
            get;
        }
        public Guid SessionId
        {
            get;
        }
        public long Sequence
        {
            get;
        }
        public string Image
        {
            get;
        }
        public string Directory
        {
            get;
        }
        public int CodePage
        {
            get;
        }
        public bool? DelayedExpansion
        {
            get;
        }
        public IReadOnlyDictionary<string, string> Environment
        {
            get;
        }
        public CmdProcessContext(int pid, long creation, int windowsSession, Guid session, long sequence,
            string image, string directory, bool? delayed, IDictionary<string, string> environment)
            : this(pid, creation, windowsSession, session, sequence, image, directory, delayed, environment, 0, null, 0) { }
        public CmdProcessContext(int pid, long creation, int windowsSession, Guid session, long sequence,
            string image, string directory, bool? delayed, IDictionary<string, string> environment,
            int threadId, int? parentProcessId, int codePage)
        {
            if (pid <= 0 || creation <= 0 || windowsSession < 0 || session == Guid.Empty || sequence <= 0 ||
                threadId < 0 || parentProcessId is <= 0 || codePage < 0 || codePage > ushort.MaxValue ||
                string.IsNullOrEmpty(image) || !Path.IsPathFullyQualified(image) ||
                !string.Equals(Path.GetFileName(image), "cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrEmpty(directory) || !Path.IsPathFullyQualified(directory))
                throw new ArgumentException("Invalid cmd process/session context");
            ProcessId = pid;
            CreationFileTime = creation;
            WindowsSessionId = windowsSession;
            SessionId = session;
            Sequence = sequence;
            Image = image;
            Directory = directory;
            DelayedExpansion = delayed;
            ThreadId = threadId;
            ParentProcessId = parentProcessId;
            CodePage = codePage;
            Environment = new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(environment, StringComparer.OrdinalIgnoreCase));
        }
    }
    public sealed class CmdScanResult
    {
        public CmdProcessContext Process
        {
            get;
        }
        public CmdSyntax Syntax
        {
            get;
        }
        public int Decision
        {
            get;
        }
        public string Reason
        {
            get;
        }
        public IReadOnlyList<object> Evidence
        {
            get;
        }
        public IReadOnlyList<CmdSyntax> BatchInputs
        {
            get;
        }
        public bool Blocked => Decision == 1;
        internal CmdScanResult(CmdProcessContext process, CmdSyntax syntax, int decision, string reason, object[] evidence, List<CmdSyntax> batches)
        {
            Process = process;
            Syntax = syntax;
            Decision = decision;
            Reason = reason;
            Evidence = Array.AsReadOnly(evidence);
            BatchInputs = batches.AsReadOnly();
        }
    }
    public sealed class CmdBatchInput
    {
        public string Source
        {
            get;
        }
        public CmdProcessContext Snapshot
        {
            get;
        }
        public CmdBatchInput(string source, CmdProcessContext snapshot)
        {
            Source = source;
            Snapshot = snapshot;
        }
    }
    public static partial class AstBridge
    {
        // One synchronous entry per submission. Analysis never invokes cmd. Policy and
        // native-tool adapters are the same implementations used by the AMSI provider.
        public static CmdScanResult ScanCmd(string source, CmdProcessContext process)
            => ScanCmd(source, process, null);
        // Optional resolver returns a bounded source pinned for the duration of this
        // submission. It must never launch the script to discover its contents.
        public static CmdScanResult ScanCmd(string source, CmdProcessContext process, Func<string, CmdBatchInput>? openBatch)
        {
            if (process == null)
                throw new ArgumentNullException(nameof(process));
            var syntax = CmdSyntax.Parse(source);
            var context = new AdapterContext(RunspaceSession.CreateWithoutRunspace(), Stopwatch.StartNew());
            var batches = new List<CmdSyntax>();
            var result = context.CmdPlan(syntax, process, openBatch, batches);
            return new CmdScanResult(process, syntax, result.Decision, result.Reason, result.Evidence.ToArray(), batches);
        }

        sealed partial class AdapterContext
        {
            internal RulePlan CmdPlan(CmdSyntax syntax, CmdProcessContext process, Func<string, CmdBatchInput>? openBatch, List<CmdSyntax> batches)
            {
                cwd = process.Directory;
                if (policy == null || policyProblem.Length != 0)
                {
                    ReportMissing("cmd-policy-unavailable");
                    return plan;
                }
                if (syntax.Issue.Length != 0 || syntax.NeedsContinuation || (long)syntax.Source.Length * 2 > Limits.MaxScriptBytes)
                {
                    ReportMissing(syntax.Issue.Length != 0 ? syntax.Issue : "cmd-incomplete-or-over-budget");
                    return plan;
                }
                var vars = process.Environment.ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);
                bool envCertain = true;
                // Never write predictions back to the shell/session. On the next scan
                // take a fresh snapshot from the same process (including successful SETs).
                var early = new Dictionary<string, string>(vars, StringComparer.OrdinalIgnoreCase);
                bool? delayed = process.DelayedExpansion;
                var activeFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var assigned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                long totalChars = syntax.Source.Length;
                void Unknown(string why)
                {
                    ReportMissing(why);
                    envCertain = false;
                    cwd = null;
                }
                void Command(string raw, bool conditional, bool pipe)
                {
                    string text = raw.TrimStart(' ', '\t', '@');
                    if (text.Length == 0)
                        return;
                    if (++statements > MaxStatements || !IsWithinTimeBudget())
                    {
                        ReportMissing("cmd-analysis-limit");
                        return;
                    }
                    currentStage = statements;
                    string? line = ExpandCmd(text, early, vars, delayed, envCertain);
                    if (line == null || !CmdWords(line, out var words) || words.Count == 0)
                    {
                        Unknown("cmd-dynamic-arguments");
                        return;
                    }
                    var name = words[0].ToLowerInvariant();
                    if (name == "set")
                    {
                        int pos = line.IndexOfAny(new[] { ' ', '\t' });
                        string rest = pos < 0 ? "" : line.Substring(pos).TrimStart(' ', '\t');
                        if (rest.StartsWith("\"", StringComparison.Ordinal))
                            rest = rest.TrimEnd(' ', '\t');
                        if (rest.Length >= 2 && rest[0] == '"' && rest[rest.Length - 1] == '"')
                            rest = rest.Substring(1, rest.Length - 2);
                        int eq = rest.IndexOf('=');
                        if (eq > 0 && rest[0] != '/' && CmdVarName(rest.Substring(0, eq)) && rest.IndexOf('"') < 0)
                        {
                            if (!pipe && !conditional)
                            {
                                string key = rest.Substring(0, eq), value = rest.Substring(eq + 1);
                                assigned.Add(key);
                                if (value.Length == 0)
                                    vars.Remove(key);
                                else
                                    vars[key] = value;
                            }
                            else if (!pipe)
                                envCertain = false;
                        }
                        else if (rest.Length != 0)
                        {
                            ReportMissing("cmd-set-shape");
                            envCertain = false;
                        }
                        return;
                    }
                    if (name == "echo" || name.StartsWith("echo(", StringComparison.Ordinal) || name == "echo." ||
                       name == "rem" || name == "exit" || name[0] == ':')
                        return;
                    if (name == "setlocal" || name == "endlocal")
                        delayed = null;
                    int fileArg = name == "call" ? 1 : 0;
                    if (words.Count > fileArg &&
                        (words[fileArg].EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                         words[fileArg].EndsWith(".cmd", StringComparison.OrdinalIgnoreCase)))
                    {
                        if (openBatch == null || cwd == null || activeFiles.Count >= 8 || batches.Count >= 32)
                        {
                            Unknown("cmd-batch-source-unavailable");
                            return;
                        }
                        var path = Path.GetFullPath(words[fileArg], cwd);
                        if (!activeFiles.Add(path))
                        {
                            Unknown("cmd-batch-recursion");
                            return;
                        }
                        var parent = syntax;
                        var parentEarly = early;
                        try
                        {
                            var bound = openBatch(path);
                            string body = bound.Source;
                            if (bound.Snapshot.SessionId != process.SessionId || bound.Snapshot.Sequence != process.Sequence ||
                               bound.Snapshot.ProcessId != process.ProcessId || bound.Snapshot.CreationFileTime != process.CreationFileTime)
                                throw new InvalidDataException("batch snapshot identity");
                            foreach (var entry in bound.Snapshot.Environment)
                                if (!assigned.Contains(entry.Key))
                                    vars[entry.Key] = entry.Value;
                            totalChars += body.Length;
                            if (totalChars > Limits.MaxScriptBytes / 2)
                            {
                                Unknown("cmd-batch-budget");
                                return;
                            }
                            syntax = CmdSyntax.Parse(body);
                            batches.Add(syntax);
                            if (syntax.Issue.Length != 0 || syntax.NeedsContinuation)
                            {
                                Unknown("cmd-batch-syntax");
                                return;
                            }
                            early = new Dictionary<string, string>(vars, StringComparer.OrdinalIgnoreCase);
                            Walk(syntax.Root.Children, true, conditional, pipe);
                        }
                        finally { syntax = parent; early = parentEarly; activeFiles.Remove(path); }
                        return;
                    }
                    string tool = Path.GetFileName(name);
                    if (tool.EndsWith(".exe", StringComparison.Ordinal))
                        tool = tool.Substring(0, tool.Length - 4);
                    if (!NativeTransfers.TryGetValue(tool, out var adapter))
                    {
                        Unknown("cmd-unmodeled-command");
                        return;
                    }
                    if (pipe)
                        ReportMissing("cmd-pipeline-stream");
                    adapter(this, words.Skip(1).Select(w => CreateTextPayload(w, "cmd:argument")).ToArray(), null);
                }
                void Walk(IReadOnlyList<CmdSyntax.Part> nodes, bool top, bool guarded, bool inPipe)
                {
                    var clause = new List<CmdSyntax.Part>();
                    string before = "start";
                    void End(string after)
                    {
                        bool maybe = guarded || before is "and" or "or";
                        bool pipe = inPipe || before == "pipe" || after == "pipe";
                        var statement = new StringBuilder();
                        foreach (var p in clause)
                        {
                            if (p.Kind == "text")
                            {
                                statement.Append(syntax.Slice(p));
                                continue;
                            }
                            if (p.Kind == "redirect")
                            {
                                ReportMissing("cmd-redirection");
                                statement.Append(' ');
                                continue;
                            }
                            string prefix = statement.ToString().Trim().TrimStart('@');
                            bool dataGroup = prefix.StartsWith("for ", StringComparison.OrdinalIgnoreCase);
                            if (prefix.Length != 0)
                            {
                                ReportMissing("cmd-conditional-control");
                                maybe = true;
                            }
                            // A FOR ... IN (...) list is data, never a sequence of commands.
                            if (!dataGroup)
                                Walk(p.Children, false, maybe, pipe);
                            statement.Clear();
                        }
                        Command(statement.ToString(), maybe, pipe);
                        clause.Clear();
                        before = after;
                        // Percent expansion of the entire parenthesized compound is early,
                        // even when that compound spans physical lines.
                        if (top && after == "newline")
                            early = new Dictionary<string, string>(vars, StringComparer.OrdinalIgnoreCase);
                    }
                    foreach (var p in nodes)
                        if (p.Kind is "sequence" or "newline" or "and" or "or" or "pipe")
                            End(p.Kind);
                        else
                            clause.Add(p);
                    End("end");
                }
                try
                {
                    Walk(syntax.Root.Children, true, false, false);
                }
                catch (Exception e) when (e is not (OutOfMemoryException or StackOverflowException or AccessViolationException))
                {
                    ReportMissing("cmd-analysis-interrupted");
                }
                return plan;
            }
            static bool CmdVarName(string s) => s.Length != 0 && s.Length <= 256 && s.All(c => c == '_' || char.IsLetterOrDigit(c));
            static string? ExpandCmd(string s, Dictionary<string, string> early, Dictionary<string, string> live, bool? delayed, bool certain)
            {
                string? Pass(string input, char sigil, Dictionary<string, string> env)
                {
                    var b = new StringBuilder();
                    for (int i = 0; i < input.Length; i++)
                    {
                        if (input[i] != sigil)
                        {
                            b.Append(input[i]);
                            continue;
                        }
                        int end = input.IndexOf(sigil, i + 1);
                        if (!certain || end <= i + 1)
                            return null;
                        string key = input.Substring(i + 1, end - i - 1);
                        if (!CmdVarName(key) || !env.TryGetValue(key, out var value) ||
                           value.IndexOfAny(new[] { '&', '|', '<', '>', '(', ')', '^', '"', '\r', '\n', '\0' }) >= 0 ||
                           (long)b.Length + value.Length > CmdSyntax.HardChars)
                            return null;
                        b.Append(value);
                        i = end;
                    }
                    return b.ToString();
                }
                var first = Pass(s, '%', early);
                if (first != null && first.IndexOf('^') >= 0)
                {
                    var b = new StringBuilder();
                    bool quoted = false;
                    for (int i = 0; i < first.Length; i++)
                    {
                        char c = first[i];
                        if (!quoted && c == '^')
                        {
                            if (++i == first.Length)
                                return null;
                            c = first[i];
                            if (c == '\r' || c == '\n')
                            {
                                if (c == '\r' && i + 1 < first.Length && first[i + 1] == '\n')
                                    ++i;
                                continue;
                            }
                            if (c == '"' || c == '!' || c == '%' || char.IsWhiteSpace(c))
                                return null;
                        }
                        else if (c == '"')
                            quoted = !quoted;
                        b.Append(c);
                    }
                    first = b.ToString();
                }
                if (first == null || first.IndexOf('!') < 0 || delayed == false)
                    return first;
                return delayed == true ? Pass(first, '!', live) : null;
            }
            // Conservative literal Windows arguments. Ambiguous nested quotes, escaped
            // quotes or multiline words are missing rather than guessed.
            static bool CmdWords(string line, out List<string> words)
            {
                words = new List<string>();
                var w = new StringBuilder();
                bool q = false, active = false;
                int slash = 0;
                foreach (char c in line)
                {
                    if (c == '"')
                    {
                        if (slash != 0)
                            return false;
                        q = !q;
                        active = true;
                    }
                    else if (!q && (c == ' ' || c == '\t'))
                    {
                        if (active)
                        {
                            words.Add(w.ToString());
                            w.Clear();
                            active = false;
                        }
                    }
                    else
                    {
                        if (c == '\0' || c == '\r' || c == '\n')
                            return false;
                        w.Append(c);
                        active = true;
                    }
                    slash = c == '\\' ? slash + 1 : 0;
                    if (words.Count > Limits.MaxArguments)
                        return false;
                }
                if (active)
                    words.Add(w.ToString());
                return !q && words.Count <= Limits.MaxArguments + 1;
            }
        }
    }
}
