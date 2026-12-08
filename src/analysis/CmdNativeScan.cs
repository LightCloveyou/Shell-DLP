using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace PowerShell7Guard
{
    // No application pointers cross the process boundary. Kind and child order
    // come from cmd's completed node tree, not from tokenizing Fragments.
    public sealed class CmdNativeNode
    {
        public sealed class Redirect
        {
            public int Fd
            {
                get;
            }
            public int Operation
            {
                get;
            }
            public string Target
            {
                get;
            }
            public Redirect(int fd, int op, string target)
            {
                Fd = fd;
                Operation = op;
                Target = target;
            }
        }
        public uint Kind
        {
            get;
        }
        public uint Flags
        {
            get;
        }
        public string Head
        {
            get;
        }
        public string Tail
        {
            get;
        }
        public IReadOnlyList<Redirect> Redirections
        {
            get;
        }
        public IReadOnlyList<CmdNativeNode> Children
        {
            get;
        }
        public CmdNativeNode(uint kind, uint flags, string head, string tail, Redirect[] redirects, CmdNativeNode[] children)
        {
            Kind = kind;
            Flags = flags;
            Head = head;
            Tail = tail;
            Redirections = Array.AsReadOnly((Redirect[])redirects.Clone());
            Children = Array.AsReadOnly((CmdNativeNode[])children.Clone());
        }
    }
    public sealed class CmdNativeUnit
    {
        public IReadOnlyList<string> Fragments
        {
            get;
        }
        public CmdNativeNode Root
        {
            get;
        }
        public CmdProcessContext Process
        {
            get;
        }
        public string Origin
        {
            get;
        }
        public CmdNativeUnit(string[] fragments, CmdNativeNode root, CmdProcessContext process, string origin)
        {
            Fragments = Array.AsReadOnly((string[])fragments.Clone());
            Root = root;
            Process = process;
            Origin = origin;
        }
    }
    public static partial class AstBridge
    {
        public static (int Decision, string Reason) ScanNativeCmd(CmdNativeUnit unit)
        {
            if (unit == null)
                throw new ArgumentNullException(nameof(unit));
            var ctx = new AdapterContext(RunspaceSession.CreateWithoutRunspace(), Stopwatch.StartNew());
            var result = ctx.NativeTreePlan(unit);
            return (result.Decision, result.Reason);
        }
        sealed partial class AdapterContext
        {
            // These tags describe only the verified cmd layout emitted by CmdGate.
            const uint CmdSimple = 0, CmdFor = 43, CmdIf = 44, CmdComment = 45, CmdFirstSequence = 46,
                CmdLastSequence = 47, CmdAnd = 48, CmdOr = 49, CmdPipe = 50, CmdGroup = 51,
                CmdSilent = 59, CmdHelp = 60;

            internal RulePlan NativeTreePlan(CmdNativeUnit unit)
            {
                var process = unit.Process;
                cwd = process.Directory;
                if (policy == null || policyProblem.Length != 0)
                {
                    ReportMissing("cmd-policy-unavailable");
                    return plan;
                }
                if (unit.Fragments.Count == 0 || unit.Fragments.Sum(s => (long)s.Length * 2) > Limits.MaxScriptBytes)
                {
                    ReportMissing("cmd-input-budget");
                    return plan;
                }
                var vars = process.Environment.ToDictionary(k => k.Key, k => k.Value, StringComparer.OrdinalIgnoreCase);
                var assigned = new Dictionary<string, Mark[]>(StringComparer.OrdinalIgnoreCase);
                bool envKnown = true;
                void UnmodeledEffects(bool inPipe)
                {
                    if (!inPipe)
                    {
                        envKnown = false;
                        cwd = null;
                    }
                    // Even a separate process may change files before later commands.
                    // Do not use current file bodies as precise post-command evidence.
                    if (!barrier)
                    {
                        barrier = true;
                        InvalidateFileFacts();
                    }
                }
                // The tree already contains percent-expanded command names and arguments.
                // The pre-expansion fragments do not identify which native field
                // received a percent expansion, so do not assign that provenance.
                bool PercentReference(string s)
                {
                    for (int i = s.IndexOf('%'); i >= 0 && i + 1 < s.Length;)
                    {
                        int end = s.IndexOf('%', i + 1);
                        if (end < 0)
                            return false;
                        if (end - i <= 257 && CmdVarName(s.Substring(i + 1, end - i - 1)))
                            return true;
                        i = end;
                    }
                    return false;
                }
                if (unit.Fragments.Any(PercentReference))
                    ReportMissing("cmd-percent-expansion-provenance");

                string? Late(string s, out Mark[] marks)
                {
                    marks = Array.Empty<Mark>();
                    if (process.DelayedExpansion == false || s.IndexOf('!') < 0)
                        return s;
                    if (process.DelayedExpansion != true || !envKnown || s.IndexOf('^') >= 0)
                        return null;
                    var b = new StringBuilder();
                    var origins = new List<Mark>();
                    for (int i = 0; i < s.Length; i++)
                    {
                        if (b.Length >= CmdSyntax.HardChars)
                            return null;
                        if (s[i] != '!')
                        {
                            b.Append(s[i]);
                            continue;
                        }
                        int end = s.IndexOf('!', i + 1);
                        if (end <= i + 1)
                            return null;
                        var k = s.Substring(i + 1, end - i - 1);
                        if (!IsWithinTimeBudget() || !CmdVarName(k) || !vars.TryGetValue(k, out var v) || (long)b.Length + v.Length > CmdSyntax.HardChars ||
                            v.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || "&|<>()^\"%!".Contains(c)))
                            return null;
                        b.Append(v);
                        i = end;
                        if (v.Length != 0)
                        {
                            assigned.TryGetValue(k, out var inherited);
                            var origin = "env:" + k;
                            origins.AddRange(SourceTagged(CreateTextPayload(v, origin, inherited), origin).Tags);
                        }
                    }
                    marks = MergeActiveMarks(origins);
                    return b.ToString();
                }

                Payload? Visit(CmdNativeNode n, bool maybe, bool inPipe, Payload? input = null, bool captureOutput = false)
                {
                    if (++statements > MaxStatements || !IsWithinTimeBudget())
                    {
                        ReportMissing("cmd-analysis-limit");
                        return null;
                    }
                    currentStage = statements;
                    if (n.Redirections.Count != 0)
                    {
                        ReportMissing("cmd-redirection");
                        maybe = true;
                    }
                    switch (n.Kind)
                    {
                        case CmdPipe:
                            {
                                // Redirected, grouped and nested sides can replace or
                                // duplicate their standard handles. Only pass the output
                                // of two directly bound, unredirected leaf commands.
                                bool direct = !inPipe && n.Redirections.Count == 0 && n.Children.Count == 2 &&
                                    n.Children.All(c => c.Kind == CmdSimple && c.Redirections.Count == 0);
                                if (direct)
                                {
                                    var output = Visit(n.Children[0], maybe, true, captureOutput: true);
                                    if (output == null)
                                        ReportMissing("cmd-pipeline-stream");
                                    Visit(n.Children[1], maybe, true, output);
                                }
                                else
                                {
                                    ReportMissing("cmd-pipeline-stream");
                                    foreach (var child in n.Children)
                                        Visit(child, maybe, true);
                                }
                                return null;
                            }
                        case CmdFirstSequence:
                        case CmdLastSequence:
                        case CmdAnd:
                        case CmdOr:
                            for (int i = 0; i < n.Children.Count; i++)
                                Visit(n.Children[i], maybe || (i > 0 && (n.Kind is CmdAnd or CmdOr)), inPipe);
                            return null;
                        case CmdGroup:
                        case CmdSilent:
                            foreach (var child in n.Children)
                                Visit(child, maybe, inPipe);
                            return null;
                        case CmdFor:
                        case CmdIf:
                            // FOR slot 16 is the body. IF slot 15 is the
                            // predicate; slot 16 and optional slot 18 execute.
                            ReportMissing("cmd-control-flow");
                            for (int i = n.Kind == CmdIf ? 1 : 0; i < n.Children.Count; i++)
                                Visit(n.Children[i], true, inPipe);
                            if (!inPipe)
                                envKnown = false;
                            return null;
                        case CmdComment:
                        case CmdHelp:
                            return null;
                        case CmdSimple:
                            break;
                        default:
                            ReportMissing("cmd-unmodeled-native-node");
                            UnmodeledEffects(inPipe);
                            return null;
                    }

                    // Internal commands in a pipe may be parsed again by cmd.
                    // Don't model expansion through that second parse.
                    if (inPipe && (n.Head.IndexOfAny("%!^".ToCharArray()) >= 0 || n.Tail.IndexOfAny("%!^".ToCharArray()) >= 0))
                    {
                        ReportMissing("cmd-pipe-expansion");
                        return null;
                    }
                    string? h = Late(n.Head, out _);
                    if (h == null)
                    {
                        ReportMissing("cmd-dynamic-arguments");
                        UnmodeledEffects(inPipe);
                        return null;
                    }
                    var name = h.Trim().Trim('"').ToLowerInvariant();
                    if (name is "set" or "echo")
                    {
                        if (name == "echo" && !captureOutput)
                            return null;
                        string? tail = Late(n.Tail, out var marks);
                        if (tail == null)
                        {
                            ReportMissing("cmd-dynamic-arguments");
                            if (!inPipe)
                                envKnown = false;
                            return null;
                        }
                        if (name == "echo")
                        {
                            // Keep evidence for the literal message without guessing
                            // cmd's output encoding, state or shell diagnostics.
                            var message = tail.TrimStart(' ', '\t');
                            return message.Trim().ToLowerInvariant() is "" or "on" or "off" ||
                                message.IndexOfAny("&|<>()^\"".ToCharArray()) >= 0 ? null :
                                UnknownValue("cmd-echo-stream-format", CreateTextPayload(message, "cmd:echo", marks));
                        }
                        int rawEquals = n.Tail.IndexOf('='), rawBang = n.Tail.IndexOf('!');
                        if (process.DelayedExpansion != false && rawBang >= 0 && (rawEquals < 0 || rawBang < rawEquals))
                        {
                            ReportMissing("cmd-set-dynamic-name");
                            if (!inPipe)
                                envKnown = false;
                            return null;
                        }
                        var s = tail.TrimStart(' ', '\t');
                        if (s.StartsWith("\"", StringComparison.Ordinal))
                        {
                            s = s.TrimEnd(' ', '\t');
                            if (s.EndsWith("\"", StringComparison.Ordinal) && s.Length >= 2)
                                s = s.Substring(1, s.Length - 2);
                        }
                        int eq = s.IndexOf('=');
                        if (eq > 0 && s.IndexOf('"') < 0 && CmdVarName(s.Substring(0, eq)))
                        {
                            if (!maybe && !inPipe && n.Redirections.Count == 0)
                            {
                                var k = s.Substring(0, eq);
                                vars[k] = s.Substring(eq + 1); // known deletion expands to empty
                                assigned[k] = marks;
                            }
                            else if (!inPipe)
                                envKnown = false;
                        }
                        else if (s.Length > 0)
                        {
                            ReportMissing("cmd-set-shape");
                            if (!inPipe)
                                envKnown = false;
                        }
                        return null;
                    }
                    if (name == "rem" || name == "exit" || name.StartsWith("echo(", StringComparison.Ordinal) || name == "echo.")
                        return null;
                    if (!CmdWords(n.Tail, out var argv) || argv.Count > Limits.MaxArguments)
                    {
                        ReportMissing("cmd-native-arguments");
                        UnmodeledEffects(inPipe);
                        return null;
                    }
                    var args = new List<Payload>(argv.Count);
                    var words = new List<string>(argv.Count);
                    foreach (var arg in argv)
                    {
                        string? value = Late(arg, out var marks);
                        if (value == null)
                        {
                            ReportMissing("cmd-dynamic-arguments");
                            UnmodeledEffects(inPipe);
                            return null;
                        }
                        args.Add(CreateTextPayload(value, "cmd:native-argument", marks));
                        words.Add(value);
                    }
                    if (name == "type")
                    {
                        if (words.Count != 1 || words[0].StartsWith("/", StringComparison.Ordinal) ||
                            words[0].IndexOfAny("&|<>()*?".ToCharArray()) >= 0 || CmdDeviceName(words[0]))
                        {
                            ReportMissing("cmd-type-arguments");
                            return null;
                        }
                        if (!captureOutput)
                            return null;
                        var body = InspectFilePayload(words[0], false, out _, inspectArchive: false);
                        if (!body.Complete)
                            ReportMissing("cmd-type-input");
                        return UnknownValue("cmd-type-stream-format", body);
                    }
                    var tool = Path.GetFileName(name);
                    if (tool.EndsWith(".exe", StringComparison.Ordinal))
                        tool = tool.Substring(0, tool.Length - 4);
                    if (NativeTransfers.TryGetValue(tool, out var adapter))
                    {
                        adapter(this, args.ToArray(), input);
                    }
                    else if (tool is "tasklist" or "systeminfo" or "hostname" or "whoami" or "ipconfig" or "reg" or "wevtutil")
                    {
                        // Reuse only passive source adapters; cmd's own variables
                        // are supplied by the target snapshot, never by the host.
                        var output = NativeRead(args.ToArray(), tool, null);
                        if (output.SourceRef.Length == 0 && output.Tags.Length == 0)
                            ReportMissing("cmd-native-reader:" + tool);
                        return output;
                    }
                    else
                    {
                        ReportMissing("cmd-unmodeled-command");
                        UnmodeledEffects(inPipe);
                    }
                    return null;
                }
                Visit(unit.Root, false, false);
                return plan;
            }

            static bool CmdDeviceName(string path)
            {
                var leaf = Path.GetFileName(path).Split('.')[0].TrimEnd(' ').ToUpperInvariant();
                return leaf is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                    leaf.Length == 4 && (leaf.StartsWith("COM", StringComparison.Ordinal) || leaf.StartsWith("LPT", StringComparison.Ordinal)) &&
                    "0123456789¹²³".Contains(leaf[3]);
            }
        }
    }
}
