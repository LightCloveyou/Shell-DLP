using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed partial class AdapterContext
        {
            int MaxStatements => (policy ?? Limits).MaxStatements;
            static int MaxExpressionDepth => Limits.MaxExpressionDepth;
            int MaxLoopIterations => (policy ?? Limits).MaxLoopIterations;
            int MaxForEachIterations => (policy ?? Limits).MaxForEachIterations;
            int MaxOutVariableRecords => (policy ?? Limits).MaxOutVariableRecords;
            int MaxJsonElements => (policy ?? Limits).MaxJsonElements;
            readonly IAnalysisSession session;
            Policy? policy;
            string policyProblem;
            readonly RulePlan plan = new RulePlan();
            readonly Dictionary<string, Payload> values = new Dictionary<string, Payload>(StringComparer.OrdinalIgnoreCase);
            readonly HashSet<string> plannedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            readonly Dictionary<string, Payload> predictedWrites = new Dictionary<string, Payload>(StringComparer.OrdinalIgnoreCase);
            readonly HashSet<object> visitedHttpMethods = new HashSet<object>();
            readonly HashSet<object> visitedNetwork = new HashSet<object>();
            readonly HashSet<string> scriptDefinitions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            readonly HashSet<(int Start, int End)> skippedBlocks = new HashSet<(int, int)>();
            readonly HashSet<(int Start, int End)> reachedBlocks = new HashSet<(int, int)>();
            int statements;
            readonly Stopwatch clock;
            string? cwd;
            bool locationWasSet;
            int filesRead, filesEnumerated;
            long fileBytesReserved;
            bool barrier;
            bool filesUnknown, variablesUnknown;
            Dictionary<string, Payload>? usingValues;
            int currentStage;
            int currentChain;
            Action? observeStatement;
            Action<StatementState, StatementExit>? observeAlternateExit;
            static readonly HashSet<string> OpaqueOutputOnly = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                { "sort-object", "measure-object" };
            bool uncertainProcessContext;
            bool TrustLoopback => !uncertainProcessContext && policy?.TrustLoopback == true && policyProblem.Length == 0;
            // Invalidate session observations, not the traversal or independent command classification.
            void InvalidateSessionFacts()
            {
                barrier = true;
                httpStates.Clear();
                values.Clear();
                plan.Assignments.Clear();
                InvalidateFileFacts();
            }
            internal AdapterContext(IAnalysisSession session, Stopwatch elapsed)
            {
                this.session = session;
                cwd = session.FileSystemLocation.Provider;
                policy = Store.Current(out policyProblem);
                plan.Configuration = policyProblem;
                clock = elapsed;
            }
            string Key(string name) => functionScopes.Count != 0 && !GlobalName(name) && !EnvName(name) ?
                functionScopes.Peek() + BaseName(name) : session.GetPolicyVariableKey(name);
            Rule? FindRule(string id) => policy?.Rules.FirstOrDefault(r => r.Id == id);
            Mark[] MergeActiveMarks(IEnumerable<Mark> items) => items.Where(t => FindRule(t.Id) != null)
                .GroupBy(x => (x.Id, x.Origin)).Select(x => x.First()).OrderByDescending(t => FindRule(t.Id)?.Action == "block").ToArray();
            bool IsWithinTimeBudget() => clock.ElapsedMilliseconds <= (policy ?? Limits).FileScanBudgetMs;

            static IEnumerable<Mark> KnownMarks(IEnumerable<Payload?> roots, HashSet<Payload>? visited = null)
            {
                var seen = visited ?? new HashSet<Payload>();
                var pending = new Stack<Payload>(roots.OfType<Payload>());
                while (pending.Count != 0)
                {
                    var item = pending.Pop();
                    if (!seen.Add(item))
                        continue;
                    foreach (var tag in item.Tags)
                        yield return tag;
                    if (item.Model != null)
                        foreach (var tag in item.Model.Marks)
                            yield return tag;
                    if (item.Elements != null)
                        foreach (var child in item.Elements)
                            pending.Push(child);
                    if (item.Map != null)
                        foreach (var child in item.Map.Values)
                            pending.Push(child);
                    if (item.Files != null)
                        foreach (var record in item.Files.Records)
                            pending.Push(record);
                    if (item.RecordRemainder != null)
                        pending.Push(item.RecordRemainder);
                }
            }

            static IEnumerable<FileReference> FilePathCandidates(Payload value)
            {
                if (value.FileObject is FileReference file)
                    yield return file;
                if (value.PathAlternatives is { } alternatives)
                    foreach (var path in alternatives)
                        yield return path;
                if (value.RecordRemainder?.PathAlternatives is { } remaining)
                    foreach (var path in remaining)
                        yield return path;
                foreach (var item in value.Files?.Records ?? value.Elements ?? Array.Empty<Payload>())
                {
                    if (item.FileObject != null)
                        yield return item.FileObject;
                    if (item.PathAlternatives != null)
                        foreach (var path in item.PathAlternatives)
                            yield return path;
                }
            }

            static Payload UnknownValue(string reason, params Payload?[] inputs)
            {
                var paths = inputs.OfType<Payload>().SelectMany(FilePathCandidates).Distinct().ToArray();
                var known = inputs.OfType<Payload>().ToArray();
                HttpObject? http = null;
                if (known.Length != 0 && known[0].HttpObject is HttpObject first && known.All(v => v.HttpObject?.Kind == first.Kind))
                {
                    http = known.Select(v => v.HttpObject!).Aggregate(JoinHttp);
                }
                return new Payload
                {
                    Issue = reason,
                    InspectionPartial = true,
                    HttpObject = http,
                    PathAlternatives = paths.Length == 0 ? null : paths,
                    Tags = KnownMarks(inputs).GroupBy(t => (t.Id, t.Origin)).Select(g => g.First()).ToArray()
                };
            }

            Payload CreateTextPayload(string? content, string origin, Mark[]? inherited = null)
            {
                var tags = (inherited ?? Array.Empty<Mark>()).ToList();
                var positions = tags.Select(t => (Start: 0, Tag: t)).ToList();
                bool materialized = content != null && (long)content.Length * sizeof(char) <= MaxContent;
                if (content != null && policy != null)
                {
                    foreach (var r in policy.Rules)
                    {
                        int first = int.MaxValue;
                        foreach (var needle in r.Texts)
                        {
                            int found = content.IndexOf(needle, StringComparison.Ordinal);
                            if (found >= 0 && found < first)
                                first = found;
                        }
                        if (first == int.MaxValue)
                            continue;
                        var mark = new Mark(r.Id, origin, origin);
                        tags.Add(mark);
                        positions.Add((first, mark));
                    }
                }
                return new Payload
                {
                    Text = materialized ? content : null,
                    Complete = materialized,
                    IsString = content != null,
                    Tags = MergeActiveMarks(tags),
                    TagPositions = positions.Take(Limits.MaxPositions).ToArray(),
                    SourceRef = origin,
                    Issue = materialized ? "" : content == null ? "payload-value" : "content-budget"
                };
            }

            Payload ResolveVariablePayload(string name)
            {
                var value = ResolveScopedVariablePayload(name);
                return EnvName(name) ? SourceTagged(value, "env:" + BaseName(name)) : value;
            }
            Payload ResolveScopedVariablePayload(string name)
            {
                if (values.TryGetValue(Key(name), out var found))
                    return found;
                if (functionScopes.Count != 0 && !name.Contains(':'))
                {
                    foreach (var scope in functionScopes.Skip(1))
                        if (values.TryGetValue(scope + name, out found))
                            return found;
                    if (values.TryGetValue(session.GetPolicyVariableKey(name), out found))
                        return found;
                }
                return barrier || variablesUnknown ? Missing("session-state-changed") : ReadSessionVariablePayload(name);
            }

            Payload ReadSessionVariablePayload(string name)
            {
                var raw = session.ReadVariableForPolicy(name);
                if (raw.Structured != null)
                    return SnapshotPayload(raw.Structured, "$" + name);
                if (!raw.Known || raw.Text == null)
                    return Missing(raw.Source == "variable-not-found" ? "variable-value" : raw.Source);
                var value = CreateTextPayload(raw.Text, "$" + name, raw.Marks);
                value.IsString = raw.Type == "String";
                value.ScalarTruth = ScalarTruth(raw.Type, raw.Text);
                if (NumericScalar(raw.Type))
                    value.NumericType = raw.Type;
                if (EnvName(name) && policy != null)
                {
                    if (!Store.RefreshDerived(file: false))
                    {
                        value.Complete = false;
                        value.Issue = "persistent-generation";
                    }
                    foreach (var scope in new[] { "user", "machine" })
                    {
                        var owner = DurableEnv.Owner(scope);
                        if (owner == null)
                            continue;
                        var old = Store.Persistent(scope, owner, BaseName(name)).ToArray();
                        var envKey = EnvKey(scope, BaseName(name));
                        if (PendingFiles.ContainsKey(envKey))
                        {
                            value.Complete = false;
                            value.Issue = "persistent-variable-pending";
                            continue;
                        }
                        if (old.Length == 0 && !HasWitness(envKey))
                            continue;
                        if (!DurableEnv.Read(scope, BaseName(name), out var actual, out var stamp) ||
                            old.Any(s => s.GetString("stamp") != stamp) || actual != raw.Text)
                        {
                            value.Complete = false;
                            value.Issue = "persistent-variable-stale";
                        }
                        if (stamp != null && actual == raw.Text)
                            value.Tags = MergeActiveMarks(value.Tags.Concat(Witness(envKey, stamp).Select(m => m.Via("$" + name)))
                                .Concat(old.Where(s => s.GetString("stamp") == stamp).Select(s =>
                                    new Mark(s.GetString("rule_id"), s.GetString("origin"), s.GetString("route")).Via("$" + name))));
                    }
                }
                return value;
            }
            Payload EvaluateExpressionValue(object? node, int depth = 0)
            {
                if (node is Payload bound)
                    return bound;
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return Missing("expression-limit");
                if (GetNodeKind(node) == "ConvertExpressionAst" && TypeName(ReadProperty(node, "Type")) is ("xml" or "xml.xmldocument" or "system.xml.xmldocument"))
                    return HttpObjectValue(new HttpObject(HttpObjectKind.XmlDocument,
                        body: LoadXmlSource(EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1), "dom-xml", false, false)));
                var literal = GetStringLiteral(node);
                if (literal != null)
                    return CreateTextPayload(literal, "literal");
                if (GetNodeKind(node) == "UsingExpressionAst")
                {
                    var captured = GetVariableName(ReadProperty(node, "SubExpression"));
                    return usingValues != null && usingValues.TryGetValue(Key(captured), out var value) ?
                        value : Missing("using-variable");
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" &&
                    ToText(ReadProperty(ReadProperty(ReadProperty(node, "Type"), "TypeName"), "FullName")).ToLowerInvariant() is "uri" or "system.uri")
                {
                    var inner = EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    return inner.Complete && inner.IsString && NormalizeHttpEndpoint(inner.Text) != null ? inner : Missing("uri-cast-value");
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" &&
                    ToText(ReadProperty(ReadProperty(ReadProperty(node, "Type"), "TypeName"), "FullName")).ToLowerInvariant() is
                        ("pscustomobject" or "system.management.automation.pscustomobject") &&
                    GetNodeKind(ReadProperty(node, "Child")) == "HashtableAst")
                {
                    var obj = StructuredValue(ReadProperty(node, "Child"), depth + 1) ?? Missing("pscustomobject-fields");
                    if (obj.Map == null || !obj.Complete)
                        return obj;
                    if (obj.Map.TryGetValue("PSTypeName", out var declared))
                    {
                        if (ExactString(declared) is not string type || type.Length == 0 || type.Length > Limits.MaxRuntimeChars)
                            return Missing("custom-object-type-name");
                        obj.Map.Remove("PSTypeName");
                        obj.MemberDisplayType = type;
                    }
                    obj.ReadType = "System.Management.Automation.PSCustomObject";
                    return obj;
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" && TypeName(ReadProperty(node, "Type")) is
                    ("system.net.httpwebrequest" or "net.httpwebrequest" or "system.net.webrequest" or "net.webrequest"))
                {
                    var request = EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    return request.HttpObject?.Kind == HttpObjectKind.Request ? request : Missing("request-cast");
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" && HttpType(TypeName(ReadProperty(node, "Type"))) is
                    ("collections.generic.dictionary[string,string]" or "collections.generic.dictionary[system.string,system.string]"))
                {
                    var source = EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    if (source.Map == null)
                        return Missing("form-dictionary-shape");
                    return HttpObjectValue(new HttpObject(HttpObjectKind.Fields, fields: new Dictionary<string, Payload>(source.Map, StringComparer.Ordinal)));
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" && HttpType(TypeName(ReadProperty(node, "Type"))) is string referenceType &&
                    (referenceType == "object" || StreamReferenceType(referenceType)))
                {
                    var value = EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    return referenceType == "object" || IsStreamValue(value) ? value : UnknownValue("reference-cast", value);
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" && TypeName(ReadProperty(node, "Type")) is ("byte[]" or "system.byte[]"))
                {
                    var source = EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    if (source.Bytes != null || source.Model?.Kind == ModelKind.PackedBytes)
                        return source;
                    if (source.ByteRecordData != null)
                        return Bytes(source.ByteRecordData, "byte array", MergeActiveMarks(KnownMarks(new[] { source })));
                    if (!source.Complete || source.InspectionPartial || source.RecordRemainder != null || source.FirstUncertainIndex != null)
                        return SymbolicBytes("byte-array-conversion-incomplete", source);
                    var data = new List<byte>();
                    foreach (var item in source.Elements ?? new[] { source })
                    {
                        if (!item.Complete || !byte.TryParse(item.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var b) ||
                            data.Count >= MaxContent)
                            return UnknownValue("byte-array-conversion", source);
                        data.Add(b);
                    }
                    return Bytes(data.ToArray(), "byte array", MergeActiveMarks(KnownMarks(new[] { source })));
                }
                if (GetNodeKind(node) == "ConvertExpressionAst" && TypeName(ReadProperty(node, "Type")) is ("void" or "system.void"))
                {
                    EvaluateExpressionValue(ReadProperty(node, "Child"), depth + 1);
                    return Missing("no-expression-output");
                }
                var variable = GetVariableName(node);
                if (variable.Equals("true", StringComparison.OrdinalIgnoreCase) || variable.Equals("false", StringComparison.OrdinalIgnoreCase))
                {
                    var boolean = CreateTextPayload(variable.Equals("true", StringComparison.OrdinalIgnoreCase) ? "True" : "False", "boolean");
                    boolean.IsString = false;
                    boolean.ScalarTruth = boolean.Text == "True";
                    return boolean;
                }
                if (SafeName(variable))
                    return ResolveVariablePayload(variable);
                if (GetNodeKind(node) == "ParenExpressionAst")
                {
                    var nestedPipeline = ReadProperty(node, "Pipeline");
                    if (GetNodeKind(nestedPipeline) == "PipelineChainAst")
                        return Pipeline(nestedPipeline, depth + 1) ?? Missing("parenthesized-output");
                    var elements = EnumerateItems(ReadProperty(nestedPipeline, "PipelineElements")).Take(2).ToArray();
                    if (elements.Length == 1 && GetNodeKind(elements[0]) == "CommandExpressionAst" &&
                        !EnumerateItems(ReadProperty(elements[0], "Redirections")).Any())
                        return EvaluateExpressionValue(ReadProperty(elements[0], "Expression"), depth + 1);
                    if (elements.Length != 0)
                        return Pipeline(ReadProperty(node, "Pipeline"), depth + 1) ?? Missing("parenthesized-output");
                }
                if (GetNodeKind(node) == "BinaryExpressionAst" && ToText(ReadProperty(node, "Operator")) == "Plus")
                {
                    var left = EvaluateExpressionValue(ReadProperty(node, "Left"), depth + 1);
                    var right = EvaluateExpressionValue(ReadProperty(node, "Right"), depth + 1);
                    if (left.IsString && right.IsString && left.Text != null && right.Text != null &&
                        left.Complete && right.Complete && (long)left.Text.Length + right.Text.Length <= MaxContent)
                    {
                        return ComposedText(left.Text + right.Text, "concatenation", left.Tags.Concat(right.Tags),
                            Positions(left, 0, "concatenation").Concat(Positions(right, left.Text.Length, "concatenation")));
                    }
                    return UnknownValue("concatenation-input", left, right);
                }
                return DotNetExpression(node, depth) ?? StructuredValue(node, depth) ?? Transform(node, depth) ?? ModelExpression(node, depth) ?? Missing("dynamic-value");
            }
            static string GetNormalizedCommandName(object command) => GetCommandName(command).ToLowerInvariant();
            static bool LiteralPathCommand(string name) => name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                (name.Contains("/") || name.Contains("\\"));
            static string NormalizeToolName(string name)
            {
                if (LiteralPathCommand(name))
                    name = name.Substring(Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\')) + 1);
                return name.EndsWith(".exe", StringComparison.Ordinal) ? name.Substring(0, name.Length - 4) : name;
            }
            string ResolveLocalCommandName(string raw)
            {
                if (raw.EndsWith(".com", StringComparison.Ordinal) && Path.GetFileName(raw.Replace('/', '\\')) == "tree.com")
                    return "native-read:tree";
                if (raw.EndsWith(".com", StringComparison.Ordinal) &&
                    Path.GetFileName(raw.Replace('/', '\\')) == "more.com")
                    return "native-read:more";
                if (raw.EndsWith(".exe", StringComparison.Ordinal))
                {
                    var program = NormalizeToolName(raw);
                    if (NativeReaders.Contains(program))
                        return "native-read:" + program;
                    return NativeTransfers.ContainsKey(program) || IsPythonTool(program) || program == "git" ? program : raw;
                }
                if (raw == "microsoft.powershell.core\\foreach-object" ||
                    (raw is "%" or "foreach") && session.IsStockAlias(raw, "ForEach-Object", "Microsoft.PowerShell.Core"))
                    return "foreach-object";
                if (raw == "microsoft.powershell.diagnostics\\get-winevent")
                    return "get-winevent";
                if (raw == "cimcmdlets\\get-ciminstance")
                    return "get-ciminstance";
                if (raw == "microsoft.powershell.security\\get-acl")
                    return "get-acl";
                if (raw == "microsoft.powershell.core\\get-history")
                    return "get-history";
                if (raw == "nettcpip\\get-netipconfiguration")
                    return "get-netipconfiguration";
                if (raw == "bitstransfer\\start-bitstransfer")
                    return "start-bitstransfer";
                if (raw == "microsoft.powershell.archive\\expand-archive")
                    return "expand-archive";
                if (raw == "microsoft.powershell.archive\\compress-archive")
                    return "compress-archive";
                if (raw == "microsoft.powershell.management\\join-path")
                    return "join-path";
                if ((raw is "gci" or "ls" or "dir") && session.IsStockAlias(raw, "Get-ChildItem"))
                    return "get-childitem";
                if (ReaderAliases.TryGetValue(raw, out var readerAlias) && session.IsStockAlias(raw, readerAlias.Name, readerAlias.Module))
                    return readerAlias.Name.ToLowerInvariant();
                if (raw is ("cd" or "sl" or "chdir") && session.IsStockAlias(raw, "Set-Location") ||
                    raw == "microsoft.powershell.management\\set-location")
                    return "set-location";
                if (raw == "get-content" || raw == "microsoft.powershell.management\\get-content")
                    return "get-content";
                if ((raw is "cat" or "gc" or "type") && session.IsStockAlias(raw, "Get-Content"))
                    return "get-content";
                if (raw == "iwr" && session.IsStockAlias(raw, "Invoke-WebRequest", "Microsoft.PowerShell.Utility"))
                    return "invoke-webrequest";
                if (raw == "irm" && session.IsStockAlias(raw, "Invoke-RestMethod", "Microsoft.PowerShell.Utility"))
                    return "invoke-restmethod";
                const string management = "microsoft.powershell.management\\";
                if (raw.StartsWith(management, StringComparison.Ordinal) && raw.Substring(management.Length) is
                    ("start-process" or "get-item" or "get-childitem" or "set-content" or "add-content" or "copy-item" or "clear-content" or "move-item" or "remove-item" or "rename-item" or "resolve-path" or "convert-path" or "get-itemproperty" or "get-itempropertyvalue" or "get-clipboard" or "get-process" or "get-service" or "get-computerinfo" or "get-location"))
                    return raw.Substring(management.Length);
                const string utility = "microsoft.powershell.utility\\";
                if (raw.StartsWith(utility, StringComparison.Ordinal))
                {
                    var cmdlet = raw.Substring(utility.Length);
                    if (!NativeTransfers.ContainsKey(cmdlet) && !IsPythonTool(cmdlet) && cmdlet != "git")
                        return cmdlet;
                }
                return NativeReaders.Contains(raw) ? "native-read:" + raw : raw;
            }
            static bool IsNetworkCommand(string cmd) => cmd == "invoke-webrequest" || cmd == "invoke-restmethod" ||
                NativeTransfers.ContainsKey(cmd) || IsPythonTool(cmd) || cmd == "git" || cmd == "start-bitstransfer";

            bool ShadowedInScript(string raw, string resolved) => !raw.Contains("\\") && !raw.Contains("/") &&
                (scriptDefinitions.Contains(raw) ||
                 (ReaderAliases.ContainsKey(raw) && scriptDefinitions.Contains(resolved)) ||
                 ((raw is "iwr" or "irm" or "gc" or "cat" or "type" or "%" or "foreach" or "gci" or "ls" or "dir") && scriptDefinitions.Contains(resolved)));

            void InvalidateOutputFile(Payload output, bool dashMeansStdout = false)
            {
                if (dashMeansStdout && output.Complete && output.Text == "-")
                    return;
                var path = Disk.Bind(output.Complete ? output.Text : null, cwd);
                if (path == null || barrier)
                {
                    InvalidateFileFacts();
                    return;
                }
                ForgetFilePrediction(path);
            }
            void UnknownVariableWrite()
            {
                variablesUnknown = true;
                foreach (var key in values.Keys.ToArray())
                    values[key] = UnknownValue("possible-variable-write", values[key]);
                plan.Assignments.Clear();
            }
            void InvalidateOutputVariable(Payload output, bool allowAppend = false)
            {
                var name = output.Text;
                bool rawAppend = allowAppend && name?.StartsWith("+", StringComparison.Ordinal) == true;
                if (rawAppend)
                    name = name!.Substring(1);
                if (!output.Complete || name == null || !SafeName(name))
                {
                    UnknownVariableWrite();
                    return;
                }
                var key = Key(name);
                values[key] = rawAppend ? UnknownValue("stream-output-variable", ResolveVariablePayload(name)) : Missing("stream-output-variable");
                plan.Assignments.Remove(key);
            }

            sealed class CommandCapture
            {
                internal readonly object Command;
                internal Payload? Destination, Records;
                internal bool NoEnumerate;
                internal CommandCapture(object command)
                {
                    Command = command;
                }
            }
            CommandCapture? capture;

            void WriteOutVariable(Payload destination, Payload? output, bool noEnumerate)
            {
                var raw = destination.Text;
                bool append = raw?.StartsWith("+", StringComparison.Ordinal) == true;
                var name = append ? raw!.Substring(1) : raw;
                if (!destination.Complete || name == null || !SafeName(name) || EnvName(name))
                {
                    UnknownVariableWrite();
                    return;
                }

                var prefix = new List<Payload>();
                var remainingPaths = new HashSet<FileReference>();
                var remainingMarks = new Dictionary<(string, string), Mark>();
                bool partial = false;
                long? count = 0;
                void Remainder(Payload item)
                {
                    partial = true;
                    foreach (var mark in KnownMarks(new[] { item }))
                        remainingMarks[(mark.Id, mark.Origin)] = mark;
                    remainingPaths.UnionWith(FilePathCandidates(item));
                }
                void AddOutput(Payload? value, bool single)
                {
                    if (value == null)
                        return;
                    var items = single ? new[] { value } : value.Files?.Records ?? value.Elements ?? new[] { value };
                    foreach (var item in items)
                    {
                        // Enumeration and unknown command output can represent any number of records.
                        if ((item.UnmaterializedFileRecords || !item.Complete && !item.IsString) && item.Elements == null && item.FileObject == null &&
                            item.Bytes == null && !single)
                        {
                            count = null;
                            Remainder(item);
                            continue;
                        }
                        count++;
                        if (!partial && prefix.Count < MaxOutVariableRecords)
                            prefix.Add(item);
                        else
                            Remainder(item);
                    }
                    if (!single && (value.RecordRemainder != null || value.Elements != null && (!value.Complete || value.InspectionPartial)))
                    {
                        count = count + (value.RecordCount - items.Length);
                        Remainder(value.RecordRemainder ?? value);
                    }
                }
                var prior = append ? ResolveVariablePayload(name) : null;
                if (prior != null && prior.Issue != "variable-value")
                    AddOutput(prior, false);
                AddOutput(output, noEnumerate);
                var remainder = partial ? new Payload
                {
                    InspectionPartial = true,
                    Issue = "out-variable-record-limit",
                    Tags = MergeActiveMarks(remainingMarks.Values),
                    PathAlternatives = remainingPaths.Count == 0 ? null : remainingPaths.ToArray()
                } : null;
                var captured = new Payload
                {
                    Elements = prefix.ToArray(),
                    Complete = !partial,
                    InspectionPartial = partial,
                    SourceRef = "$" + name,
                    Issue = remainder?.Issue ?? "",
                    RecordCount = count,
                    RecordRemainder = remainder
                };
                captured.Tags = MergeActiveMarks(KnownMarks(prefix).Concat(remainder?.Tags ?? Array.Empty<Mark>())
                    .Concat(prior?.Tags ?? Array.Empty<Mark>()).Concat(output?.Tags ?? Array.Empty<Mark>()));
                values[Key(name)] = captured;
                plan.Assignments.Remove(Key(name));
            }
            bool? Truth(Payload value, int depth = 0)
            {
                if (!StackAvailable || depth > MaxExpressionDepth || !value.Complete)
                    return null;
                if (value.Elements is { } list)
                    return list.Length == 1 ? Truth(list[0], depth + 1) : list.Length != 0;
                if (value.IsString)
                    return value.Text?.Length > 0;
                return value.ScalarTruth;
            }
            static bool NumericScalar(string type) => type is "Byte" or "SByte" or "Int16" or "UInt16" or
                "Int32" or "UInt32" or "Int64" or "UInt64" or "Decimal" or "Single" or "Double";
            static bool IsIncrement(string op) =>
                op is "PlusPlus" or "PostfixPlusPlus" or "MinusMinus" or "PostfixMinusMinus";

            Payload ApplyIncrement(object? expression, string op)
            {
                var name = GetVariableName(ReadProperty(expression, "Child"));
                if (!SafeName(name) || EnvName(name))
                {
                    InvalidateSessionFacts();
                    return Missing("increment-target");
                }
                var previous = ResolveVariablePayload(name);
                var key = Key(name);
                int delta = op.Contains("Plus", StringComparison.Ordinal) ? 1 : -1;
                var next = Missing("increment-value");
                if (previous.Complete && previous.NumericType is ("Int32" or "Int64") &&
                    long.TryParse(previous.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) &&
                    !(value == long.MaxValue && delta == 1) && !(value == long.MinValue && delta == -1))
                {
                    long sum = value + delta;
                    next = CreateTextPayload(sum.ToString(CultureInfo.InvariantCulture), "$" + name,
                        previous.Tags.Select(m => m.Via("increment")).ToArray());
                    next.IsString = false;
                    next.ScalarTruth = sum != 0;
                    next.NumericType = previous.NumericType == "Int32" && sum >= int.MinValue && sum <= int.MaxValue
                        ? "Int32" : "Int64";
                }
                values[key] = next;
                plan.Assignments.Remove(key);
                return op.StartsWith("Postfix", StringComparison.Ordinal) && next.Complete ? previous : next;
            }

            string?[] FlattenNative(object command, out Payload?[] boundValues)
            {
                if (command is Payload[] prepared)
                {
                    boundValues = prepared;
                    return prepared.Select(v => v.Complete ? v.Text : null).ToArray();
                }
#if GUARD_CMD_NATIVE
                // Both cmd entry points materialize Payload[] before invoking a
                // native-tool adapter. No PowerShell AST or Runspace exists in
                // this build. Reject a violated boundary rather than retaining
                // the unreachable reflection-driven PowerShell evaluator in AOT.
                throw new InvalidOperationException("cmd adapters require materialized arguments");
#else
                var nodes = EnumerateItems(ReadProperty(command, "CommandElements")).Skip(1).ToArray();
                var values = new List<Payload?>();
                var flat = new List<string?>();
                void Add(string? text, Payload? value = null)
                {
                    flat.Add(text);
                    values.Add(value);
                }
                foreach (var n in nodes)
                {
                    if (GetNodeKind(n) == "CommandParameterAst")
                        Add(ReadProperty(n, "Argument") == null ? ReadProperty(ReadProperty(n, "Extent"), "Text") as string : null);
                    else
                    {
                        var value = GetNodeKind(n) == "ConstantExpressionAst" && ReadProperty(n, "Value") is IFormattable number
                            ? CreateTextPayload(number.ToString(null, CultureInfo.InvariantCulture), "native-number") : EvaluateExpressionValue(n);
                        if (Equals(ReadProperty(n, "Splatted"), true))
                        {
                            if (!value.Complete || value.InspectionPartial || value.Elements == null)
                                Add(null);
                            else
                                foreach (var item in value.Elements.Take(ProbeCount(Limits.MaxArguments)))
                                    Add(item.Complete ? item.Text : null, item);
                        }
                        else
                            Add(value.Complete ? value.Text : null, value);
                    }
                    if (flat.Count > Limits.MaxArguments)
                        break;
                }
                boundValues = values.ToArray();
                return flat.ToArray();
#endif
            }
            void AnalyzeGitCommand(object command)
            {
                var arguments = FlattenNative(command, out _);
                bool namedGit = command is not Payload[] && GetNormalizedCommandName(command) is ("git" or "git.exe");
                string? directory = cwd;
                int index = 0;
                while (index < arguments.Length && arguments[index] != "push")
                {
                    var option = arguments[index++];
                    if (option is "commit" or "remote")
                    {
                        if (namedGit && !barrier && !uncertainProcessContext && plan.Work.Count < MaxEffects && IsWithinTimeBudget() &&
                            (option == "commit" || arguments.ElementAtOrDefault(index) is ("add" or "remove" or "rename" or "set-url")) &&
                            GitProof.Observe(directory, option == "commit" ? option : "remote." + arguments[index]) is GitProof.JournalUpdate update)
                            plan.Work.Add(new PolicyWork { Journal = update, Target = update.RepoPath });
                        return;
                    }
                    if (option == "-C" && index < arguments.Length)
                    {
                        var path = arguments[index++];
                        if (path != "")
                            directory = Disk.Bind(path, directory);
                    }
                    else if (option is not ("--no-pager" or "-P" or "--no-optional-locks"))
                    {
                        if (arguments.Skip(index).Contains("push"))
                            RecordOutboundTransferDecision("git push", null, Array.Empty<Payload>(), "git-global-options");
                        return;
                    }
                }
                if (index == arguments.Length)
                    return;
                arguments = arguments.Skip(index).ToArray();
                if (arguments.Length > Limits.MaxArguments)
                {
                    RecordOutboundTransferDecision("git push", null, Array.Empty<Payload>(), "git-argument-limit");
                    return;
                }
                if (TrustLoopback && !barrier && arguments.Length > 1 && LoopbackSsh(arguments[1]))
                {
                    SkipLoopback("git push", arguments[1]);
                    return;
                }
                var pushArgs = arguments.Skip(1).ToArray();
                if (plan.Work.Any(w => w.Journal != null && (directory == null || PathEq(directory, w.Target) || InFolder(directory, w.Target))))
                {
                    RecordOutboundTransferDecision("git push", null, Array.Empty<Payload>(), "git-mutation-not-yet-observed");
                    return;
                }
                var proof = GitProof.TryRead(directory, pushArgs, policy);
                if (namedGit && !barrier && !uncertainProcessContext && policy != null && policyProblem.Length == 0 &&
                    (proof == null || proof.Network && !proof.Loopback && proof.Parts.Any(p => !p.Complete || p.InspectionPartial)))
                {
                    var local = GitProof.LocalPush(directory, pushArgs, policy, IsWithinTimeBudget);
                    if (proof == null)
                        proof = local;
                    else if (local != null)
                        proof.Parts = proof.Parts.Concat(local.Parts).ToArray();
                }
                if (proof == null)
                    RecordOutboundTransferDecision("git push", GitProof.RemoteOperand(pushArgs), Array.Empty<Payload>(), "git-baseline-or-preflight");
                else if (TrustLoopback && !barrier && proof.Loopback)
                    SkipLoopback("git push", proof.Endpoint);
                else if (proof.Network)
                {
                    Func<bool>? permit = null;
                    if (policy is Policy p && p.GitRemoteAllowlist.Count != 0 && !p.InvalidGitRemoteAllowlist &&
                        namedGit && !barrier && !uncertainProcessContext && StandaloneGitCommand(command))
                        permit = () => GitProof.PermitsSensitivePush(directory, pushArgs, proof.Endpoint, p, IsWithinTimeBudget);
                    RecordOutboundTransferDecision("git push", proof.Endpoint, proof.Parts, permitGitRemote: permit);
                }
            }

            Payload? Pipeline(object? node, int depth = 0, bool backgroundScope = false)
            {
                if (node == null)
                    return null;
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return Missing("expression-limit");
                var kind = GetNodeKind(node);
                if (kind == "CommandExpressionAst")
                    return Expression(ReadProperty(node, "Expression"), depth);
                if (kind is not ("PipelineAst" or "PipelineChainAst"))
                    return Missing("control-flow");
                if (!backgroundScope && Equals(ReadProperty(node, "Background"), true))
                {
                    var entry = new StatementState(this, preserveMutableValues: true);
                    InvalidateSessionFacts();
                    try
                    {
                        Pipeline(node, depth, backgroundScope: true);
                    }
                    finally { RestoreStatementState(entry); }
                    InvalidateFileFacts();
                    ReportMissing("background-effects");
                    return Missing("background-output");
                }
                if (kind == "PipelineChainAst")
                    return PipelineChain(node, depth);
                Payload? result = null;
                var elements = EnumerateItems(ReadProperty(node, "PipelineElements")).Take(ProbeCount(MaxEffects)).ToArray();
                int parentStage = currentStage, parentChain = currentChain;
                currentChain = 1;
                for (int index = 0; index < Math.Min(MaxEffects, elements.Length); index++)
                {
                    var element = elements[index];
                    currentStage = index + 1;
                    var incoming = result;
                    result = AnalyzeStage(element, incoming, depth);
                    if (result?.Issue == "no-expression-output")
                        result = null;
                    if (incoming is { Complete: false } && result is { Complete: true })
                        currentChain++;

                    foreach (var redir in EnumerateItems(ReadProperty(element, "Redirections")).Take(MaxEffects))
                    {
                        if (GetNodeKind(redir) == "FileRedirectionAst" && ToText(ReadProperty(redir, "FromStream")) == "Output")
                        {
                            var path = EvaluateExpressionValue(ReadProperty(redir, "Location")).Text;
                            PlanWrite(path, result ?? Missing("redirect-input"), null, Equals(ReadProperty(redir, "Append"), true));
                            result = null;
                        }
                        else if (GetNodeKind(redir) == "FileRedirectionAst")
                        {
                            UncertainWrite("file-redirection-stream", EvaluateExpressionValue(ReadProperty(redir, "Location")).Text);
                            if (ToText(ReadProperty(redir, "FromStream")) == "All")
                                result = null;
                        }
                        else
                            result = UnknownValue("stream-redirection", result);
                    }
                }
                currentStage = parentStage;
                currentChain = parentChain;
                if (elements.Length > MaxEffects)
                {
                    ReportMissing("pipeline-limit");
                    InvalidateSessionFacts();
                    return Missing("pipeline-limit");
                }
                return result;
            }

            Payload? PipelineChain(object node, int depth)
            {
                var left = ReadProperty(node, "LhsPipelineChain");
                var right = ReadProperty(node, "RhsPipeline");
                var first = Pipeline(left, depth + 1);
                var literal = ReadProperty(SingleElement(left), "Expression");
                bool definitelySucceeded = GetNodeKind(literal) is "StringConstantExpressionAst" or "ConstantExpressionAst" ||
                    GetVariableName(literal).ToLowerInvariant() is "true" or "false" or "null";
                if (definitelySucceeded && ToText(ReadProperty(node, "Operator")) == "OrOr")
                {
                    SkipBranch(right);
                    return first;
                }
                var skipped = definitelySucceeded ? null : new StatementState(this);
                ReachBranch(right);
                var second = Pipeline(right, depth + 1);
                if (skipped != null)
                {
                    skipped.Join(new StatementState(this));
                    RestoreStatementState(skipped);
                    ReportMissing("pipeline-chain-condition");
                }
                else if (first == null || second == null)
                    return first ?? second;
                var parts = new[] { first, second }.OfType<Payload>().ToArray();
                return parts.Length == 0 ? null : new Payload
                {
                    Elements = parts,
                    Tags = MergeActiveMarks(parts.SelectMany(p => p.Tags)),
                    InspectionPartial = true,
                    Issue = "pipeline-chain-output"
                };
            }

            Payload? AnalyzeStage(object element, Payload? input, int depth)
            {
                var parent = capture;
                capture = new CommandCapture(element);
                try
                {
                    var result = AnalyzeStageCore(element, input?.DeferredDirectory == null ? input : MaterializeDirectory(input), depth);
                    if (capture.Destination is Payload destination)
                        WriteOutVariable(destination, capture.Records ?? result, capture.NoEnumerate);
                    return result;
                }
                finally { capture = parent; }
            }

            Payload? AnalyzeStageCore(object element, Payload? input, int depth)
            {
                if (GetNodeKind(element) == "CommandExpressionAst")
                    return Expression(ReadProperty(element, "Expression"), depth);
                if (GetNodeKind(element) != "CommandAst")
                {
                    InvalidateSessionFacts();
                    return Missing("pipeline-element");
                }

                var raw = GetNormalizedCommandName(element);
                var op = ToText(ReadProperty(element, "InvocationOperator"));
                if (raw.Length == 0 && op == "Ampersand")
                {
                    var head = EnumerateItems(ReadProperty(element, "CommandElements")).FirstOrDefault();
                    if (GetNodeKind(head) == "VariableExpressionAst")
                    {
                        var command = EvaluateExpressionValue(head);
                        if (command.Complete && command.IsString && command.Text != null)
                        {
                            var candidate = command.Text.ToLowerInvariant();
                            if (NativeTransfers.ContainsKey(NormalizeToolName(candidate)) || IsPythonTool(NormalizeToolName(candidate)) || NativeReaders.Contains(NormalizeToolName(candidate)) || functions.ContainsKey(candidate) ||
                                (!candidate.EndsWith(".exe", StringComparison.Ordinal) &&
                                 ResolveLocalCommandName(candidate) is ("invoke-webrequest" or "invoke-restmethod")))
                                raw = candidate;
                        }
                    }
                }
                var name = ResolveLocalCommandName(raw);
                if (IsNetworkCommand(name))
                    visitedNetwork.Add(element);
                if (op is ("Unknown" or "Ampersand") && functions.TryGetValue(raw, out var definitions) && !session.HasAlias(raw))
                    return CallFunctions(definitions, element, input, depth + 1);
                bool archiveCommand = name is "compress-archive" or "expand-archive";
                bool? archiveDefinition = archiveCommand ? session.IsStockArchiveCommand(name, raw.Contains("\\")) : false;
                bool shadowedInScript = ShadowedInScript(raw, name);
                if ((op != "Unknown" && (op != "Ampersand" || raw.Length == 0)) || shadowedInScript ||
                    (archiveCommand ? archiveDefinition != true :
                     !LiteralPathCommand(raw) && session.IsCommandShadowed(raw) &&
                     !(name == "set-location" && session.IsStockAlias(raw, "Set-Location")) &&
                     !(name == "get-childitem" && session.IsStockAlias(raw, "Get-ChildItem")) &&
                     !(name == "foreach-object" && (raw is "%" or "foreach") && session.IsStockAlias(raw, "ForEach-Object", "Microsoft.PowerShell.Core")) &&
                     !(name == "get-content" && session.IsStockAlias(raw, "Get-Content")) &&
                     !(ReaderAliases.TryGetValue(raw, out var readerAlias) && readerAlias.Name.Equals(name, StringComparison.OrdinalIgnoreCase)
                         && session.IsStockAlias(raw, readerAlias.Name, readerAlias.Module)) &&
                     !(raw == "iwr" && name == "invoke-webrequest") && !(raw == "irm" && name == "invoke-restmethod")))
                {
                    if (IsNetworkCommand(name))
                        RecordOutboundTransferDecision(name, null, Array.Empty<Payload>(), "command-definition");
                    else if (archiveCommand)
                    {
                        ReportMissing("archive-command-definition");
                        if (archiveDefinition == null && name == "compress-archive" && !shadowedInScript &&
                            op is ("Unknown" or "Ampersand") && input == null && !barrier && !variablesUnknown)
                            PlanArchive(element, possibleDefinition: true);
                    }
                    // Dot-sourcing executes in the current scope. An unmodelled command
                    // otherwise produces an opaque stream, without poisoning independent reads.
                    if (op == "Dot")
                        InvalidateSessionFacts();
                    return Missing("command-definition");
                }
                if (name is "set-location" or "push-location" or "pop-location")
                {
                    locationWasSet = true;
                    using var args = new CommandArguments(this, element, Paths.Append("StackName").ToArray(), new[] { "PassThru" });
                    var path = PathArg(args, 0, out int expected);
                    var target = path == null ? null : EvaluateExpressionValue(path, depth + 1);
                    cwd = args.Valid && !args.Has("StackName") && args.Plain.Count == expected && target?.Complete == true ?
                        Disk.Bind(target.Text, cwd) : null;
                    if (cwd != null && (!Disk.ClearAncestors(cwd) || !Directory.Exists(cwd)))
                        cwd = null;
                    return args.Has("PassThru") ? Missing("location-object") : null;
                }
                if (name == "start-process")
                {
                    visitedNetwork.Add(element);
                    return StartProcess(element);
                }
                if (name == "foreach-object")
                    return ForEachObject(element, input, depth, currentStage > 1);
                if (name == "start-bitstransfer")
                    return BitsTransfer(element, input);
                if (name is "invoke-webrequest" or "invoke-restmethod")
                {
                    HttpCmd(element, name, input);
                    return Missing("http-response-not-observed");
                }
                if (IsPythonTool(name))
                    return InspectPython(name, element);
                if (NativeTransfers.TryGetValue(name, out var transfer))
                {
                    transfer(this, element, NativeInput(input));
                    return Missing("native-output-not-observed");
                }
                if (name == "git")
                {
                    AnalyzeGitCommand(element);
                    return Missing("git-output-not-observed");
                }
                if (name is "write-host" or "out-null")
                {
                    using var args = name == "out-null" ? new CommandArguments(this, element, new[] { "InputObject" }, Empty) :
                        new CommandArguments(this, element, new[] { "Object", "Separator", "ForegroundColor", "BackgroundColor" }, new[] { "NoNewline" });
                    return null;
                }
                if (name == "start-sleep" && IsPlainDelay(element))
                    return null;
                if (name == "test-path")
                    return TestFilePath(element, input);
                if ((name is "get-date" or "write-warning" or "write-verbose" or "write-debug") &&
                    AnalyzeReadOnlyOutput(element, name, input))
                    return name == "get-date" ? Missing("pipeline-output-not-modelled") : null;
                if (OpaqueOutputOnly.Contains(name))
                {
                    using var args = name == "sort-object" ? new CommandArguments(this, element,
                        new[] { "InputObject", "Property", "Culture", "Top", "Bottom" }, new[] { "Stable", "Descending", "Unique", "CaseSensitive" }) :
                        new CommandArguments(this, element, new[] { "InputObject", "Property" }, new[] { "Sum", "Average", "Maximum", "Minimum",
                            "StandardDeviation", "AllStats", "Line", "Word", "Character", "IgnoreWhiteSpace" });
                    return Missing("pipeline-output-not-modelled");
                }
                return name == "new-object" && input == null && !barrier && !EnumerateItems(ReadProperty(element, "Redirections")).Any()
                    ? NewCompressionObject(element, depth) ?? Missing("unsupported-propagation")
                    : LocalCommand(element, name, input);
            }

            bool AnalyzeReadOnlyOutput(object command, string name, Payload? input)
            {
                var captured = new[] { "ErrorVariable", "WarningVariable", "InformationVariable", "OutVariable", "PipelineVariable" };
                var parameters = name == "get-date"
                    ? new[] { "Date", "LastWriteTime", "DisplayHint", "Format", "UFormat", "Year", "Month", "Day",
                        "Hour", "Minute", "Second", "Millisecond", "UnixTimeSeconds" }
                    : new[] { "Message" };
                using var args = new CommandArguments(this, command, parameters.Concat(captured).ToArray(),
                    name == "get-date" ? new[] { "AsUTC" } : Empty);
                if (!args.Valid || args.Plain.Count > 1 || input != null)
                    return false;
                foreach (var node in args.Named.Values.Concat(args.Plain))
                {
                    if (node == null || GetNodeKind(node) is "StringConstantExpressionAst" or "ConstantExpressionAst")
                        continue;
                    if (node is not Payload && GetNodeKind(node) != "VariableExpressionAst")
                        return false;
                    var operand = EvaluateExpressionValue(node);
                    if (operand is { Complete: true, Text: not null })
                        continue;
                    if (name == "get-date" || operand.Issue != "caught-error")
                        return false;
                }
                return true;
            }

            Payload TestFilePath(object command, Payload? input)
            {
                using var args = new CommandArguments(this, command, Paths.Concat(new[] { "PathType" }).ToArray(), Empty);
                var node = PathArg(args, 0, out int expected);
                var mode = args.Has("PathType") ? EvaluateExpressionValue(args.Get("PathType")).Text?.ToLowerInvariant() : "any";
                if (barrier || !args.Valid || node == null || args.Plain.Count != expected || input != null ||
                    mode is not ("any" or "leaf" or "container"))
                    return Missing("test-path-shape");
                var path = Disk.Bind(EvaluateExpressionValue(node).Text, cwd);
                if (path == null || filesUnknown || plannedFiles.Contains(path) || PendingFiles.ContainsKey(path) || !IsWithinTimeBudget())
                    return Missing("test-path-unavailable");
                bool present;
                try
                {
                    var attrs = System.IO.File.GetAttributes(path);
                    if (!Disk.ClearAncestors(path))
                        return Missing("test-path-unavailable");
                    bool directory = (attrs & FileAttributes.Directory) != 0;
                    present = mode == "any" || (mode == "container" ? directory : !directory);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    if (!Disk.ClearAncestors(Path.GetDirectoryName(path)!))
                        return Missing("test-path-unavailable");
                    present = false;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Missing("test-path-unavailable");
                }
                return new Payload { Text = present ? "True" : "False", ScalarTruth = present, Complete = true, SourceRef = "Test-Path" };
            }

            bool IsPlainDelay(object command)
            {
                using var args = new CommandArguments(this, command, new[] { "Seconds", "Milliseconds", "Duration" }, Empty);
                var duration = args.Named.Where(p => !CommonNames.Contains(p.Key, StringComparer.OrdinalIgnoreCase)).ToArray();
                if (!args.Valid || duration.Length + args.Plain.Count != 1)
                    return false;
                var value = duration.FirstOrDefault().Value ?? args.Plain.FirstOrDefault();
                return value is Payload p ? p.Complete : value != null && GetNodeKind(value) is ("ConstantExpressionAst" or "StringConstantExpressionAst");
            }

            static bool EnvironmentMethod(object? expression, string method)
            {
                if (GetNodeKind(expression) != "InvokeMemberExpressionAst" || !Equals(ReadProperty(expression, "Static"), true) ||
                    !string.Equals(GetStringLiteral(ReadProperty(expression, "Member")), method, StringComparison.OrdinalIgnoreCase))
                    return false;
                var target = ReadProperty(expression, "Expression");
                var type = ToText(ReadProperty(ReadProperty(target, "TypeName"), "FullName"));
                return GetNodeKind(target) == "TypeExpressionAst" && (type.Equals("Environment", StringComparison.OrdinalIgnoreCase) ||
                    type.Equals("System.Environment", StringComparison.OrdinalIgnoreCase));
            }
            Payload Expression(object? expression, int depth)
            {
                if (EnvironmentMethod(expression, "SetEnvironmentVariable"))
                {
                    var args = EnumerateItems(ReadProperty(expression, "Arguments")).ToArray();
                    if (args.Length == 2 || args.Length == 3 && EnvironmentScope(args[2], depth) == "process")
                    {
                        var n = ExactString(EvaluateExpressionValue(args[0], depth + 1));
                        if (n == null || !SafeName("env:" + n))
                            return Missing("process-environment-write");
                        var v = GetVariableName(args[1]).Equals("null", StringComparison.OrdinalIgnoreCase) ?
                            Missing("process-environment-removed") : EvaluateExpressionValue(args[1], depth + 1);
                        values[Key("env:" + n)] = v.IsString || v.Issue == "process-environment-removed" ? v : UnknownValue("process-environment-value", v);
                        return Missing("no-expression-output");
                    }
                    if (args.Length == 3 && plan.Work.Count < MaxEffects && !barrier)
                    {
                        var name = EvaluateExpressionValue(args[0]).Text;
                        var value = EvaluateExpressionValue(args[1]);
                        var scope = EvaluateExpressionValue(args[2]).Text?.ToLowerInvariant();
                        bool isNull = GetVariableName(args[1]).Equals("null", StringComparison.OrdinalIgnoreCase);
                        if (name != null && SafeName(name) && !name.Contains(":") &&
                            (scope == "user" || scope == "machine") && (isNull || value.Text != null) &&
                            (value.Complete || value.Tags.Length != 0 || isNull) &&
                            DurableEnv.Read(scope!, name, out _, out var stamp))
                            plan.Work.Add(new PolicyWork
                            {
                                Scope = scope!,
                                Name = name,
                                Before = stamp,
                                Value = isNull ? null : value.Text,
                                Tags = isNull ? Array.Empty<Mark>() : value.Via(scope + ":" + name).Tags
                            });
                    }
                    return Missing("no-expression-output");
                }
                if (ApplyMutation(expression))
                    return Missing("no-expression-output");
                if (GetNodeKind(expression) == "ParenExpressionAst")
                    return Pipeline(ReadProperty(expression, "Pipeline"), depth + 1) ?? Missing("parenthesized-value");
                var evaluated = EvaluateExpressionValue(expression, depth);
                if (evaluated.Issue == "dynamic-value" && GetNodeKind(expression) == "InvokeMemberExpressionAst" &&
                    values.Values.Any(v => v.HttpObject?.Kind == HttpObjectKind.FileStream || v.Model?.Kind == ModelKind.Characters))
                    InvalidateSessionFacts(); // an opaque call may mutate a tracked object through any alias
                return evaluated;
            }

            void ReportMissing(string issue)
            {
                var reason = "missing:" + issue;
                plan.RecordDecision(3, reason, CreateReportFields("decision", reason));
            }

            static (int Start, int End)? BlockExtent(object? node)
            {
                var extent = ReadProperty(node, "Extent");
                if (ReadProperty(extent, "StartOffset") is int start && ReadProperty(extent, "EndOffset") is int end)
                    return (start, end);
                return null;
            }
            void SkipBranch(object? node)
            {
                if (BlockExtent(node) is { } extent && !reachedBlocks.Contains(extent))
                    skippedBlocks.Add(extent);
            }
            void ReachBranch(object? node)
            {
                if (BlockExtent(node) is not { } extent)
                    return;
                reachedBlocks.Add(extent);
                skippedBlocks.Remove(extent);
            }
            bool Skipped(object node)
            {
                if (ReadProperty(ReadProperty(node, "Extent"), "StartOffset") is not int start)
                    return false;
                return skippedBlocks.Any(p => p.Start <= start && start < p.End);
            }
            static bool? ScalarTruth(string type, string value)
            {
                if (type == "Boolean")
                    return bool.TryParse(value, out var flag) ? flag : (bool?)null;
                if (type is "String" or "Char")
                    return value.Length != 0;
                if (type is "Byte" or "SByte" or "Int16" or "UInt16" or "Int32" or "UInt32" or "Int64" or "UInt64" or "Decimal")
                    return decimal.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var exact) ? exact != 0 : (bool?)null;
                if (type is "Single" or "Double")
                    return double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var floating) ? floating != 0 : (bool?)null;
                return null;
            }

            static IEnumerable<(int Start, Mark Tag)> Positions(Payload input, int offset, string route)
            {
                if (input.Text is not { Length: > 0 })
                    yield break;
                if (input.TagPositions != null)
                    foreach (var item in input.TagPositions)
                        yield return (item.Start + offset, item.Tag.Via(route));
                else
                    foreach (var tag in input.Tags)
                        yield return (offset, tag.Via(route));
            }

            bool? LiteralCondition(object? test, int depth = 0)
            {
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return null;
                var element = SingleElement(test);
                if (GetNodeKind(element) == "CommandAst" && ToText(ReadProperty(element, "InvocationOperator")) == "Unknown" &&
                    GetNormalizedCommandName(element!) == "test-path" && !ShadowedInScript("test-path", "test-path") && !session.IsCommandShadowed("test-path") &&
                    !EnumerateItems(ReadProperty(element, "Redirections")).Any())
                    return Truth(AnalyzeStage(element!, null, depth + 1) ?? Missing("test-path-output"));
                var n = ReadProperty(element, "Expression") ?? test;
                switch (GetNodeKind(n))
                {
                    case "ParenExpressionAst":
                        return LiteralCondition(ReadProperty(n, "Pipeline"), depth + 1);
                    case "VariableExpressionAst":
                        var variable = GetVariableName(n);
                        if (variable.Equals("null", StringComparison.OrdinalIgnoreCase))
                            return false;
                        var known = EvaluateExpressionValue(n, depth + 1);
                        return Truth(known);
                    case "ConstantExpressionAst":
                        var scalar = Scalar(ReadProperty(n, "Value"), "condition");
                        return scalar.Text != null ? ScalarTruth(scalar.Type, scalar.Text) : (bool?)null;
                    case "StringConstantExpressionAst":
                        return GetStringLiteral(n)?.Length > 0;
                    case "UnaryExpressionAst":
                        if (ToText(ReadProperty(n, "TokenKind")) is "Not" or "Exclaim")
                            return !LiteralCondition(ReadProperty(n, "Child"), depth + 1);
                        break;
                }
                return null;
            }
            bool AnalyzeIf(object node, int depth, out StatementExit exit, List<Payload>? output)
            {
                exit = StatementExit.None;
                var clauses = EnumerateItems(ReadProperty(node, "Clauses")).Take(ProbeCount(MaxStatements)).ToArray();
                if (clauses.Length == 0 || clauses.Length > MaxStatements)
                    return false;
                var paths = new List<(StatementState State, StatementExit Exit)>();
                bool selected = false;
                var otherwise = ReadProperty(node, "ElseClause");
                foreach (var clause in clauses)
                {
                    var condition = ReadProperty(clause, "Item1");
                    var body = ReadProperty(clause, "Item2");
                    if (selected)
                    {
                        SkipBranch(condition);
                        SkipBranch(body);
                        continue;
                    }
                    ReachBranch(condition);
                    bool mutatesOrCompares = NeedsConditionEvaluation(condition);
                    var truth = mutatesOrCompares ? ApplyConditionMutation(condition) : LiteralCondition(condition);
                    if (truth == null && !mutatesOrCompares && GetNodeKind(condition) is ("PipelineAst" or "PipelineChainAst") &&
                        !ExpressionOnlyCondition(condition))
                        truth = Truth(Pipeline(condition) ?? Missing("condition-output"));
                    if (truth == false)
                    {
                        SkipBranch(body);
                        continue;
                    }

                    var whenFalse = truth == null ? new StatementState(this) : null;
                    ReachBranch(body);
                    exit = AnalyzeStatements(EnumerateItems(ReadProperty(body, "Statements")), depth + 1, output);
                    if (whenFalse != null)
                    {
                        paths.Add((new StatementState(this), exit));
                        RestoreStatementState(whenFalse);
                    }
                    else
                        selected = true;
                }
                if (selected)
                    SkipBranch(otherwise);
                else
                {
                    ReachBranch(otherwise);
                    exit = AnalyzeStatements(EnumerateItems(ReadProperty(otherwise, "Statements")), depth + 1, output);
                }
                if (paths.Count != 0)
                {
                    paths.Add((new StatementState(this), exit));
                    exit = MergeStatementPaths(paths);
                    ReportMissing("conditional-effects");
                }
                return true;
            }

            bool? ApplyConditionMutation(object? test, int depth = 0)
            {
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return null;
                var expression = ReadProperty(SingleElement(test), "Expression") ?? test;
                if (GetNodeKind(expression) == "ParenExpressionAst")
                    return ApplyConditionMutation(ReadProperty(expression, "Pipeline"), depth + 1);
                if (GetNodeKind(expression) == "UnaryExpressionAst" && ToText(ReadProperty(expression, "TokenKind")) is "Not" or "Exclaim")
                    return !ApplyConditionMutation(ReadProperty(expression, "Child"), depth + 1);
                return Truth(EvaluateExpressionValue(expression, depth + 1));
            }

            static bool NeedsConditionEvaluation(object? test, int depth = 0)
            {
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return false;
                var expr = ReadProperty(SingleElement(test), "Expression") ?? test;
                if (GetNodeKind(expr) == "ParenExpressionAst")
                    return NeedsConditionEvaluation(ReadProperty(expr, "Pipeline"), depth + 1);
                if (GetNodeKind(expr) == "UnaryExpressionAst" && ToText(ReadProperty(expr, "TokenKind")) is "Not" or "Exclaim")
                    return NeedsConditionEvaluation(ReadProperty(expr, "Child"), depth + 1);
                return (GetNodeKind(expr) == "BinaryExpressionAst" && ComparisonOperator(ToText(ReadProperty(expr, "Operator")))) ||
                       ConditionMutates(expr, depth);
            }

            static bool ConditionMutates(object? test, int depth = 0)
            {
                if (!StackAvailable || depth > MaxExpressionDepth)
                    return false;
                var expression = ReadProperty(SingleElement(test), "Expression") ?? test;
                if (GetNodeKind(expression) == "ParenExpressionAst")
                    return ConditionMutates(ReadProperty(expression, "Pipeline"), depth + 1);
                if (GetNodeKind(expression) == "BinaryExpressionAst")
                    return ConditionMutates(ReadProperty(expression, "Left"), depth + 1) ||
                           ConditionMutates(ReadProperty(expression, "Right"), depth + 1);
                if (GetNodeKind(expression) != "UnaryExpressionAst")
                    return false;
                return IsIncrement(ToText(ReadProperty(expression, "TokenKind"))) || ConditionMutates(ReadProperty(expression, "Child"), depth + 1);
            }
            static bool ExpressionOnlyCondition(object? condition)
            {
                var expr = ReadProperty(SingleElement(condition), "Expression");
                return GetNodeKind(expr) is "VariableExpressionAst" or "ConstantExpressionAst" or "StringConstantExpressionAst";
            }

            enum StatementExit
            {
                None, Break, Continue, Return, Throw, Exit
            }

            sealed class StatementState
            {
                internal readonly Dictionary<string, Payload> Values;
                internal readonly Dictionary<HttpObject, HttpObject> HttpStates;
                internal readonly HashSet<string> Files;
                internal readonly Dictionary<string, Payload> Predictions;
                internal readonly HashSet<string> Definitions;
                internal readonly Dictionary<string, object?[]> Functions;
                internal readonly List<PolicyWork> Work;
                internal readonly Dictionary<string, Payload> Assignments;
                internal bool Barrier, FilesUnknown, VariablesUnknown;
                internal string? Directory;
                readonly AdapterContext context;

                internal StatementState(AdapterContext context, bool preserveMutableValues = false)
                {
                    this.context = context;
                    Values = context.values.ToDictionary(item => item.Key, item =>
                        preserveMutableValues || Shareable(item.Value)
                            ? context.SnapshotHttpValue(item.Value) : UnknownValue("conditional-value", item.Value), StringComparer.OrdinalIgnoreCase);
                    HttpStates = new Dictionary<HttpObject, HttpObject>(context.httpStates);
                    Files = new HashSet<string>(context.plannedFiles, StringComparer.OrdinalIgnoreCase);
                    Predictions = new Dictionary<string, Payload>(context.predictedWrites, StringComparer.OrdinalIgnoreCase);
                    Functions = new Dictionary<string, object?[]>(context.functions, context.functions.Comparer);
                    Definitions = new HashSet<string>(context.scriptDefinitions, StringComparer.OrdinalIgnoreCase);
                    Work = context.plan.Work.ToList();
                    Assignments = new Dictionary<string, Payload>(context.plan.Assignments, StringComparer.OrdinalIgnoreCase);
                    Directory = context.cwd;
                    Barrier = context.barrier;
                    FilesUnknown = context.filesUnknown;
                    VariablesUnknown = context.variablesUnknown;
                }

                static bool Shareable(Payload value)
                {
                    if (value.Map == null && value.Elements == null)
                        return value.Model == null;
                    var pending = new Stack<Payload>();
                    var seen = new HashSet<Payload>();
                    pending.Push(value);
                    while (pending.Count != 0)
                    {
                        var item = pending.Pop();
                        if (!seen.Add(item))
                            continue;
                        if (item.Model != null || seen.Count > Limits.MaxCollection)
                            return false;
                        if (item.Map != null)
                            foreach (var child in item.Map.Values)
                                pending.Push(child);
                        if (item.Elements != null)
                            foreach (var child in item.Elements)
                                pending.Push(child);
                    }
                    return true;
                }

                static bool PlainScalar(Payload p) => p.Map == null && p.Elements == null && p.Bytes == null &&
                    p.ByteRecordData == null && p.Model == null && p.HttpObject == null && p.Files == null &&
                    p.FileObject == null && p.PathAlternatives == null && p.FileTaskResult == null &&
                    p.DeferredDirectory == null && p.DeferredRead == null && p.RecordRemainder == null;

                static bool SameScalarValue(Payload a, Payload b) =>
                    (PlainScalar(a) && PlainScalar(b) && a.Complete && b.Complete && a.Text != null && a.Text == b.Text && a.IsString == b.IsString &&
                     a.MayReadOriginal == b.MayReadOriginal && a.ReadType == b.ReadType &&
                     a.MemberDisplayType == b.MemberDisplayType && a.TimeValue == b.TimeValue &&
                     a.RecordCount == b.RecordCount && a.FirstUncertainIndex == b.FirstUncertainIndex &&
                     a.UnmaterializedFileRecords == b.UnmaterializedFileRecords && a.LocalRecord == b.LocalRecord &&
                     a.PredictedAttributes == b.PredictedAttributes && a.NumericType == b.NumericType && a.ScalarTruth == b.ScalarTruth && a.PipeText == b.PipeText &&
                     !a.InspectionPartial && !b.InspectionPartial);

                static bool SameScalar(Payload a, Payload b) => ReferenceEquals(a, b) ||
                    ((SameScalarValue(a, b) || a.HttpObject is HttpObject ha && IsReadHandle(ha) &&
                      ReferenceEquals(ha.Identity, b.HttpObject?.Identity) && a.Complete == b.Complete &&
                      a.InspectionPartial == b.InspectionPartial && a.Issue == b.Issue) &&
                     (ReferenceEquals(a.TagPositions, b.TagPositions) || a.TagPositions != null && b.TagPositions != null &&
                      a.TagPositions.Select(t => (t.Start, t.Tag.Id, t.Tag.Origin)).SequenceEqual(b.TagPositions.Select(t => (t.Start, t.Tag.Id, t.Tag.Origin)))) &&
                     a.Tags.Select(t => (t.Id, t.Origin)).SequenceEqual(b.Tags.Select(t => (t.Id, t.Origin))));

                static Payload MergeValue(Payload? left, Payload? right, Dictionary<(Payload, Payload), Payload> mergedMaps, int depth = 0)
                {
                    if (left != null && right != null && SameScalar(left, right))
                        return left;
                    if (left != null && right != null && mergedMaps.TryGetValue((left, right), out var prior))
                        return prior;
                    if (left != null && right != null && SameScalarValue(left, right))
                    {
                        // Equal values can have different origins. Keep the exact value (e.g.
                        // a file argument) as well as both branches' evidence.
                        var result = left.Copy();
                        result.Tags = left.Tags.Concat(right.Tags).GroupBy(t => (t.Id, t.Origin)).Select(g => g.First()).ToArray();
                        result.TagPositions = Positions(left, 0, "conditional value").Concat(Positions(right, 0, "conditional value"))
                            .GroupBy(t => (t.Start, t.Tag.Id, t.Tag.Origin)).Select(g => g.First()).Take(Limits.MaxPositions).ToArray();
                        return result;
                    }
                    if (StackAvailable && depth < MaxExpressionDepth && left?.Map is { } a && right?.Map is { } b &&
                        a.Count == b.Count && a.Keys.All(b.ContainsKey))
                    {
                        var result = new Payload
                        {
                            Complete = left.Complete && right.Complete,
                            InspectionPartial = left.InspectionPartial || right.InspectionPartial,
                            Issue = left.Issue.Length != 0 ? left.Issue : right.Issue,
                            SourceRef = left.SourceRef == right.SourceRef ? left.SourceRef : "conditional map",
                            ReadType = left.ReadType == right.ReadType ? left.ReadType : null,
                            LocalRecord = left.LocalRecord == right.LocalRecord ? left.LocalRecord : null,
                            Tags = left.Tags.Concat(right.Tags).GroupBy(t => (t.Id, t.Origin)).Select(g => g.First()).ToArray()
                        };
                        mergedMaps.Add((left, right), result);
                        result.Map = a.ToDictionary(pair => pair.Key, pair => MergeValue(pair.Value, b[pair.Key], mergedMaps, depth + 1), a.Comparer);
                        return result;
                    }
                    return UnknownValue("conditional-value", left, right);
                }

                internal void Join(StatementState other)
                {

                    void JoinValues(Dictionary<string, Payload> target, Dictionary<string, Payload> branch)
                    {
                        var mergedMaps = new Dictionary<(Payload, Payload), Payload>();
                        foreach (var key in target.Keys.Concat(branch.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray())
                        {
                            target.TryGetValue(key, out var left);
                            branch.TryGetValue(key, out var right);
                            if (ReferenceEquals(target, Values))
                            {
                                if (left == null && !Barrier && !VariablesUnknown && !key.StartsWith("@function", StringComparison.Ordinal))
                                    left = context.ReadSessionVariablePayload(key);
                                if (right == null && !other.Barrier && !other.VariablesUnknown && !key.StartsWith("@function", StringComparison.Ordinal))
                                    right = context.ReadSessionVariablePayload(key);
                            }
                            if (left == null || right == null || !SameScalar(left, right))
                            {
                                var merged = MergeValue(left, right, mergedMaps);
                                if (ReferenceEquals(target, Predictions))
                                {
                                    merged = merged.Copy();
                                    merged.MayReadOriginal = left?.MayReadOriginal == true || right?.MayReadOriginal == true ||
                                        left == null && !Files.Contains(key) || right == null && !other.Files.Contains(key);
                                }
                                target[key] = merged;
                            }
                        }
                    }
                    foreach (var id in HttpStates.Keys.Union(other.HttpStates.Keys).ToArray())
                    {
                        // The original object is the baseline if only one branch mutated it.
                        var initial = id;
                        HttpStates.TryGetValue(id, out var a);
                        other.HttpStates.TryGetValue(id, out var b);
                        HttpStates[id] = JoinHttp(a ?? initial, b ?? initial);
                    }
                    JoinValues(Values, other.Values);
                    JoinValues(Predictions, other.Predictions);
                    if (!string.Equals(Directory, other.Directory, StringComparison.OrdinalIgnoreCase))
                        Directory = null;
                    Barrier |= other.Barrier;
                    FilesUnknown |= other.FilesUnknown;
                    VariablesUnknown |= other.VariablesUnknown;
                    Files.UnionWith(other.Files);
                    foreach (var name in Functions.Keys.Union(other.Functions.Keys, Functions.Comparer).ToArray())
                    {
                        Functions.TryGetValue(name, out var a);
                        other.Functions.TryGetValue(name, out var b);
                        if (!ReferenceEquals(a, b))
                            Functions[name] = (a ?? new object?[] { null }).Concat(b ?? new object?[] { null }).Distinct().ToArray();
                    }
                    Definitions.UnionWith(other.Definitions);
                    Work.RemoveAll(item => !other.Work.Contains(item));
                    foreach (var key in Assignments.Keys.ToArray())
                        if (!other.Assignments.TryGetValue(key, out var right) || !ReferenceEquals(Assignments[key], right))
                            Assignments.Remove(key);
                }
            }

            void RestoreStatementState(StatementState state)
            {
                values.Clear();
                httpStates.Clear();
                foreach (var item in state.HttpStates)
                    httpStates.Add(item.Key, item.Value);
                foreach (var item in state.Values)
                    values.Add(item.Key, item.Value);
                plannedFiles.Clear();
                plannedFiles.UnionWith(state.Files);
                predictedWrites.Clear();
                foreach (var item in state.Predictions)
                    predictedWrites.Add(item.Key, item.Value);
                scriptDefinitions.Clear();
                scriptDefinitions.UnionWith(state.Definitions);
                functions.Clear();
                foreach (var pair in state.Functions)
                    functions.Add(pair.Key, pair.Value);
                plan.Work.Clear();
                plan.Work.AddRange(state.Work);
                plan.Assignments.Clear();
                foreach (var item in state.Assignments)
                    plan.Assignments.Add(item.Key, item.Value);
                cwd = state.Directory;
                barrier = state.Barrier;
                filesUnknown = state.FilesUnknown;
                variablesUnknown = state.VariablesUnknown;
            }

            StatementExit AnalyzeTry(object node, int depth, List<Payload>? output)
            {
                var catches = EnumerateItems(ReadProperty(node, "CatchClauses")).Take(ProbeCount(MaxEffects)).ToArray();
                var finalizer = ReadProperty(node, "Finally");
                var body = EnumerateItems(ReadProperty(ReadProperty(node, "Body"), "Statements")).ToArray();
                if (body.Length == 0)
                {
                    foreach (var clause in catches)
                        SkipBranch(clause);
                    return AnalyzeStatements(EnumerateItems(ReadProperty(finalizer, "Statements")), depth + 1, output);
                }
                var exceptional = new StatementState(this);
                var paths = new List<(StatementState State, StatementExit Exit)>();
                var observeOuter = observeStatement;
                // A terminating error can leave any prefix of the try block executed.
                observeStatement = () =>
                {
                    exceptional.Join(new StatementState(this));
                    observeOuter?.Invoke();
                };
                try
                {
                    var exit = AnalyzeBlock(body, depth + 1, paths, output);
                    paths.Add((new StatementState(this), exit));
                }
                finally { observeStatement = observeOuter; }

                paths.RemoveAll(path => path.Exit == StatementExit.Throw);
                foreach (var clause in catches.Take(MaxEffects))
                {
                    RestoreStatementState(exceptional);
                    ReachBranch(clause);
                    values[Key("_")] = values[Key("PSItem")] = Missing("caught-error");
                    var exit = AnalyzeBlock(EnumerateItems(ReadProperty(ReadProperty(clause, "Body"), "Statements")), depth + 1, paths, output);
                    paths.Add((new StatementState(this), exit));
                }
                if (catches.Length > MaxEffects)
                {
                    ReportMissing("catch-limit");
                    InvalidateSessionFacts();
                    paths.Add((new StatementState(this), StatementExit.None));
                }
                if (!catches.Any(clause => !EnumerateItems(ReadProperty(clause, "CatchTypes")).Any()))
                    paths.Add((exceptional, StatementExit.Throw));

                if (finalizer == null)
                    return MergeStatementPaths(paths);
                var completed = new List<(StatementState State, StatementExit Exit)>();
                var finalStatements = EnumerateItems(ReadProperty(finalizer, "Statements")).ToArray();
                foreach (var (state, exit) in paths)
                {
                    RestoreStatementState(state);
                    var next = AnalyzeBlock(finalStatements, depth + 1, completed, output);
                    completed.Add((new StatementState(this), next == StatementExit.None ? exit : next));
                }
                return MergeStatementPaths(completed);
            }

            StatementExit AnalyzeBlock(IEnumerable<object> statements, int depth,
                List<(StatementState State, StatementExit Exit)> alternatives, List<Payload>? output = null)
            {
                var outer = observeAlternateExit;
                observeAlternateExit = (state, exit) => alternatives.Add((state, exit));
                try
                {
                    return AnalyzeStatements(statements, depth, output);
                }
                finally { observeAlternateExit = outer; }
            }

            StatementExit MergeStatementPaths(List<(StatementState State, StatementExit Exit)> paths)
            {
                if (paths.Count == 0)
                    return StatementExit.None;
                var selected = paths.Any(path => path.Exit == StatementExit.None) ? StatementExit.None :
                    paths.Any(path => path.Exit == StatementExit.Continue) ? StatementExit.Continue : paths[0].Exit;
                StatementState? common = null;
                foreach (var (state, exit) in paths)
                {
                    if (exit != selected)
                        observeAlternateExit?.Invoke(state, exit);
                    else if (common == null)
                        common = state;
                    else
                        common.Join(state);
                }
                if (common != null)
                    RestoreStatementState(common);
                return selected;
            }

            Payload[]? IterationItems(Payload? sequence)
            {
                if (sequence?.DeferredDirectory != null)
                    sequence = MaterializeDirectory(sequence);
                if (sequence?.Files is FileSetReference set)
                    return set.Records;
                if (sequence?.Elements != null)
                    return sequence.InspectionPartial ? sequence.Elements.Concat(new[] { sequence.RecordRemainder ?? UnknownValue("foreach-item", sequence) }).ToArray() :
                        sequence.Elements;
                if (sequence?.PipeText is string lines)
                {
                    using var reader = new StringReader(lines);
                    var records = new List<Payload>();
                    var marks = FileRecordMarks(sequence);
                    while (records.Count <= MaxForEachIterations && reader.ReadLine() is string line)
                        records.Add(CreateTextPayload(line, sequence.SourceRef, marks));
                    if (records.Count > MaxForEachIterations)
                        records.Add(UnknownValue("foreach-record-limit", sequence));
                    return records.ToArray();
                }
                return sequence != null && (sequence.Text != null || sequence.FileObject != null) ? new[] { sequence } : null;
            }

            Payload ReadFileArgument(Payload argument, bool text)
            {
                if (argument.PathAlternatives is { } paths)
                    return Partial(AggregateFileEvidence(paths.Select(path => path.Kind == PathKind.DirectoryInfo ?
                        Missing("file-is-directory") : InspectFilePayload(path.Path, text, out _))
                        .Prepend(new Payload { Complete = true, Tags = argument.Tags }), "alternative file paths"), "alternative-file-paths");
                if (argument.FileObject?.Kind == PathKind.DirectoryInfo)
                    return Missing("file-is-directory");
                return InspectFilePayload(argument.FileObject?.Path ?? (argument.Complete ? argument.Text : null), text, out _);
            }

            StatementExit AnalyzeForEach(object node, int depth, List<Payload>? output)
            {
                var name = GetVariableName(ReadProperty(node, "Variable"));
                var condition = ReadProperty(node, "Condition");
                var body = ReadProperty(node, "Body");
                if (GetVariableName(ReadProperty(SingleElement(condition), "Expression")).Equals("null", StringComparison.OrdinalIgnoreCase))
                {
                    SkipBranch(body);
                    return StatementExit.None;
                }
                var sequence = Pipeline(condition);
                var bodyStatements = EnumerateItems(ReadProperty(body, "Statements")).ToArray();
                var items = IterationItems(sequence);
                bool bindable = SafeName(name) && !EnvName(name);
                if (!bindable || ToText(ReadProperty(node, "Flags")) is not ("" or "None"))
                {
                    ReportMissing("foreach-binding");
                    InvalidateSessionFacts();
                    items = null;
                }
                var key = bindable ? Key(name) : null;
                var afterLoop = new List<(StatementState State, StatementExit Exit)>();
                bool Iteration(Payload value)
                {
                    ReachBranch(body);
                    if (key != null)
                    {
                        values[key] = value.Via("$" + name);
                        plan.Assignments.Remove(key);
                    }
                    var alternatives = new List<(StatementState State, StatementExit Exit)>();
                    var exit = AnalyzeBlock(bodyStatements, depth + 1, alternatives, output);
                    if (alternatives.Count == 0 && exit is (StatementExit.None or StatementExit.Continue))
                        return true;
                    alternatives.Add((new StatementState(this), exit));
                    StatementState? nextIteration = null;
                    foreach (var (state, outcome) in alternatives)
                    {
                        if (outcome is StatementExit.None or StatementExit.Continue)
                        {
                            if (nextIteration == null)
                                nextIteration = state;
                            else
                                nextIteration.Join(state);
                        }
                        else
                            afterLoop.Add((state, outcome == StatementExit.Break ? StatementExit.None : outcome));
                    }
                    if (nextIteration == null)
                        return false;
                    RestoreStatementState(nextIteration);
                    return true;
                }

                if (items?.Length == 0)
                    SkipBranch(body);
                bool canIterate = true;
                foreach (var item in (items ?? Array.Empty<Payload>()).Take(MaxForEachIterations))
                {
                    canIterate = Iteration(item);
                    if (!canIterate)
                        break;
                }
                if (canIterate && (items == null || items.Length > MaxForEachIterations))
                {
                    afterLoop.Add((new StatementState(this), StatementExit.None));
                    var unknownItem = UnknownValue("foreach-item", items == null ? new[] { sequence } :
                        items.Skip(MaxForEachIterations).ToArray());
                    canIterate = Iteration(unknownItem);
                    // The second possible iteration can consume state written in the first.
                    if (canIterate && items == null)
                    {
                        afterLoop.Add((new StatementState(this), StatementExit.None));
                        canIterate = Iteration(unknownItem);
                    }
                    ReportMissing("foreach-iteration");
                }
                if (afterLoop.Count == 0)
                    return StatementExit.None;
                if (canIterate)
                    afterLoop.Add((new StatementState(this), StatementExit.None));
                return MergeStatementPaths(afterLoop);
            }

            StatementExit AnalyzeStatements(IEnumerable<object> nodes, int depth, List<Payload>? output = null)
            {
                if (!StackAvailable || depth > MaxExpressionDepth)
                {
                    ReportMissing("control-flow-depth");
                    InvalidateSessionFacts();
                    return StatementExit.None;
                }
                var exit = StatementExit.None;
                foreach (var node in nodes)
                {
                    if (exit != StatementExit.None)
                    {
                        SkipBranch(node);
                        continue;
                    }
                    if (++statements > MaxStatements || !IsWithinTimeBudget())
                    {
                        ReportMissing("analysis-limit");
                        InvalidateSessionFacts();
                        return exit;
                    }
                    ReachBranch(node);
                    var kind = GetNodeKind(node);
                    if (kind == "AssignmentStatementAst" && ToText(ReadProperty(node, "Operator")) == "Equals" &&
                        SafeName(GetVariableName(ReadProperty(node, "Left"))))
                    {
                        var name = GetVariableName(ReadProperty(node, "Left"));
                        var value = Pipeline(ReadProperty(node, "Right"), depth + 1) ?? Missing("assignment-value");
                        var propagated = value.Via("$" + name);
                        values[Key(name)] = propagated;
                        plan.Assignments[Key(name)] = propagated;
                    }
                    else if (kind == "AssignmentStatementAst" && SafeName(GetVariableName(ReadProperty(node, "Left"))) &&
                        ToText(ReadProperty(node, "Operator")) is ("PlusEquals" or "MinusEquals"))
                    {
                        var name = GetVariableName(ReadProperty(node, "Left"));
                        var old = ResolveVariablePayload(name);
                        var added = Pipeline(ReadProperty(node, "Right"), depth + 1) ?? Missing("assignment-value");
                        var updated = UnknownValue("compound-assignment", old, added);
                        bool plus = ToText(ReadProperty(node, "Operator")) == "PlusEquals";
                        if (old.Complete && added.Complete && old.IsString && plus && added.Text != null && old.Text != null &&
                            (long)old.Text.Length + added.Text.Length <= MaxContent / sizeof(char))
                            updated = CreateTextPayload(old.Text + added.Text, "$" + name, updated.Tags);
                        else if (old.NumericType == "Int32" && added.NumericType == "Int32" &&
                            int.TryParse(old.Text, out int left) && int.TryParse(added.Text, out int right))
                        {
                            long number = plus ? (long)left + right : (long)left - right;
                            if (number >= int.MinValue && number <= int.MaxValue)
                                updated = new Payload
                                {
                                    Text = number.ToString(CultureInfo.InvariantCulture),
                                    NumericType = "Int32",
                                    ScalarTruth = number != 0,
                                    Complete = true,
                                    Tags = updated.Tags
                                };
                        }
                        values[Key(name)] = updated;
                        plan.Assignments[Key(name)] = updated;
                    }
                    else if (kind is "PipelineAst" or "PipelineChainAst" or "CommandExpressionAst")
                    {
                        var record = Pipeline(node, depth);
                        if (record != null && record.Issue != "no-expression-output")
                            output?.Add(record);
                    }
                    else if (kind is "ForStatementAst" or "WhileStatementAst" or "DoWhileStatementAst" or "DoUntilStatementAst")
                        exit = AnalyzeLoop(node, depth, output);
                    else if (kind == "SwitchStatementAst")
                        exit = AnalyzeSwitch(node, depth, output);
                    else if (kind == "IfStatementAst" && AnalyzeIf(node, depth, out exit, output))
                    {
                    }
                    else if (kind == "TryStatementAst")
                        exit = AnalyzeTry(node, depth, output);
                    else if (kind == "ForEachStatementAst")
                        exit = AnalyzeForEach(node, depth, output);
                    else if (kind == "FunctionDefinitionAst")
                    {
                        var name = ToText(ReadProperty(node, "Name"));
                        if (name.Length > 0)
                        {
                            scriptDefinitions.Add(BaseName(name));
                            if (!name.Contains(':') && !Equals(ReadProperty(node, "IsWorkflow"), true))
                                functions[name] = new object?[] { node };
                            SkipBranch(ReadProperty(node, "Body"));
                        }
                    }
                    else if (kind is "BreakStatementAst" or "ContinueStatementAst")
                    {
                        if (ReadProperty(node, "Label") != null)
                        {
                            ReportMissing("labelled-loop-control");
                            InvalidateSessionFacts();
                        }
                        else
                            exit = kind == "BreakStatementAst" ? StatementExit.Break : StatementExit.Continue;
                    }
                    else if (kind is "ReturnStatementAst" or "ThrowStatementAst" or "ExitStatementAst")
                    {
                        var returned = Pipeline(ReadProperty(node, "Pipeline"), depth + 1);
                        if (kind == "ReturnStatementAst" && returned != null)
                            output?.Add(returned);
                        exit = kind == "ThrowStatementAst" ? StatementExit.Throw :
                            kind == "ExitStatementAst" ? StatementExit.Exit : StatementExit.Return;
                    }
                    else if (kind == "AssignmentStatementAst" && UpdateHttpProperty(node, depth))
                    {
                    }
                    else if (!UpdateTrackedMap(node))
                        InvalidateSessionFacts();
                    observeStatement?.Invoke();
                }
                return exit;
            }
            void AnalyzeScript(object ast, object[] end)
            {
                var dynamicParameters = ReadProperty(ast, "DynamicParamBlock");
                var begin = ReadProperty(ast, "BeginBlock");
                var process = ReadProperty(ast, "ProcessBlock");
                var clean = ReadProperty(ast, "CleanBlock");
                if (dynamicParameters == null && begin == null && process == null && clean == null)
                {
                    AnalyzeStatements(end, 0);
                    return;
                }

                var interrupted = clean == null ? null : new StatementState(this);
                var observeOuter = observeStatement;
                if (interrupted != null)
                    observeStatement = () => interrupted.Join(new StatementState(this));
                bool RunBlock(IEnumerable<object> statements)
                {
                    var paths = new List<(StatementState State, StatementExit Exit)>();
                    var exit = AnalyzeBlock(statements, 0, paths);
                    if (paths.Count == 0)
                        return exit is StatementExit.None or StatementExit.Return;
                    paths.Add((new StatementState(this), exit));
                    paths.RemoveAll(path => path.Exit is not (StatementExit.None or StatementExit.Return));
                    if (paths.Count == 0)
                        return false;
                    var continuing = paths[0].State;
                    foreach (var path in paths.Skip(1))
                        continuing.Join(path.State);
                    RestoreStatementState(continuing);
                    return true;
                }

                bool reachesEnd;
                try
                {
                    reachesEnd = RunBlock(EnumerateItems(ReadProperty(dynamicParameters, "Statements")));
                    if (reachesEnd)
                        reachesEnd = RunBlock(EnumerateItems(ReadProperty(begin, "Statements")));
                    else
                        SkipBranch(begin);
                    if (reachesEnd && process != null)
                    {
                        var entry = new StatementState(this);
                        var statements = EnumerateItems(ReadProperty(process, "Statements")).ToArray();
                        values[Key("_")] = values[Key("PSItem")] = values[Key("input")] = Missing("process-input");
                        if (RunBlock(statements))
                        {
                            entry.Join(new StatementState(this));
                            if (RunBlock(statements))
                                entry.Join(new StatementState(this));
                        }
                        RestoreStatementState(entry);
                        if (statements.Length != 0)
                            ReportMissing("process-iterations");
                    }
                    else if (!reachesEnd)
                        SkipBranch(process);
                    if (reachesEnd)
                        reachesEnd = RunBlock(end);
                    else
                        SkipBranch(ReadProperty(ast, "EndBlock"));
                }
                finally { observeStatement = observeOuter; }

                if (clean == null || interrupted == null)
                    return;
                var cleanup = EnumerateItems(ReadProperty(clean, "Statements")).ToArray();
                StatementState? normal = null;
                if (reachesEnd)
                {
                    AnalyzeStatements(cleanup, 0);
                    normal = new StatementState(this);
                }
                RestoreStatementState(interrupted);
                AnalyzeStatements(cleanup, 0);
                if (normal != null)
                    RestoreStatementState(normal);
                else
                {
                    plan.Work.Clear();
                    plan.Assignments.Clear();
                }
            }

            internal RulePlan BuildAnalysisReport(object ast, object[] root, IEnumerable<object> nodes, bool truncated, bool externalUsing = false)
            {
                try
                {
                    AnalyzePlan(ast, root, nodes, truncated, externalUsing);
                }
                catch (Exception error) when (error is not (OutOfMemoryException or StackOverflowException or AccessViolationException))
                {
                    // Diagnostics/adapter failures must not erase a decision already reached.
                    // Predictions from an aborted analysis are not evidence of completed writes.
                    plan.Work.Clear();
                    plan.Assignments.Clear();
                    ReportMissing("analysis-interrupted");
                }
                return plan;
            }

            void AnalyzePlan(object ast, object[] root, IEnumerable<object> nodes, bool truncated, bool externalUsing)
            {
                if (externalUsing)
                {
                    InvalidateSessionFacts();
                    ReportMissing("external-using-effects");
                }
                foreach (var directive in EnumerateItems(ReadProperty(ast, "UsingStatements")))
                    if (ToText(ReadProperty(directive, "UsingStatementKind")) == "Namespace" && GetStringLiteral(ReadProperty(directive, "Name")) is string ns)
                        httpNamespaces.Add(ns);
                AnalyzeScript(ast, root);
                var nestedNetwork = nodes.Where(x => GetNodeKind(x) == "CommandAst" && !visitedNetwork.Contains(x) && !Skipped(x)).Any(x =>
                {
                    var raw = GetNormalizedCommandName(x);
                    var name = NormalizeToolName(raw);
                    return raw is "irm" or "iwr" || name == "start-process" || IsNetworkCommand(name) && (name != "git" ||
                        EnumerateItems(ReadProperty(x, "CommandElements")).Skip(1).Any(n => GetStringLiteral(n) == "push"));
                });
                if (!IsWithinTimeBudget() || root.Length > MaxStatements || truncated)
                    ReportMissing("analysis-limit");
                else if (nestedNetwork || nodes.Any(x => GetNodeKind(x) == "InvokeMemberExpressionAst" && !Skipped(x) &&
                    !visitedHttpMethods.Contains(x) && GetStringLiteral(ReadProperty(x, "Member"))?.ToLowerInvariant() is
                        ("uploadstring" or "uploadfile" or "uploaddata" or "postasync" or "putasync" or "patchasync" or "sendasync" or "getrequeststream" or "getresponse" or "getresponseasync")))
                    ReportMissing("unsupported-control-flow");
            }
        }
    }
}
