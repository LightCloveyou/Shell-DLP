using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed partial class AdapterContext
        {
            static readonly string[] CommonArguments = ("ErrorAction WarningAction InformationAction ProgressAction " +
                "ErrorVariable WarningVariable InformationVariable OutVariable OutBuffer PipelineVariable").Split(' ');
            static readonly string[] CommonFlags = { "Verbose", "Debug" };
            static readonly string[] CommonNames = CommonArguments.Concat(CommonFlags).ToArray();
            static readonly string[] CommonOutputVariables = { "ErrorVariable", "WarningVariable", "InformationVariable", "PipelineVariable" };
            static readonly string[] ContentArgs = ("Path LiteralPath Encoding ReadCount TotalCount Tail OutVariable Stream Filter Include Exclude Credential Delimiter").Split(' ');
            static readonly string[] ContentFlags = { "Raw", "AsByteStream", "Force", "Wait" };
            static readonly Dictionary<string, string> ParameterAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["ah"] = "Hidden",
                ["as"] = "System",
                ["ad"] = "Directory",
                ["af"] = "File",
                ["ar"] = "ReadOnly",
                ["args"] = "ArgumentList",
                ["ea"] = "ErrorAction",
                ["wa"] = "WarningAction",
                ["infa"] = "InformationAction",
                ["proga"] = "ProgressAction",
                ["ob"] = "OutBuffer",
                ["vb"] = "Verbose",
                ["db"] = "Debug",
                ["ev"] = "ErrorVariable",
                ["wv"] = "WarningVariable",
                ["iv"] = "InformationVariable",
                ["ov"] = "OutVariable",
                ["pv"] = "PipelineVariable",
                ["wi"] = "WhatIf",
                ["cf"] = "Confirm",
                ["pspath"] = "LiteralPath",
                ["lp"] = "LiteralPath",
                ["last"] = "Tail",
                ["first"] = "TotalCount",
                ["head"] = "TotalCount",
                ["nooverwrite"] = "NoClobber"
            };
            static string? ResolveParameter(string? text, IEnumerable<string> names) =>
                ResolveParameter(text, names, out _);

            static string? ResolveParameter(string? text, IEnumerable<string> names, out bool ambiguous,
                Dictionary<string, string>? aliases = null)
            {
                ambiguous = false;
                if (string.IsNullOrEmpty(text))
                    return null;
                var distinct = names.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var exact = distinct.FirstOrDefault(k => k.Equals(text, StringComparison.OrdinalIgnoreCase));
                if (exact != null)
                    return exact;
                var applicable = (aliases ?? ParameterAliases)
                    .Where(a => a.Key.StartsWith(text, StringComparison.OrdinalIgnoreCase) &&
                        distinct.Contains(a.Value, StringComparer.OrdinalIgnoreCase)).ToArray();
                var exactAlias = applicable.FirstOrDefault(a => a.Key.Equals(text, StringComparison.OrdinalIgnoreCase)).Value;
                if (exactAlias != null)
                    return exactAlias;
                var matches = distinct.Where(k => k.StartsWith(text, StringComparison.OrdinalIgnoreCase))
                    .Concat(applicable.Select(a => a.Value))
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                if (matches.Length <= 1)
                    return matches.FirstOrDefault();
                var declared = matches.Where(k => !CommonNames.Contains(k) && k is not ("WhatIf" or "Confirm")).Take(2).ToArray();
                ambiguous = declared.Length != 1;
                return ambiguous ? null : declared[0];
            }

            sealed class CommandArguments : IDisposable
            {
                internal readonly Dictionary<string, object?> Named = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                internal readonly List<object> Plain = new List<object>();
                internal readonly List<Payload> Extras = new List<Payload>();
                internal readonly List<string> Disabled = new List<string>();
                internal bool Valid = true;
                internal bool Uncertain;
                readonly AdapterContext context;
                readonly List<(string Name, Payload Destination)> captures = new List<(string, Payload)>();
                public void Dispose()
                {
                    foreach (var capture in captures)
                        context.InvalidateOutputVariable(capture.Destination, allowAppend: capture.Name != "PipelineVariable");
                }
                internal CommandArguments(AdapterContext context, object command, string[] args, string[] flags, bool commonParameters = true, Dictionary<string, string>? aliases = null, bool allowExtraNamed = false)
                {
                    this.context = context;
                    if (commonParameters)
                    {
                        args = args.Concat(CommonArguments).ToArray();
                        flags = flags.Concat(CommonFlags).ToArray();
                    }
                    var names = args.Concat(flags);
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var tables = new List<Dictionary<string, Payload>>();
                    var elements = EnumerateItems(ReadProperty(command, "CommandElements")).Skip(1).Take(ProbeCount(Limits.MaxArguments)).ToArray();
                    if (elements.Length > Limits.MaxArguments)
                    {
                        Valid = false;
                        Uncertain = true;
                    }
                    for (int i = 0; i < Math.Min(elements.Length, Limits.MaxArguments); i++)
                    {
                        var e = elements[i];
                        if (Equals(ReadProperty(e, "Splatted"), true))
                        {
                            var expanded = context.EvaluateExpressionValue(e);
                            if (expanded.Map != null)
                                tables.Add(expanded.Map);
                            else if (expanded.Elements != null && expanded.Complete && !expanded.InspectionPartial)
                                Plain.AddRange(expanded.Elements);
                            else
                            {
                                Valid = false;
                                Uncertain = true;
                            }
                            continue;
                        }
                        if (GetNodeKind(e) != "CommandParameterAst")
                        {
                            Plain.Add(e);
                            continue;
                        }
                        var raw = ToText(ReadProperty(e, "ParameterName"));
                        var name = ResolveParameter(raw, names, out bool ambiguous, aliases);
                        if (name == null && allowExtraNamed && !ambiguous)
                        {
                            Uncertain = true;
                            Extras.Add(context.CreateTextPayload("-" + raw, "function argument"));
                            if (ReadProperty(e, "Argument") is object extra)
                                Extras.Add(context.EvaluateExpressionValue(extra));
                            continue;
                        }
                        if (name == null || !seen.Add(name))
                        {
                            Valid = false;
                            return;
                        }
                        var argument = ReadProperty(e, "Argument");
                        if (args.Contains(name, StringComparer.OrdinalIgnoreCase))
                        {
                            if (argument == null && i + 1 < elements.Length && IsParameterValue(elements[i + 1]))
                                argument = elements[++i];
                            if (argument == null)
                            {
                                Valid = false;
                                return;
                            }
                        }
                        else
                        {
                            if (!flags.Contains(name, StringComparer.OrdinalIgnoreCase))
                            {
                                Valid = false;
                                return;
                            }
                            if (argument != null)
                            {
                                var flag = context.EvaluateExpressionValue(argument);
                                if (!flag.Complete || !flag.ScalarTruth.HasValue)
                                {
                                    Valid = false;
                                    Uncertain = true;
                                    continue;
                                }
                                if (flag.IsString)
                                {
                                    Valid = false;
                                    return;
                                }
                                if (!flag.ScalarTruth.Value)
                                {
                                    Disabled.Add(name);
                                    continue;
                                }
                            }
                        }
                        Named.Add(name, argument);
                    }
                    // Explicit parameters override splatted parameters regardless of token order.
                    var splattedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var table in tables)
                        foreach (var pair in table)
                        {
                            var name = ResolveParameter(pair.Key, names, out _, aliases);
                            if (name == null)
                            {
                                Valid = false;
                                return;
                            }
                            if (seen.Contains(name))
                                continue;
                            if (!splattedNames.Add(name))
                            {
                                Valid = false;
                                return;
                            }
                            if (flags.Contains(name, StringComparer.OrdinalIgnoreCase))
                            {
                                var flag = pair.Value;
                                if (!flag.Complete || !flag.ScalarTruth.HasValue)
                                {
                                    Valid = false;
                                    Uncertain = true;
                                    continue;
                                }
                                if (flag.IsString)
                                {
                                    Valid = false;
                                    return;
                                }
                                if (!flag.ScalarTruth.Value)
                                {
                                    Disabled.Add(name);
                                    continue;
                                }
                            }
                            else if (!args.Contains(name, StringComparer.OrdinalIgnoreCase))
                            {
                                Valid = false;
                                return;
                            }
                            Named.Add(name, pair.Value);
                        }
                    if ((Valid || Uncertain) && commonParameters && Get("OutVariable") is object destination &&
                        context.capture?.Command == command)
                    {
                        context.capture.Destination = context.EvaluateExpressionValue(destination);
                        context.capture.NoEnumerate = Has("NoEnumerate");
                    }
                    if (Valid && commonParameters)
                        foreach (var parameter in CommonOutputVariables)
                            if (Get(parameter) is object node)
                                captures.Add((parameter, context.EvaluateExpressionValue(node)));
                }
                internal object? Get(string name) => Named.TryGetValue(name, out var o) ? o : null;
                internal bool Has(string name) => Named.ContainsKey(name);
            }
            static bool IsParameterValue(object node) =>
                GetNodeKind(node) != "CommandParameterAst" && !Equals(ReadProperty(node, "Splatted"), true);
            static readonly string[] Paths = { "Path", "LiteralPath" };
            static readonly string[] Empty = Array.Empty<string>();
            static object? PathArg(CommandArguments args, int positional, out int expected, string pathParameter = "Path")
            {
                expected = args.Has(pathParameter) || args.Has("LiteralPath") ? 0 : 1;
                if (args.Has(pathParameter) && args.Has("LiteralPath"))
                    return null;
                return args.Get("LiteralPath") ?? args.Get(pathParameter) ?? args.Plain.ElementAtOrDefault(positional);
            }

            bool DefaultDataStream(CommandArguments args) => EvaluateExpressionValue(args.Get("Stream")).Text?.ToUpperInvariant() is ":$DATA" or "::$DATA";

        }
    }
}
