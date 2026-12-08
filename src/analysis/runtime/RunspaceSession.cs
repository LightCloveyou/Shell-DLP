using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class RunspaceSession : IAnalysisSession
        {
            readonly object? runspace, engine, pipeline;
            readonly RunspaceCache? state;
            readonly bool globalScope;
            readonly Dictionary<string, VariableObservation> before = new Dictionary<string, VariableObservation>(StringComparer.OrdinalIgnoreCase);
            readonly Dictionary<string, object> definitions = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            readonly HashSet<string> lookedUp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            readonly object[] previous = Array.Empty<object>();
            readonly object[] previousPolicy = Array.Empty<object>();
            string post = "pipeline-unavailable";
            int cacheHits, cacheRevalidations, runtimeReads;

            internal static RunspaceSession Connect(Assembly assembly) => new RunspaceSession(assembly);
            internal static RunspaceSession CreateWithoutRunspace() => new RunspaceSession();

            private RunspaceSession()
            {
            }

            RunspaceSession(Assembly assembly)
            {
                try
                {
                    runspace = assembly.GetType("System.Management.Automation.Runspaces.Runspace")
                        ?.GetProperty("DefaultRunspace", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
                    if (runspace != null && GetRuntimeTypeName(runspace) == "LocalRunspace")
                    {
                        engine = ReadInternalProperty(ReadInternalProperty(runspace, "ExecutionContext"), "EngineSessionState");
                        globalScope = engine != null && ReferenceEquals(ReadInternalProperty(engine, "CurrentScope"), ReadInternalProperty(engine, "GlobalScope"));
                        pipeline = InvokeRuntimeMethod(runspace, "GetCurrentlyRunningPipeline", Type.EmptyTypes);
                        state = Sessions.GetValue(runspace, _ => new RunspaceCache());
                        lock (state.Gate)
                        {
                            previous = state.Reports.ToArray();
                            state.Reports.Clear();
                            previousPolicy = state.PolicyReports.ToArray();
                            state.PolicyReports.Clear();
                        }
                    }
                }
                catch { }
            }

            public bool IsGlobalScope => globalScope;

            bool CanCache(string name) => state != null && SafeStableVariable(name) &&
                (GlobalName(name) || (globalScope && !name.Contains(":")));
            public string GetObservationKey(string name) => GlobalName(name) || (globalScope && !name.Contains(":")) ? Canonical(name) : name;

            public VariableObservation ObserveVariable(string name) => ObserveOrRefreshVariable(name);

            VariableObservation ObserveOrRefreshVariable(string name, bool force = false)
            {
                if (!SafeName(name))
                    return Unknown("unsupported-variable-name");
                var key = GetObservationKey(name);
                if (!force && before.TryGetValue(key, out var found))
                    return found;
                if (!force && before.Count >= MaxVars)
                    return Unknown("tracked-variable-limit");
                var cached = CanCache(name);
                RunspaceCache.Entry? prior = null;
                long revision = 0;
                if (cached)
                {
                    lock (state!.Gate)
                    {
                        revision = state.Revision;
                        if (state.Values.TryGetValue(key, out prior) && !force && prior.Revision == revision)
                        {
                            cacheHits++;
                            return before[key] = prior.Snapshot.At("runspace-cache");
                        }
                    }
                }
                runtimeReads++;
                var actual = ReadRuntimeVariable(engine, name);
                if (prior != null)
                {
                    cacheRevalidations++;
                    if (actual.Same(prior.Snapshot))
                    {
                        if (!force)
                            cacheHits++;
                        actual = prior.Snapshot.At("runspace-cache-revalidated");
                    }
                }
                before[key] = actual;
                if (cached && actual.Structured == null)
                {
                    lock (state!.Gate)
                    {
                        // Do not publish over state already updated while the query ran.
                        state.Values.TryGetValue(key, out var current);
                        if (state.Revision == revision && ReferenceEquals(prior, current))
                            state.Put(key, actual, revision);
                    }
                }
                return actual;
            }

            public bool IsCommandShadowed(string name)
            {
                if (definitions.ContainsKey(name))
                    return true;
                if (engine == null || !SafeName(name) || lookedUp.Count >= MaxVars || !lookedUp.Add(name))
                    return false;
                try
                {
                    var definition = InvokeRuntimeMethod(engine, "GetAlias", new[] { typeof(string) }, name)
                        ?? InvokeRuntimeMethod(engine, "GetFunction", new[] { typeof(string) }, name);
                    if (definition == null)
                        return false;
                    definitions[name] = CreateReportFields("name", name, "kind", GetRuntimeTypeName(definition),
                        "target", GetRuntimeTypeName(definition) == "AliasInfo" ? ReadProperty(definition, "Definition") : null,
                        "module", ReadProperty(definition, "ModuleName"),
                        "file", ReadProperty(ReadProperty(definition, "ScriptBlock"), "File"));
                    return true;
                }
                catch { return false; }
            }

            public bool HasAlias(string name)
            {
                try
                {
                    return InvokeRuntimeMethod(engine, "GetAlias", new[] { typeof(string) }, name) != null;
                }
                catch { return true; }
            }
            // true: loaded stock function; null: installed auto-load candidate only;
            // false: shadowed, disabled, unavailable or not a recognised command.
            public bool? IsStockArchiveCommand(string name, bool qualified)
            {
                if (name.ToLowerInvariant() is not ("compress-archive" or "expand-archive") || engine == null)
                    return false;
                try
                {
                    if (InvokeRuntimeMethod(engine, "GetAlias", new[] { typeof(string) }, name) != null)
                        return false;
                    var cmd = InvokeRuntimeMethod(engine, "GetFunction", new[] { typeof(string) }, name);
                    var install = System.IO.Path.GetDirectoryName(engine.GetType().Assembly.Location);
                    if (string.IsNullOrEmpty(install))
                        return false;
                    var modules = System.IO.Path.Combine(install, "Modules");
                    var stock = System.IO.Path.Combine(modules, "Microsoft.PowerShell.Archive", "Microsoft.PowerShell.Archive.psm1");
                    if (cmd == null)
                    {
                        if (InvokeRuntimeMethod(engine, "GetCmdlet", new[] { typeof(string) }, name) != null ||
                            !Disk.ClearAncestors(stock) || !System.IO.File.Exists(stock))
                            return false;
                        var pref = InvokeRuntimeMethod(engine, "GetVariable", new[] { typeof(string) }, "PSModuleAutoLoadingPreference");
                        if (pref != null)
                        {
                            if (GetRuntimeTypeName(pref) != "PSVariable")
                                return false;
                            var value = ReadProperty(pref, "Value");
                            string? mode = value is string text ? text : value is Enum e &&
                                e.GetType().FullName == "System.Management.Automation.PSModuleAutoLoadingPreference" ? e.ToString() : null;
                            if (!string.Equals(mode, "All", StringComparison.OrdinalIgnoreCase) &&
                                !(qualified && string.Equals(mode, "ModuleQualified", StringComparison.OrdinalIgnoreCase)))
                                return false;
                        }
                        var paths = Environment.GetEnvironmentVariable("PSModulePath");
                        if (paths == null || !paths.Split(System.IO.Path.PathSeparator).Any(p =>
                            PathEq(p.TrimEnd('\\', '/'), modules)))
                            return false;
                        // Discovery order may still select another module. Never import or
                        // certify this candidate from inside the scanner.
                        return null;
                    }
                    var source = ReadProperty(ReadProperty(cmd, "ScriptBlock"), "File") as string;
                    return source != null &&
                        ToText(ReadProperty(cmd, "ModuleName")).Equals("Microsoft.PowerShell.Archive", StringComparison.OrdinalIgnoreCase) &&
                        PathEq(source, stock);
                }
                catch { return false; }
            }

            public bool IsStockAlias(string name, string target, string module = "Microsoft.PowerShell.Management")
            {
                try
                {
                    var alias = InvokeRuntimeMethod(engine, "GetAlias", new[] { typeof(string) }, name);
                    return alias != null &&
                        (string.Equals(ReadProperty(alias, "Definition") as string, target, StringComparison.OrdinalIgnoreCase)
                         || string.Equals(ReadProperty(alias, "Definition") as string, module + "\\" + target, StringComparison.OrdinalIgnoreCase)) &&
                        !IsCommandShadowed(target);
                }
                catch { return false; }
            }
            public string GetPolicyVariableKey(string name) =>
                GetObservationKey(name.StartsWith("local:", StringComparison.OrdinalIgnoreCase) ? BaseName(name) : name);
            public VariableObservation ReadVariableForPolicy(string name)
            {
                var value = ObserveOrRefreshVariable(name);
                // Revalidate individually at consumption. A stale cache entry cannot
                // cancel a decision based on a separate, independently proven input.
                return value.Source == "runspace-cache" ? ObserveOrRefreshVariable(name, true) : value;
            }
            public (string? Display, string? Provider) FileSystemLocation
            {
                get
                {
                    try
                    {
                        var paths = ReadProperty(ReadInternalProperty(engine, "PublicSessionState"), "Path");
                        var location = ReadProperty(paths, "CurrentLocation");
                        return ToText(ReadProperty(ReadProperty(location, "Provider"), "Name")) == "FileSystem"
                            ? (ReadProperty(location, "Path") as string, ReadProperty(location, "ProviderPath") as string) : default;
                    }
                    catch { return default; }
                }
            }

            internal void SchedulePipelineCompletion(IEnumerable<VariableAssignment> assignments, bool effectsUnknown, RulePlan plan)
            {
                if (pipeline == null || state == null || engine == null)
                {
                    if (state != null)
                        lock (state.Gate)
                            state.Invalidate();
                    return;
                }
                try
                {
                    var pending = Pipelines.GetValue(pipeline, p => new PipelineCompletionObserver(state, engine, p));
                    post = pending.TrackChanges(pipeline, assignments, effectsUnknown, plan)
                        ? "pipeline-completion" : "pipeline-already-finished";
                }
                catch { lock (state.Gate) state.Invalidate(); }
            }

            internal Dictionary<string, object?> DescribeSession() => AstBridge.CreateReportFields(
                "runspaceId", ReadProperty(runspace, "InstanceId"),
                "runspaceState", ReadProperty(ReadProperty(runspace, "RunspaceStateInfo"), "State")?.ToString(),
                "availability", ReadProperty(runspace, "RunspaceAvailability")?.ToString(),
                "cacheHits", cacheHits, "cacheRevalidations", cacheRevalidations, "runtimeReads", runtimeReads,
                "postUpdate", post, "variableReads", before.Where(kv => !EnvName(kv.Key)).Select(kv => DescribeVariableObservation(kv.Value, kv.Key)).ToArray(),
                "environmentReads", before.Where(kv => EnvName(kv.Key)).Select(kv => DescribeVariableObservation(kv.Value, kv.Key)).ToArray(),
                "commandDefinitions", definitions.Values, "previousUpdates", previous, "previousPolicyUpdates", previousPolicy);
        }
    }
}
