using System;
using System.Reflection;
using System.Runtime.CompilerServices;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        const BindingFlags Instance = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        static int MaxVars => Limits.MaxVars;
        static readonly ConditionalWeakTable<object, RunspaceCache> Sessions = new ConditionalWeakTable<object, RunspaceCache>();
        static readonly ConditionalWeakTable<object, PipelineCompletionObserver> Pipelines = new ConditionalWeakTable<object, PipelineCompletionObserver>();

        static object? ReadInternalProperty(object? o, string name)
        {
#if GUARD_CMD_NATIVE
            if (o != null) throw new InvalidOperationException("Unexpected Runspace object in cmd policy");
            return null;
#else
            for (var type = o?.GetType(); type != null; type = type.BaseType)
            {
                var prop = type.GetProperty(name, Instance | BindingFlags.DeclaredOnly);
                if (prop != null)
                    return prop.GetValue(o);
            }
            return null;
#endif
        }

#if GUARD_CMD_NATIVE
        static object? InvokeRuntimeMethod(object? o, string name, Type[] signature, params object[] args) =>
            o == null ? null : throw new InvalidOperationException("Unexpected Runspace call in cmd policy");
#else
        static object? InvokeRuntimeMethod(object? o, string name, Type[] signature, params object[] args) =>
            o?.GetType().GetMethod(name, Instance, null, signature, null)?.Invoke(o, args);
#endif

    }
}
