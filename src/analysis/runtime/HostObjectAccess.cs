using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static object? ReadProperty(object? o, string name)
        {
#if GUARD_CMD_NATIVE
            // cmd submits typed native nodes and Payload[]; no PowerShell AST
            // object can legitimately reach this reflection-only boundary.
            if (o != null) throw new InvalidOperationException("Unexpected PowerShell object in cmd policy");
            return null;
#else
            for (var type = o?.GetType(); type != null; type = type.BaseType)
            {
                var property = type.GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly);
                if (property != null)
                    return property.GetValue(o);
            }
            return null;
#endif
        }
        static string ToText(object? o) => o?.ToString() ?? "";
        static string GetRuntimeTypeName(object? value) => value?.GetType().Name ?? "";
        static IEnumerable<object> EnumerateItems(object? o) => (o as IEnumerable)?.Cast<object>() ?? Enumerable.Empty<object>();
    }
}
