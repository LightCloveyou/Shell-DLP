using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class RunspaceCache
        {
            internal readonly object Gate = new object();
            internal sealed class Entry
            {
                internal readonly VariableObservation Snapshot;
                internal readonly long Revision;
                internal Entry(VariableObservation snapshot, long revision)
                {
                    Snapshot = snapshot;
                    Revision = revision;
                }
            }
            internal readonly Dictionary<string, Entry> Values = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
            internal readonly List<object> Reports = new List<object>();
            internal readonly List<object> PolicyReports = new List<object>();
            internal long Revision;
            internal void Invalidate() => Revision++;
            internal void MarkDirty(string key)
            {
                if (Values.TryGetValue(key, out var entry))
                    Values[key] = new Entry(entry.Snapshot, Revision - 1);
            }
            internal void Put(string key, VariableObservation value, long revision)
            {
                if (!value.Known)
                {
                    Values.Remove(key);
                    return;
                }
                if (!Values.ContainsKey(key) && Values.Count >= MaxVars)
                    Values.Remove(Values.Keys.First());
                Values[key] = new Entry(value, revision);
            }
        }

    }
}
