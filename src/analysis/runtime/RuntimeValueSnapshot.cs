using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static object? Snapshot(object? value, int depth, ref int budget)
        {
            if (!StackAvailable || depth > Limits.MaxExpressionDepth || budget-- <= 0)
                return null;
            value = UnwrapHostValue(value);
            if (value == null)
                return null;
            if (value is byte[] bytes)
                return bytes.Length <= MaxContent ? bytes.ToArray() : null;
            if (value is FileSystemInfo fsItem && (fsItem.GetType() == typeof(FileInfo) || fsItem.GetType() == typeof(DirectoryInfo)))
            {
                var path = fsItem.FullName;
                return path.Length <= Limits.MaxRuntimeChars ?
                    new FileReference(path, fsItem is DirectoryInfo ? PathKind.DirectoryInfo : PathKind.FileInfo) : null;
            }
            if (value is IDictionary table &&
                (value.GetType() == typeof(Hashtable) || value.GetType() == typeof(System.Collections.Specialized.OrderedDictionary) ||
                 (value.GetType().FullName == "System.Management.Automation.DefaultParameterDictionary" &&
                  value.GetType().Assembly.GetName().Name == "System.Management.Automation")))
            {
                if (table.Count > Limits.MaxCollection)
                    return null;
                var map = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                foreach (DictionaryEntry entry in table)
                {
                    if (entry.Key is not string key || key.Length > Limits.MaxRuntimeChars || map.ContainsKey(key))
                        return null;
                    // Preserve other independently known entries if one value is unsupported.
                    map.Add(key, Snapshot(entry.Value, depth + 1, ref budget) ?? Unknown("runtime-map-entry"));
                }
                return map;
            }
            if (value is IList items && (value is Array array && array.Rank == 1 && array.GetLowerBound(0) == 0 ||
                value.GetType() == typeof(ArrayList) || value.GetType() == typeof(List<System.IO.FileInfo>) ||
                value.GetType() == typeof(System.Collections.ObjectModel.Collection<System.IO.FileInfo>) ||
                value.GetType() == typeof(List<DirectoryInfo>) || value.GetType() == typeof(System.Collections.ObjectModel.Collection<DirectoryInfo>) ||
                value.GetType() == typeof(List<FileSystemInfo>) || value.GetType() == typeof(System.Collections.ObjectModel.Collection<FileSystemInfo>)))
            {
                int count = Math.Min(items.Count, Math.Max(0, Math.Min(Limits.MaxCollection, budget)));
                var copy = new object[count];
                for (int i = 0; i < count; i++)
                    copy[i] = Snapshot(items[i], depth + 1, ref budget) ?? Unknown("runtime-array-entry");
                return count == items.Count ? (object)copy : new SnapshotRecords(copy, true);
            }
            if (value is string s && s.Length <= Limits.MaxRuntimeChars)
                return s;

            if (value is bool or byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal or char)
                return Scalar(value, "runtime");
            return null;
        }
    }
}
