using System;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class VariableObservation
        {
            public readonly bool Known;
            public readonly string? Text;
            public readonly string Source;
            public readonly string Type;
            public readonly string? Origin;
            public readonly string[]? Dependencies;
            public readonly Mark[] Marks;
            public readonly object? Structured;
            public VariableObservation(bool known, string? text, string source, string type, string? origin = null,
                string[]? dependencies = null, Mark[]? marks = null, object? structured = null)
            {
                Known = known;
                Text = text;
                Source = source;
                Type = type;
                Origin = origin;
                Dependencies = dependencies;
                Marks = marks ?? Array.Empty<Mark>();
                Structured = structured;
            }
            public VariableObservation At(string source) => new VariableObservation(Known, Text, source, Type, Origin, Dependencies, Marks, Structured);
            public VariableObservation From(VariableAssignment assignment, Mark[]? marks = null) =>
                new VariableObservation(Known, Text, Source, Type, assignment.Origin, assignment.DependsOn, marks, Structured);
            public bool Same(VariableObservation other) => Known && other.Known &&
                Structured == null && other.Structured == null && Type == other.Type && string.Equals(Text, other.Text, StringComparison.Ordinal);
        }

        sealed class VariableAssignment
        {
            internal readonly string Name, Origin;
            internal readonly string[] DependsOn;
            internal readonly bool Persistent;
            internal readonly VariableObservation Before, Prediction;
            internal VariableAssignment(string name, string origin, string[] deps, bool persistent, VariableObservation before, VariableObservation prediction)
            {
                Name = name;
                Origin = origin;
                DependsOn = deps;
                Persistent = persistent;
                Before = before;
                Prediction = prediction;
            }
        }

        static VariableObservation Unknown(string source) => new VariableObservation(false, null, source, "");
        sealed class SnapshotRecords
        {
            internal readonly object[] Items;
            internal readonly bool Truncated;
            internal SnapshotRecords(object[] items, bool truncated)
            {
                Items = items;
                Truncated = truncated;
            }
        }

    }
}
