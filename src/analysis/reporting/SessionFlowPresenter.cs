using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static object DescribeVariableObservation(VariableObservation value, string name)
        {
            bool? sensitive = value.Known ? value.Marks.Length != 0 || (value.Text != null &&
                Store.Current(out _)?.Rules.Any(r => r.Texts.Any(t => value.Text.IndexOf(t, StringComparison.Ordinal) >= 0)) == true)
                : (bool?)null;
            return CreateReportFields("name", name, "known", value.Known, "valueType", value.Type,
                "valueLength", value.Text?.Length, "sensitive", sensitive, "valueSource", value.Source,
                "candidateOrigin", value.Origin, "dependsOn", value.Dependencies,
                "flow", value.Marks.Select(m => m.Report()).ToArray());
        }

        static object DescribeSessionFlow(Dictionary<string, object?> session, IEnumerable<VariableAssignment> assignments)
        {
            session.Add("assignments", assignments.Select(a => CreateReportFields("name", a.Name,
                "candidateOrigin", a.Origin, "dependsOn", a.DependsOn, "persistent", a.Persistent,
                "prediction", DescribeVariableObservation(a.Prediction, a.Name))).ToArray());
            return session;
        }
    }
}
