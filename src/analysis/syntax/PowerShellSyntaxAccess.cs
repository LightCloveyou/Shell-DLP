using System;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static readonly string[] Kinds = {
            "CommandAst", "PipelineAst", "VariableExpressionAst", "StringConstantExpressionAst",
            "ExpandableStringExpressionAst", "InvokeMemberExpressionAst", "AssignmentStatementAst"
        };
        static string GetNodeKind(object? o) => o?.GetType().Name ?? "";
        static string GetCommandName(object o) => ToText(o.GetType().GetMethod("GetCommandName")?.Invoke(o, null));
        static bool IsReportableNode(object o) => Array.IndexOf(Kinds, GetNodeKind(o)) >= 0;
        static string? GetStringLiteral(object? o) => GetNodeKind(o) == "StringConstantExpressionAst" ? ToText(ReadProperty(o, "Value")) : null;
    }
}
