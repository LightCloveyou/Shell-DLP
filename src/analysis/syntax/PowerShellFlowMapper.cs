using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static class PowerShellFlowMapper
        {
            internal static ScriptFlowFacts Capture(IEnumerable<object> reportNodes, object[] root)
            {
                var nodes = reportNodes.ToArray();
                var directWrites = new HashSet<object>(root.Where(IsDirectWrite));
                var assignments = nodes.Where(n => GetNodeKind(n) == "AssignmentStatementAst").Take(MaxVars)
                    .Select(node => CaptureAssignment(node, directWrites.Contains(node))).Where(a => a != null)
                    .Cast<AssignmentCandidate>().ToArray();
                var effectsUnknown = root.Length == 0 || root.Any(n => !IsSimpleAssignment(n)) ||
                    nodes.Any(n => GetNodeKind(n) == "CommandAst" || GetNodeKind(n) == "InvokeMemberExpressionAst");
                return new ScriptFlowFacts(nodes.Where(n => GetNodeKind(n) == "VariableExpressionAst")
                    .Select(GetVariableName).ToArray(), assignments, effectsUnknown);
            }

            static AssignmentCandidate? CaptureAssignment(object node, bool isDirect)
            {
                var name = GetVariableName(ReadProperty(node, "Left"));
                if (!SafeName(name))
                    return null;
                var right = ReadProperty(node, "Right");
                var expression = ValueExpression(right);
                var kind = GetNodeKind(expression);
                var origin = kind == "VariableExpressionAst" ? (EnvName(GetVariableName(expression)) ? "environment" : "variable")
                    : GetStringLiteral(expression) != null || kind == "ConstantExpressionAst" ? "literal"
                    : ContainsFileRead(right) ? "file-read-candidate" : "expression";
                return new AssignmentCandidate(name, origin, Dependencies(right), isDirect,
                    IsSimpleAssignment(node), CaptureExpression(expression));
            }

            internal static ExpressionFact CaptureExpression(object? node)
            {
                var literal = GetStringLiteral(node);
                if (literal != null)
                    return ExpressionFact.FromLiteral(Scalar(literal, "literal"));
                if (GetNodeKind(node) == "ConstantExpressionAst")
                    return ExpressionFact.FromLiteral(Scalar(ReadProperty(node, "Value"), "literal"));
                var name = GetVariableName(node);
                return SafeName(name) ? ExpressionFact.FromVariable(name) : ExpressionFact.Unknown;
            }

            static object? ValueExpression(object? statement)
            {
                if (GetNodeKind(statement) == "CommandExpressionAst")
                    return ReadProperty(statement, "Expression");
                if (GetNodeKind(statement) == "PipelineAst")
                {
                    var elements = EnumerateItems(ReadProperty(statement, "PipelineElements")).Take(2).ToArray();
                    if (elements.Length == 1 && GetNodeKind(elements[0]) == "CommandExpressionAst")
                        return ReadProperty(elements[0], "Expression");
                }
                return null;
            }

            static bool IsDirectWrite(object node) =>
                GetNodeKind(node) == "AssignmentStatementAst" && ToText(ReadProperty(node, "Operator")) == "Equals" &&
                SafeName(GetVariableName(ReadProperty(node, "Left")));

            static bool IsSimpleAssignment(object node)
            {
                var name = GetVariableName(ReadProperty(node, "Left"));
                if (!IsDirectWrite(node) || !SafeStableVariable(name))
                    return false;
                var expr = ValueExpression(ReadProperty(node, "Right"));
                return GetStringLiteral(expr) != null || GetNodeKind(expr) == "ConstantExpressionAst" ||
                    (GetNodeKind(expr) == "VariableExpressionAst" && SafeName(GetVariableName(expr)));
            }

            static IEnumerable<object> Walk(object? node)
            {
                if (node == null)
                    return Enumerable.Empty<object>();
                var find = node.GetType().GetMethod("FindAll")!;
                var filter = Delegate.CreateDelegate(find.GetParameters()[0].ParameterType,
                    typeof(AstBridge).GetMethod(nameof(IsReportableNode), BindingFlags.Static | BindingFlags.NonPublic)!);
                return EnumerateItems(find.Invoke(node, new object[] { filter, true })).Take(Limits.MaxVars);
            }

            static string[] Dependencies(object? right) => Walk(right)
                .Where(n => GetNodeKind(n) == "VariableExpressionAst").Select(GetVariableName)
                .Where(SafeName).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

            static bool ContainsFileRead(object? right) => Walk(right).Any(n => GetNodeKind(n) == "CommandAst" &&
                Regex.IsMatch(GetCommandName(n), @"^(?:Get-Content|gc|cat|type)$", RegexOptions.IgnoreCase));

        }
        static string GetVariableName(object? node) => GetNodeKind(node) == "VariableExpressionAst"
            ? ToText(ReadProperty(ReadProperty(node, "VariablePath"), "UserPath")) : "";
    }
}
