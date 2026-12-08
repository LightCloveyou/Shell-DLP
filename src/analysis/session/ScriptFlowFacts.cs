namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class ExpressionFact
        {
            internal static readonly ExpressionFact Unknown = new ExpressionFact(null, null);
            internal VariableObservation? Literal
            {
                get;
            }
            internal string? VariableName
            {
                get;
            }

            ExpressionFact(VariableObservation? literal, string? variableName)
            {
                Literal = literal;
                VariableName = variableName;
            }

            internal static ExpressionFact FromLiteral(VariableObservation value) => new ExpressionFact(value, null);
            internal static ExpressionFact FromVariable(string name) => new ExpressionFact(null, name);
        }

        sealed class AssignmentCandidate
        {
            internal string Name
            {
                get;
            }
            internal string Origin
            {
                get;
            }
            internal string[] Dependencies
            {
                get;
            }
            internal bool IsDirect
            {
                get;
            }
            internal bool IsSimple
            {
                get;
            }
            internal ExpressionFact Expression
            {
                get;
            }

            internal AssignmentCandidate(string name, string origin, string[] dependencies,
                bool isDirect, bool isSimple, ExpressionFact expression)
            {
                Name = name;
                Origin = origin;
                Dependencies = dependencies;
                IsDirect = isDirect;
                IsSimple = isSimple;
                Expression = expression;
            }
        }

        sealed class ScriptFlowFacts
        {
            internal string[] VariableReads
            {
                get;
            }
            internal AssignmentCandidate[] Assignments
            {
                get;
            }
            internal bool HasUnknownEffects
            {
                get;
            }

            internal ScriptFlowFacts(string[] variableReads, AssignmentCandidate[] assignments, bool hasUnknownEffects)
            {
                VariableReads = variableReads;
                Assignments = assignments;
                HasUnknownEffects = hasUnknownEffects;
            }
        }
    }
}
