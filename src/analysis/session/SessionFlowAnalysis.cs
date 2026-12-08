using System;
using System.Collections.Generic;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class SessionFlowAnalysis
        {
            readonly IAnalysisSession session;
            readonly Dictionary<string, VariableObservation> predictions =
                new Dictionary<string, VariableObservation>(StringComparer.OrdinalIgnoreCase);
            readonly List<VariableAssignment> assignments = new List<VariableAssignment>();
            internal IReadOnlyList<VariableAssignment> Assignments => assignments;

            internal SessionFlowAnalysis(IAnalysisSession session, ScriptFlowFacts facts)
            {
                this.session = session;
                foreach (var name in facts.VariableReads)
                    session.ObserveVariable(name);
                foreach (var candidate in facts.Assignments)
                    PredictAssignment(candidate);
            }

            void PredictAssignment(AssignmentCandidate candidate)
            {
                var value = candidate.IsDirect && candidate.IsSimple
                    ? ResolveExpression(candidate.Expression) ?? Unknown("expression")
                    : Unknown(candidate.IsDirect ? "expression" : "control-flow");
                var persistent = (GlobalName(candidate.Name) || session.IsGlobalScope || EnvName(candidate.Name)) &&
                    candidate.IsDirect && !candidate.Name.StartsWith("local:", StringComparison.OrdinalIgnoreCase);
                assignments.Add(new VariableAssignment(candidate.Name, candidate.Origin, candidate.Dependencies,
                    persistent, session.ObserveVariable(candidate.Name), value));
                if (candidate.IsDirect)
                    predictions[session.GetObservationKey(candidate.Name)] = value.Known
                        ? value.At("linear-assignment") : Unknown("assignment-unresolved");
            }

            internal VariableObservation? ResolveExpression(ExpressionFact expression)
            {
                if (expression.Literal != null)
                    return expression.Literal;
                if (expression.VariableName == null)
                    return null;
                var key = session.GetObservationKey(expression.VariableName);
                return predictions.TryGetValue(key, out var value)
                    ? value : session.ObserveVariable(expression.VariableName);
            }
        }
    }
}
