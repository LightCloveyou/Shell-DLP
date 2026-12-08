using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static int assertions;

        static void Expect(bool condition, string behavior)
        {
            if (!condition)
                throw new InvalidOperationException(behavior);
            assertions++;
        }

        static VariableObservation TextObservation(string text) => new VariableObservation(true, text, "fake-session", "String");
        static AssignmentCandidate LiteralAssignment(string name, string value) => new AssignmentCandidate(
            name, "literal", Array.Empty<string>(), true, true, ExpressionFact.FromLiteral(TextObservation(value)));

        sealed class FakeAnalysisSession : IAnalysisSession
        {
            public bool IsGlobalScope
            {
                get; set;
            }
            public (string? Display, string? Provider) FileSystemLocation => ("fixture:", "C:\\fixture");
            internal readonly Dictionary<string, VariableObservation> Values = new Dictionary<string, VariableObservation>(StringComparer.OrdinalIgnoreCase);
            internal readonly List<string> ObservedNames = new List<string>();
            internal readonly List<string> ConsumedNames = new List<string>();

            public string GetObservationKey(string name) => GlobalName(name) || IsGlobalScope && !name.Contains(":") ? Canonical(name) : name;
            public string GetPolicyVariableKey(string name) => GetObservationKey(name.StartsWith("local:", StringComparison.OrdinalIgnoreCase) ? BaseName(name) : name);
            public VariableObservation ObserveVariable(string name)
            {
                ObservedNames.Add(name);
                return Values.TryGetValue(GetObservationKey(name), out var value) ? value : Unknown("fake-missing");
            }
            public VariableObservation ReadVariableForPolicy(string name)
            {
                ConsumedNames.Add(name);
                return ObserveVariable(name);
            }
            public bool IsCommandShadowed(string name) => name == "custom-command";
            public bool HasAlias(string name) => name == "fixture-alias";
            public bool IsStockAlias(string name, string target, string module = "Microsoft.PowerShell.Management") => false;
            public bool? IsStockArchiveCommand(string name, bool qualified) => null;
        }

        static void VerifyLinearPredictions()
        {
            var session = new FakeAnalysisSession { IsGlobalScope = true };
            session.Values["global:source"] = TextObservation("original");
            var facts = new ScriptFlowFacts(new[] { "source" }, new[] {
                LiteralAssignment("source", "predicted"),
                new AssignmentCandidate("copy", "variable", new[] { "source" }, true, true, ExpressionFact.FromVariable("source"))
            }, false);
            var flow = new SessionFlowAnalysis(session, facts);
            Expect(session.ObservedNames[0] == "source", "Inputs are observed before assignments are predicted.");
            Expect(flow.Assignments[0].Before.Text == "original", "Assignment retains the session value before execution.");
            Expect(flow.Assignments[1].Prediction.Text == "predicted", "Later assignments resolve earlier predictions.");
            Expect(flow.Assignments[1].Prediction.Source == "linear-assignment", "Prediction provenance remains explicit.");
            Expect(flow.Assignments[1].DependsOn.SequenceEqual(new[] { "source" }), "Dependencies survive the plain-fact boundary.");
            Expect(flow.ResolveExpression(ExpressionFact.FromVariable("GLOBAL:COPY"))?.Text == "predicted", "Prediction keys are case-insensitive and scope-aware.");
            Expect(session.Values["global:source"].Text == "original" && session.ConsumedNames.Count == 0, "Prediction neither mutates nor consumes live policy inputs.");
            Expect(flow.ResolveExpression(ExpressionFact.Unknown) == null, "Unsupported syntax stays unresolved.");
        }

        static void VerifyUnknownAndScopedAssignments()
        {
            var session = new FakeAnalysisSession { IsGlobalScope = true };
            session.Values["global:value"] = TextObservation("runtime");
            var conditional = new AssignmentCandidate("value", "literal", Array.Empty<string>(), false, true,
                ExpressionFact.FromLiteral(TextObservation("conditional")));
            var flow = new SessionFlowAnalysis(session, new ScriptFlowFacts(Array.Empty<string>(), new[] { conditional }, true));
            Expect(!flow.Assignments[0].Persistent && flow.Assignments[0].Prediction.Source == "control-flow", "Conditional assignments are not persistent predictions.");
            Expect(flow.ResolveExpression(ExpressionFact.FromVariable("value"))?.Text == "runtime", "Conditional writes do not replace independent observations.");
            var unknown = new AssignmentCandidate("value", "expression", Array.Empty<string>(), true, false, ExpressionFact.Unknown);
            flow = new SessionFlowAnalysis(session, new ScriptFlowFacts(Array.Empty<string>(), new[] { unknown }, true));
            Expect(flow.ResolveExpression(ExpressionFact.FromVariable("value"))?.Source == "assignment-unresolved", "Unknown direct assignments invalidate earlier predictions.");

            foreach (var global in new[] { false, true })
            {
                session = new FakeAnalysisSession { IsGlobalScope = global };
                flow = new SessionFlowAnalysis(session, new ScriptFlowFacts(Array.Empty<string>(), new[] {
                    LiteralAssignment("plain", "plain"), LiteralAssignment("global:shared", "shared"),
                    LiteralAssignment("local:plain", "local"), LiteralAssignment("env:fixture", "environment")
                }, false));
                Expect(flow.Assignments.Select(a => a.Persistent).SequenceEqual(new[] { global, true, false, true }), "Persistence respects global, local and environment scopes.");
                Expect(flow.ResolveExpression(ExpressionFact.FromVariable("plain"))?.Text == "plain", "Explicit local predictions do not overwrite unqualified observation keys.");
                Expect(flow.ResolveExpression(ExpressionFact.FromVariable("local:plain"))?.Text == "local", "Explicit local predictions retain their own key.");
            }
        }

        sealed partial class AdapterContext
        {
            internal void VerifyInjectedSession(FakeAnalysisSession fake)
            {
                Expect(cwd == fake.FileSystemLocation.Provider, "Command analysis reads its directory through the session port.");
                Expect(ResolveVariablePayload("value").Text == "fresh", "Command analysis reads variables through the injected session.");
                Expect(fake.ConsumedNames.SequenceEqual(new[] { "value" }), "Policy consumption uses the revalidation operation, not reporting observations.");
            }
        }

        static void VerifyRuntimeSnapshotsAreDetached()
        {
            var bytes = new byte[] { 1, 2 };
            var table = new Hashtable { ["data"] = bytes };
            var observation = Scalar(table, "runtime");
            bytes[0] = 9;
            table["added"] = "later";
            var snapshot = (Dictionary<string, object>)observation.Structured!;
            Expect(snapshot.Count == 1 && ((byte[])snapshot["data"])[0] == 1, "Only detached runtime data crosses the session boundary.");
            Expect(!Scalar(new object(), "runtime").Known, "Unsupported host objects never cross the boundary.");
        }

        public static void Main()
        {
            VerifyLinearPredictions();
            VerifyUnknownAndScopedAssignments();
            var session = new FakeAnalysisSession();
            session.Values["value"] = TextObservation("fresh");
            new AdapterContext(session, Stopwatch.StartNew()).VerifyInjectedSession(session);
            VerifyRuntimeSnapshotsAreDetached();
            Expect(!AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "System.Management.Automation"), "Boundary tests run without loading PowerShell.");
            Console.WriteLine($"PASS: {assertions} session boundary assertions; no PowerShell runtime, live Runspace or pipeline required.");
        }
    }
}
