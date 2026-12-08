using System;
using System.Collections.Generic;
using System.Linq;
using PowerShell7Guard.OutboundPolicy;
using PowerShell7Guard.Reporting;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed partial class AdapterContext
        {
            void RecordOutboundTransferDecision(string name, string? target, IEnumerable<Payload> payloads, string? uncertain = null,
                Dictionary<Payload, Payload>? inspected = null, int? targetOrdinal = null, Func<bool>? permitGitRemote = null)
            {
                var parts = new List<Payload>();
                var overflowVisited = new HashSet<Payload>();
                var overflowMarks = new Dictionary<(string, string), Mark>();
                foreach (var payload in payloads)
                {
                    if (parts.Count >= Limits.MaxParts)
                    {
                        uncertain ??= "payload-part-limit";
                        foreach (var mark in KnownMarks(new[] { payload }, overflowVisited))
                            overflowMarks[(mark.Id, mark.Origin)] = mark;
                        continue;
                    }
                    // Shared request fields may require archive or encoding inspection.
                    // Reuse only content evidence; routes and decisions are per destination.
                    if (inspected != null && inspected.TryGetValue(payload, out var prior))
                        parts.Add(prior);
                    else
                    {
                        var part = DiscoverSendContent(payload);
                        parts.Add(part);
                        if (inspected != null && inspected.Count < Limits.MaxParts)
                            inspected.Add(payload, part);
                    }
                }
                foreach (var part in parts)
                    RecordSource(part, "outbound");
                // Omitted parts are already classified as transmitted by the adapter.
                // Reuse known evidence, without decoding more bytes or opening additional files.
                var labels = MergeActiveMarks(parts.SelectMany(p => p.Tags).Concat(overflowMarks.Values)).Select(t => t.Via(name + " → " + (target ?? "?"))).ToArray();
                bool badPolicy = policy == null || policyProblem.Length != 0;
                var incomplete = parts.FirstOrDefault(p => !p.Complete || p.InspectionPartial);
                var issue = badPolicy ? policyProblem : uncertain ?? (target == null ? "destination" :
                    barrier ? "preceding-effects" : incomplete == null ? null :
                    string.IsNullOrEmpty(incomplete.Issue) ? "send-input-incomplete" : incomplete.Issue);
                // Resolve the optional exception lazily, after content inspection,
                // exactly as the original adapter did. The policy receives facts only.
                bool destinationAllowed = !badPolicy && labels.Length != 0 && permitGitRemote?.Invoke() == true;
                string? blockingRuleId = badPolicy || destinationAllowed ? null :
                    labels.FirstOrDefault(mark => FindRule(mark.Id)?.Action == "block")?.Id;
                var outcome = OutboundTransferPolicy.Evaluate(new OutboundTransferFacts
                {
                    HasValidPolicy = !badPolicy,
                    HasMatchedRules = labels.Length != 0,
                    HasKnownDestination = target != null,
                    IsDestinationAllowed = destinationAllowed,
                    FirstBlockingRuleId = blockingRuleId,
                    MissingInformation = issue
                });
                int decision = OutboundDecisionPresenter.ToReportCode(outcome.Disposition);
                string reason = OutboundDecisionPresenter.FormatReason(outcome);
                var evidence = CreateReportFields("command", name, "endpoint", target, "decision", reason,
                    "flow", labels.Take(Limits.MaxReportMarks).Select(t => t.Report()).ToArray(), "matchedRules", labels.Select(t => t.Id).Distinct().Count(),
                    "inspection", issue == null ? "configured-matchers" : "partial", "missingInput", issue,
                    "stage", currentStage, "chain", currentChain);
                if (targetOrdinal.HasValue)
                    evidence["targetOrdinal"] = targetOrdinal.Value;
                if (name == "git push" && policy?.InvalidGitRemoteAllowlist == true)
                    evidence["gitRemoteAllowlist"] = "invalid; no exception applied";
                plan.RecordDecision(decision, reason, evidence);
            }
            void SkipLoopback(string name, string? target, int? targetOrdinal = null)
            {
                var evidence = CreateReportFields("command", name, "endpoint", target, "decision", "skip:loopback");
                if (targetOrdinal.HasValue)
                    evidence["targetOrdinal"] = targetOrdinal.Value;
                plan.RecordDecision(2, "skip:loopback", evidence);
            }
            static string? NormalizeHttpEndpoint(string? value) => value != null && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
                (uri.Scheme == "http" || uri.Scheme == "https") && uri.Host.Length != 0 ? uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped) : null;
        }
    }
}
