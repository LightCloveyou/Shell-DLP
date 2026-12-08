using PowerShell7Guard.OutboundPolicy;
using PowerShell7Guard.Reporting;

// Characterize the original decision table without a Runspace, files or network.
static (int Code, string Reason) ExpectedDecision(OutboundTransferFacts facts)
{
    if (!facts.HasValidPolicy)
        return (3, "missing:" + (facts.MissingInformation ?? "send-input"));
    if (facts.HasMatchedRules && facts.IsDestinationAllowed)
        return (6, "allow:git-remote-allowlist");
    if (facts.FirstBlockingRuleId != null)
        return (1, "block:" + facts.FirstBlockingRuleId);
    if (!facts.HasKnownDestination)
        return (3, "missing:" + (facts.MissingInformation ?? "destination"));
    if (facts.HasMatchedRules)
        return (5, "warn:sensitive-rule");
    if (facts.MissingInformation != null)
        return (3, "missing:" + facts.MissingInformation);
    return (2, "no-match");
}

int decisions = 0;
foreach (bool valid in new[] { false, true })
    foreach (bool matched in new[] { false, true })
        foreach (bool destination in new[] { false, true })
            foreach (bool allowed in new[] { false, true })
                foreach (string? blockingRule in new[] { null, "first-blocking-rule" })
                    foreach (string? missing in new[] { null, "", "incomplete-input" })
                    {
                        var facts = new OutboundTransferFacts
                        {
                            HasValidPolicy = valid,
                            HasMatchedRules = matched,
                            HasKnownDestination = destination,
                            IsDestinationAllowed = allowed,
                            FirstBlockingRuleId = blockingRule,
                            MissingInformation = missing
                        };
                        var decision = OutboundTransferPolicy.Evaluate(facts);
                        var actual = (OutboundDecisionPresenter.ToReportCode(decision.Disposition), OutboundDecisionPresenter.FormatReason(decision));
                        var expected = ExpectedDecision(facts);
                        if (actual != expected)
                            throw new Exception($"Decision {decisions}: expected {expected}, got {actual}");
                        decisions++;
                    }

int priorityChecks = 0;
int[] reportCodes = { -1, 0, 1, 2, 3, 4, 5, 6, 7 };
static int LegacyPriority(int code) => code == 1 ? 5 : code == 3 ? 4 : code == 5 ? 3 : code == 6 ? 2 : code == 2 ? 1 : 0;
foreach (int candidate in reportCodes)
    foreach (int current in reportCodes)
    {
        bool actual = OutboundTransferPolicy.HasHigherPriority(
            OutboundDecisionPresenter.FromReportCode(candidate), OutboundDecisionPresenter.FromReportCode(current));
        if (actual != (LegacyPriority(candidate) > LegacyPriority(current)))
            throw new Exception($"Decision priority changed: candidate={candidate}, current={current}");
        priorityChecks++;
    }

var dependencies = typeof(OutboundTransferPolicy).Assembly.GetReferencedAssemblies();
if (dependencies.Any(dependency => dependency.Name != "netstandard"))
    throw new Exception("Outbound policy acquired a non-standard-library dependency");

Console.WriteLine($"PASS: {decisions} decision cases, {priorityChecks} precedence cases, independent policy assembly.");
