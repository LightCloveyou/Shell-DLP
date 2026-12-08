using PowerShell7Guard.OutboundPolicy;

namespace PowerShell7Guard.Reporting
{
    // Numeric codes and reason strings are the existing host/report contract,
    // not domain values. Keep translation outside the independently built policy.
    internal static class OutboundDecisionPresenter
    {
        internal static int ToReportCode(TransferDisposition disposition) => disposition switch
        {
            TransferDisposition.Block => 1,
            TransferDisposition.NoMatch => 2,
            TransferDisposition.MissingInformation => 3,
            TransferDisposition.Warning => 5,
            TransferDisposition.AllowedDestination => 6,
            _ => 0
        };

        internal static TransferDisposition FromReportCode(int code) => code switch
        {
            1 => TransferDisposition.Block,
            2 => TransferDisposition.NoMatch,
            3 => TransferDisposition.MissingInformation,
            5 => TransferDisposition.Warning,
            6 => TransferDisposition.AllowedDestination,
            _ => TransferDisposition.Uncovered
        };

        internal static string FormatReason(OutboundDecision decision) => decision.Disposition switch
        {
            TransferDisposition.Block => "block:" + decision.BlockingRuleId,
            TransferDisposition.MissingInformation => "missing:" + decision.MissingInformation,
            TransferDisposition.Warning => "warn:sensitive-rule",
            TransferDisposition.AllowedDestination => "allow:git-remote-allowlist",
            _ => "no-match"
        };
    }
}
