namespace PowerShell7Guard.OutboundPolicy
{
    public enum TransferDisposition
    {
        Uncovered,
        NoMatch,
        AllowedDestination,
        Warning,
        MissingInformation,
        Block
    }

    public sealed class OutboundDecision
    {
        public TransferDisposition Disposition
        {
            get;
        }
        public string? BlockingRuleId
        {
            get;
        }
        public string? MissingInformation
        {
            get;
        }

        internal OutboundDecision(TransferDisposition disposition, string? blockingRuleId = null,
            string? missingInformation = null)
        {
            Disposition = disposition;
            BlockingRuleId = blockingRuleId;
            MissingInformation = missingInformation;
        }
    }
}
