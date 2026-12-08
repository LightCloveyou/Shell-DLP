namespace PowerShell7Guard.OutboundPolicy
{
    public static class OutboundTransferPolicy
    {
        public static OutboundDecision Evaluate(OutboundTransferFacts facts)
        {
            if (!facts.HasValidPolicy)
                return Missing(facts.MissingInformation ?? "send-input");
            if (facts.HasMatchedRules && facts.IsDestinationAllowed)
                return new OutboundDecision(TransferDisposition.AllowedDestination);
            if (facts.FirstBlockingRuleId != null)
                return new OutboundDecision(TransferDisposition.Block, blockingRuleId: facts.FirstBlockingRuleId);
            if (!facts.HasKnownDestination)
                return Missing(facts.MissingInformation ?? "destination");
            if (facts.HasMatchedRules)
                return new OutboundDecision(TransferDisposition.Warning);
            if (facts.MissingInformation != null)
                return Missing(facts.MissingInformation);
            return new OutboundDecision(TransferDisposition.NoMatch);
        }

        public static bool HasHigherPriority(TransferDisposition candidate, TransferDisposition current) =>
            GetPriority(candidate) > GetPriority(current);

        static OutboundDecision Missing(string information) =>
            new OutboundDecision(TransferDisposition.MissingInformation, missingInformation: information);

        static int GetPriority(TransferDisposition disposition) => disposition switch
        {
            TransferDisposition.Block => 5,
            TransferDisposition.MissingInformation => 4,
            TransferDisposition.Warning => 3,
            TransferDisposition.AllowedDestination => 2,
            TransferDisposition.NoMatch => 1,
            _ => 0
        };
    }
}
