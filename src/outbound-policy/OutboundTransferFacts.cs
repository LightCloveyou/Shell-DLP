namespace PowerShell7Guard.OutboundPolicy
{
    // Adapters supply observations; policy evaluation never reads host state.
    public sealed class OutboundTransferFacts
    {
        public bool HasValidPolicy
        {
            get; set;
        }
        public bool HasMatchedRules
        {
            get; set;
        }
        public bool HasKnownDestination
        {
            get; set;
        }
        public bool IsDestinationAllowed
        {
            get; set;
        }
        public string? FirstBlockingRuleId
        {
            get; set;
        }
        public string? MissingInformation
        {
            get; set;
        }
    }
}
