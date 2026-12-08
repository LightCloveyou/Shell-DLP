namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        interface IAnalysisSession
        {
            bool IsGlobalScope
            {
                get;
            }
            string GetObservationKey(string name);
            string GetPolicyVariableKey(string name);
            VariableObservation ObserveVariable(string name);
            VariableObservation ReadVariableForPolicy(string name);
            bool IsCommandShadowed(string name);
            bool HasAlias(string name);
            bool IsStockAlias(string name, string target, string module = "Microsoft.PowerShell.Management");
            bool? IsStockArchiveCommand(string name, bool qualified);
            (string? Display, string? Provider) FileSystemLocation
            {
                get;
            }
        }
    }
}
