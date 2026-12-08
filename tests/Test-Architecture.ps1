#Requires -Version 7.0
[CmdletBinding()]
param([string]$Root = (Split-Path -Parent $PSScriptRoot))

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$policyRoot = Join-Path $Root 'src/outbound-policy'
[xml]$project = Get-Content -LiteralPath (Join-Path $policyRoot 'GuardOutboundPolicy.csproj') -Raw
if ($project.SelectNodes('//ProjectReference | //PackageReference | //Reference').Count -ne 0) {
    throw 'Outbound policy must compile independently of host, adapter and third-party assemblies.'
}

$forbidden = '\b(?:System\.(?:IO|Reflection|Net|Diagnostics)|Environment|DateTime|Stopwatch|DllImport|AstBridge|AdapterContext|Payload)\b'
foreach ($file in Get-ChildItem -LiteralPath $policyRoot -Filter *.cs -File) {
    if ([IO.File]::ReadAllText($file.FullName) -cmatch $forbidden) {
        throw "Infrastructure dependency in outbound policy: $($file.Name)"
    }
}

foreach ($projectPath in 'src/analysis/GuardAst.csproj', 'src/cmd-policy/GuardCmdAnalysis.csproj') {
    [xml]$hostProject = Get-Content -LiteralPath (Join-Path $Root $projectPath) -Raw
    if (@($hostProject.SelectNodes('//Compile') | Where-Object Include -EQ '../outbound-policy/*.cs').Count -ne 1) {
        throw "Host must compile the shared policy source exactly once: $projectPath"
    }
}

$journal = Get-Content -LiteralPath (Join-Path $Root 'src/reader/src/journal.rs') -Raw
if ($journal -cmatch '\b(?:fs|env|thread|process|presentation|watcher)::|\b(?:File|PathBuf|SystemTime)\b') {
    throw 'Journal cursor must remain independent of filesystem polling and presentation.'
}
$presentation = Get-Content -LiteralPath (Join-Path $Root 'src/reader/src/presentation.rs') -Raw
if ($presentation -cmatch '\b(?:fs|env|thread|process|watcher)::') {
    throw 'Log presentation must write through its supplied writer, not access the host.'
}

$sessionRoot = Join-Path $Root 'src/analysis/session'
foreach ($name in 'IAnalysisSession.cs', 'ScriptFlowFacts.cs', 'SessionFlowAnalysis.cs', 'VariableObservation.cs') {
    $source = Get-Content -LiteralPath (Join-Path $sessionRoot $name) -Raw
    if ($source -cmatch '\b(?:RunspaceSession|ReadProperty|GetNodeKind|Assembly|BindingFlags|Store|Environment|RulePlan)\b|System\.(?:IO|Reflection)|\b\w+Ast\b') {
        throw "Session flow must consume plain facts and the inward session port: $name"
    }
}

foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Root 'src/analysis/adapters') -Filter *.cs -File) {
    if ((Get-Content -LiteralPath $file.FullName -Raw) -cmatch '\b(?:RunspaceSession|EngineSessionState|DefaultRunspace|Flow)\b') {
        throw "Command analysis must use IAnalysisSession, not a concrete runtime: $($file.Name)"
    }
}
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Root 'src/analysis/runtime') -Filter *.cs -File) {
    if ((Get-Content -LiteralPath $file.FullName -Raw) -cmatch '\b(?:PowerShellFlowMapper|SessionFlowAnalysis|ExpressionFact|AssignmentCandidate|GetNodeKind|GetCommandName|GetStringLiteral)\b|\b\w+Ast\b|"FindAll"') {
        throw "Runtime session adapters must not traverse syntax or predict assignments: $($file.Name)"
    }
}

'PASS: independent outbound policy; session ports and plain flow facts; AST-free runtime adapters; isolated journal and presentation.'
