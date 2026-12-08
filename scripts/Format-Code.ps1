#Requires -Version 7.0
<#
.SYNOPSIS
Formats maintained sources without touching vendor code or build outputs.
.DESCRIPTION
Requires the .NET SDK, clang-format, Rust/rustfmt, Python/Black and
PSScriptAnalyzer. Use -Check for a read-only formatting check. If the
PowerShell module is not installed on PSModulePath, supply its manifest
with -ScriptAnalyzerPath. No packages are installed by this script.
.EXAMPLE
pwsh -NoProfile -File scripts/Format-Code.ps1 -Check
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [string]$ScriptAnalyzerPath = 'PSScriptAnalyzer'
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path

function Invoke-FormattingTool {
    param([string]$Tool, [string[]]$Arguments)
    Write-Output "Formatting: $Tool"
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Tool failed with exit code $LASTEXITCODE"
    }
}

function Get-PowerShellStringToken {
    param([string]$Source)
    $tokens = $null
    $parseErrors = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($Source, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw ($parseErrors.Message -join [Environment]::NewLine) }
    $tokens | Where-Object Kind -In 'StringLiteral', 'StringExpandable', 'HereStringLiteral', 'HereStringExpandable'
}

function Format-PowerShellSource {
    param([string]$Source)
    $originalStrings = @(Get-PowerShellStringToken $Source)
    # The formatter requires uniform line endings. Restore literal token text
    # afterward so embedded scripts and here-string fixtures remain byte-exact.
    $normalized = $Source.Replace("`r`n", "`n").Replace("`n", "`r`n")
    $formatted = Invoke-Formatter -ScriptDefinition $normalized -Settings (Join-Path $Root 'config/Formatting.psd1')
    $formattedStrings = @(Get-PowerShellStringToken $formatted)
    if ($originalStrings.Count -ne $formattedStrings.Count) { throw 'Formatting changed string token count' }
    $result = [Text.StringBuilder]::new($formatted)
    for ($index = $formattedStrings.Count - 1; $index -ge 0; $index--) {
        $token = $formattedStrings[$index]
        $null = $result.Remove($token.Extent.StartOffset, $token.Text.Length)
        $null = $result.Insert($token.Extent.StartOffset, $originalStrings[$index].Text)
    }
    $result.ToString()
}

# Limit discovery to maintained source trees, including untracked work in progress.
$sourceFiles = foreach ($directory in 'src', 'scripts', 'tests') {
    Get-ChildItem -LiteralPath (Join-Path $Root $directory) -Recurse -File |
        Where-Object { $_.FullName -notmatch '[\\/](bin|obj|target|__pycache__|\.git)[\\/]' }
}

Import-Module $ScriptAnalyzerPath -ErrorAction Stop
foreach ($tool in 'dotnet', 'clang-format', 'cargo', 'python') {
    $null = Get-Command $tool -CommandType Application -ErrorAction Stop
}

$csharpFiles = @($sourceFiles | Where-Object Extension -EQ '.cs' |
        ForEach-Object { [IO.Path]::GetRelativePath($Root, $_.FullName) })
$dotnetArgs = @('format', 'whitespace', $Root, '--folder', '--include') + $csharpFiles
if ($Check) { $dotnetArgs += '--verify-no-changes' }
Invoke-FormattingTool dotnet $dotnetArgs

$cppFiles = @($sourceFiles | Where-Object Extension -In '.cpp', '.h' | Select-Object -ExpandProperty FullName)
$clangArgs = @('--style=file')
if ($Check) { $clangArgs += '--dry-run', '--Werror' } else { $clangArgs += '-i' }
Invoke-FormattingTool clang-format ($clangArgs + $cppFiles)

$rustArgs = @('fmt', '--manifest-path', (Join-Path $Root 'src/reader/Cargo.toml'))
if ($Check) { $rustArgs += '--', '--check' }
Invoke-FormattingTool cargo $rustArgs

$pythonFiles = @($sourceFiles | Where-Object Extension -EQ '.py' | Select-Object -ExpandProperty FullName)
$blackArgs = @('-m', 'black', '--workers', '1', '--config', (Join-Path $Root 'pyproject.toml'))
if ($Check) { $blackArgs += '--check' }
foreach ($file in $pythonFiles) {
    Invoke-FormattingTool python ($blackArgs + $file)
}

$unformatted = @()
foreach ($file in $sourceFiles | Where-Object Extension -In '.ps1', '.psd1') {
    $source = [IO.File]::ReadAllText($file.FullName)
    $formatted = Format-PowerShellSource $source
    if ($source -eq $formatted) { continue }
    if ($Check) {
        $unformatted += [IO.Path]::GetRelativePath($Root, $file.FullName)
    } else {
        [IO.File]::WriteAllText($file.FullName, $formatted, [Text.UTF8Encoding]::new($false))
    }
}
if ($unformatted.Count -ne 0) {
    throw "PowerShell formatting required: $($unformatted -join ', ')"
}
Write-Output 'PASS: C#, C++, Rust, Python and PowerShell formatting.'
