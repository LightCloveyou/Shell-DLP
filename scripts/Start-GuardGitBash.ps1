[CmdletBinding()]param(
    [string]$GitRoot = 'E:\Git',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$BashArgs
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$loader = Join-Path $root 'build/git-bash-guard/native/bin/Release/bash-loader.exe'
$bash = Join-Path $GitRoot 'usr/bin/bash.exe'
if (!$BashArgs -or $BashArgs.Count -eq 0) { $BashArgs = @('--login', '-i') }
& $loader $bash @BashArgs
exit $LASTEXITCODE
