# Default cmd Guard build: native SafetyHook loader (the old Pin sources remain).
[CmdletBinding()]param()
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Build-GuardCmdHook.ps1')
