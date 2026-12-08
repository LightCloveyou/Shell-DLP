# Reverts this console-lifetime fix, including the old early-exit behavior.
# New regression-test files remain for inspection. Close loader sessions first.
[CmdletBinding()]param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$backup = Join-Path $root 'build/safetyhook-loader/console-fix/original'
$manifest = Get-Content -LiteralPath (Join-Path $backup 'manifest.json') -Raw | ConvertFrom-Json
$entries = @()
foreach ($item in $manifest) {
    $destination = [IO.Path]::GetFullPath((Join-Path $root $item.Path))
    $source = [IO.Path]::GetFullPath((Join-Path $backup $item.Path))
    if (!$destination.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or
        !$source.StartsWith([IO.Path]::GetFullPath($backup) + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected backup path'
    }
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $item.Sha256) { throw "Backup changed: $source" }
    $entries += @{Source = $source; Destination = $destination; Hash = $item.Sha256 }
}
if (!$CheckOnly) {
    foreach ($item in $entries) {
        Copy-Item -LiteralPath $item.Source -Destination $item.Destination -Force
        if ((Get-FileHash -LiteralPath $item.Destination -Algorithm SHA256).Hash -ne $item.Hash) { throw 'Restore verification failed' }
    }
}
Write-Output "PASS console-fix rollback; files=$($entries.Count); checkOnly=$CheckOnly"
