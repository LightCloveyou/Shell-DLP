# Restore the previous build/docs workflow, not a live process. Hooks only live
# in processes launched through loader.exe; close those shells normally first.
[CmdletBinding()]param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$original = Join-Path $root 'build/safetyhook-loader/original'
$expected = 'CCD79A7568EA9240CCD6FE124807B9D3E4DBC3A4CF92954299AC3029F4A91D02'
$target = Join-Path $root 'shell/cmd.exe'
if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $expected) { throw 'Target changed since the original snapshot; review before rollback.' }
if ((Get-FileHash -LiteralPath (Join-Path $original 'cmd.exe') -Algorithm SHA256).Hash -ne $expected) { throw 'Original snapshot hash mismatch.' }
$pairs = @(
    @{Name = 'Build-GuardCmd.ps1'; Relative = 'scripts/Build-GuardCmd.ps1' },
    @{Name = 'cmd-preflight.md'; Relative = 'docs/cmd-preflight.md' }
)
$hashes = Get-Content -LiteralPath (Join-Path $original 'hashes.json') -Raw | ConvertFrom-Json
foreach ($pair in $pairs) {
    $source = Join-Path $original $pair.Name
    $hash = ($hashes | Where-Object { [IO.Path]::GetFileName($_.Path) -eq $pair.Name }).Hash
    if (!$hash -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $hash) { throw "Backup hash mismatch: $source" }
    if (!$CheckOnly) {
        # Keep the new workflow as well, and never recursively remove anything.
        $destination = Join-Path $root $pair.Relative
        Copy-Item -LiteralPath $destination -Destination (Join-Path $original ($pair.Name + '.before-rollback')) -Force
        Copy-Item -LiteralPath $source -Destination $destination -Force
        if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $hash) { throw "Restore verification failed: $destination" }
    }
}
& $target /d /q /c 'echo GUARD_ROLLBACK'
if ($LASTEXITCODE -ne 0) { throw "Original image test failed: $LASTEXITCODE" }
Write-Output "PASS original SHA256=$expected; baseline exit=0; checkOnly=$CheckOnly"
