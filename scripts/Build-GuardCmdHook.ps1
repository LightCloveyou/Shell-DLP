[CmdletBinding()]param([string]$NuGetSource = 'https://api.nuget.org/v3/index.json')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'build/safetyhook-loader'
$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Path
$local = @()
foreach ($dep in 'safetyhook', 'zydis') {
    $path = Join-Path $out "deps/$dep"
    if (Test-Path -LiteralPath (Join-Path $path 'CMakeLists.txt')) {
        $local += "-DFETCHCONTENT_SOURCE_DIR_$($dep.ToUpperInvariant())=$path"
    }
}
& cmake -S (Join-Path $root 'src/cmd-hook') -B $out -G 'Visual Studio 18 2026' -A x64 "-DGUARD_ROOT=$root" @local
if ($LASTEXITCODE) { throw "CMake configure failed: $LASTEXITCODE" }
& cmake --build $out --config Release --parallel 2 -- /nr:false
if ($LASTEXITCODE) { throw "Native build failed: $LASTEXITCODE" }
$bin = Join-Path $out 'bin/Release'
$oldHome = $env:DOTNET_CLI_HOME
try {
    $env:DOTNET_CLI_HOME = Join-Path $out 'dotnet-home'
    $publish = Join-Path $out 'native-policy'
    $packages = Join-Path $out 'packages'
    & $dotnet publish (Join-Path $root 'src/cmd-policy/GuardCmdPolicy.csproj') -c Release -r win-x64 -o $publish --artifacts-path (Join-Path $out 'policy-native-obj') --packages $packages --source $NuGetSource "-p:GuardPolicyRoot=$root" -p:NuGetAudit=false --nologo
    if ($LASTEXITCODE) { throw "Policy build failed: $LASTEXITCODE" }
    Copy-Item -LiteralPath (Join-Path $publish 'GuardCmdPolicy.dll') -Destination $bin -Force
} finally { $env:DOTNET_CLI_HOME = $oldHome }
# Old hosted-runtime files are unused by the native export ABI. Remove only
# these explicitly named package artifacts, never sources or installed runtimes.
foreach ($name in 'nethost.dll', 'GuardCmdPolicy.deps.json', 'GuardCmdPolicy.runtimeconfig.json', 'GuardCmdPolicy.pdb', 'PowerShell7Guard.Ast.dll', 'PowerShell7Guard.Ast.pdb') {
    $path = Join-Path $bin $name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}
$licenses = New-Item -ItemType Directory -Force -Path (Join-Path $bin 'licenses')
foreach ($name in 'safetyhook', 'zydis') {
    $source = Join-Path $out "deps/$name"
    if (!(Test-Path -LiteralPath $source)) { $source = Join-Path $out "_deps/$name-src" }
    Copy-Item -LiteralPath (Join-Path $source 'LICENSE') -Destination (Join-Path $licenses.FullName "$name-LICENSE.txt") -Force
    if ($name -eq 'zydis') {
        Copy-Item -LiteralPath (Join-Path $source 'dependencies/zycore/LICENSE') -Destination (Join-Path $licenses.FullName 'zycore-LICENSE.txt') -Force
    }
}
$runtime = Get-ChildItem -LiteralPath (Join-Path $packages 'microsoft.netcore.app.runtime.win-x64') -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
Copy-Item -LiteralPath (Join-Path $runtime.FullName 'LICENSE.TXT') -Destination (Join-Path $licenses.FullName 'dotnet-LICENSE.txt') -Force
Copy-Item -LiteralPath (Join-Path $runtime.FullName 'THIRD-PARTY-NOTICES.TXT') -Destination (Join-Path $licenses.FullName 'dotnet-THIRD-PARTY-NOTICES.txt') -Force
& ctest --test-dir $out -C Release --output-on-failure
if ($LASTEXITCODE) { throw "Relocation tests failed: $LASTEXITCODE" }
Write-Host "Built: $bin/loader.exe"
