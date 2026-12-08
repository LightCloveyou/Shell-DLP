[CmdletBinding()]param([string]$GitRoot = 'E:\Git')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'build/git-bash-guard'
$bash = Join-Path $GitRoot 'usr/bin/bash.exe'
if ((Get-FileHash -LiteralPath $bash).Hash -ne 'ACF4ECB52E601F7B4A37DB51B07650B5D0315EAFD010590E98079FA026DA4B7B') { throw 'This profile requires the verified Bash 5.3.15 binary. Revalidate the ABI before updating.' }
$original = New-Item -ItemType Directory -Force -Path (Join-Path $out 'original')
foreach ($name in 'bash.exe', 'msys-2.0.dll') {
    $source = Join-Path $GitRoot "usr/bin/$name"; $backup = Join-Path $original.FullName $name
    if (!(Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath $source -Destination $backup }
    if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $backup).Hash) { throw "Original snapshot mismatch: $name" }
}
$toml = New-Item -ItemType Directory -Force -Path (Join-Path $out 'deps/tomlplusplus')
if (!(Test-Path -LiteralPath (Join-Path $toml.FullName 'toml.hpp'))) {
    Invoke-WebRequest 'https://raw.githubusercontent.com/marzer/tomlplusplus/v3.4.0/toml.hpp' -OutFile (Join-Path $toml.FullName 'toml.hpp')
    Invoke-WebRequest 'https://raw.githubusercontent.com/marzer/tomlplusplus/v3.4.0/LICENSE' -OutFile (Join-Path $toml.FullName 'LICENSE')
}
if ((Get-FileHash -LiteralPath (Join-Path $toml.FullName 'toml.hpp')).Hash -ne '6B5172AD4DD6519AEC67B919181FA7A38A2234131E5B2AFA232DFE444819783E') { throw 'toml++ header hash mismatch' }
$deps = Join-Path $root 'build/safetyhook-loader/deps'
foreach ($name in 'safetyhook', 'zydis') { if (!(Test-Path -LiteralPath (Join-Path $deps "$name/CMakeLists.txt"))) { throw "Missing pinned dependency: $name; use the existing cmd hook dependency checkout." } }
$native = Join-Path $out 'native'
& cmake -S (Join-Path $root 'src/bash-hook') -B $native -G 'Visual Studio 18 2026' -A x64 "-DGUARD_ROOT=$root" "-DFETCHCONTENT_SOURCE_DIR_ZYDIS=$deps/zydis"
if ($LASTEXITCODE) { throw "Configure failed: $LASTEXITCODE" }
& cmake --build $native --config Release --parallel 2 -- /nr:false
if ($LASTEXITCODE) { throw "Build failed: $LASTEXITCODE" }
$licenses = New-Item -ItemType Directory -Force -Path (Join-Path $native 'bin/Release/licenses')
foreach ($name in 'safetyhook', 'zydis') { Copy-Item -LiteralPath (Join-Path $deps "$name/LICENSE") -Destination (Join-Path $licenses.FullName "$name-LICENSE.txt") -Force }
Copy-Item -LiteralPath (Join-Path $deps 'zydis/dependencies/zycore/LICENSE') -Destination (Join-Path $licenses.FullName 'zycore-LICENSE.txt') -Force
Copy-Item -LiteralPath (Join-Path $toml.FullName 'LICENSE') -Destination (Join-Path $licenses.FullName 'tomlplusplus-LICENSE.txt') -Force
Write-Output (Join-Path $native 'bin/Release/bash-loader.exe')
