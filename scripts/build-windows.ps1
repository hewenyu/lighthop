param(
  [string]$OutDir = ""
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) {
  $PSNativeCommandUseErrorActionPreference = $true
}

$root = Split-Path -Parent $PSScriptRoot
$out = if ($OutDir) { $OutDir } else { Join-Path $root 'build\windows' }
$app = Join-Path $out 'Lighthop'
$buildDir = Join-Path $root 'build\core'

Set-Location $root

$cmakeArgs = @(
  '-S', 'core',
  '-B', $buildDir,
  '-DCMAKE_BUILD_TYPE=Release',
  '-DLIGHTHOP_CONTROLLER_ONLY=OFF'
)
if (Get-Command ninja -ErrorAction SilentlyContinue) {
  $cmakeArgs += @('-G', 'Ninja')
}
if ($env:SCCACHE_DIR -and (Get-Command sccache -ErrorAction SilentlyContinue)) {
  $cmakeArgs += @(
    '-DCMAKE_C_COMPILER_LAUNCHER=sccache',
    '-DCMAKE_CXX_COMPILER_LAUNCHER=sccache'
  )
}

& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed with exit code $LASTEXITCODE" }

$parallel = if ($env:CMAKE_BUILD_PARALLEL_LEVEL) { $env:CMAKE_BUILD_PARALLEL_LEVEL } else { '4' }
& cmake --build $buildDir --config Release --target lighthop_ipc_daemon lighthop_win_launcher --parallel $parallel
if ($LASTEXITCODE -ne 0) { throw "cmake build failed with exit code $LASTEXITCODE" }

$nshCmd = Get-Command nsh -ErrorAction Stop
$nshBinDir = Split-Path -Parent $nshCmd.Source
$nshRuntimeDir = Join-Path (Split-Path -Parent $nshBinDir) 'runtime'
if (-not $env:NSH_RUNTIME -and (Test-Path (Join-Path $nshRuntimeDir 'windows\nsh-windows-app.exe'))) {
  $env:NSH_RUNTIME = $nshRuntimeDir
}

if (Test-Path $app) {
  Remove-Item -Recurse -Force $app
}
New-Item -ItemType Directory -Force -Path $out | Out-Null

& $nshCmd.Source package --target windows app --out $out
if ($LASTEXITCODE -ne 0) { throw "nsh package failed with exit code $LASTEXITCODE" }

$packagedUi = Join-Path $app 'Lighthop.exe'
$renamedUi = Join-Path $app 'lighthop-ui.exe'
if (-not (Test-Path $packagedUi)) {
  throw "Expected packaged NSH UI binary at $packagedUi"
}
Move-Item -Force $packagedUi $renamedUi

& cmake --install $buildDir --config Release --component desktop --prefix $app
if ($LASTEXITCODE -ne 0) { throw "cmake install desktop failed with exit code $LASTEXITCODE" }

& cmake --install $buildDir --config Release --component client_notices --prefix $app
if ($LASTEXITCODE -ne 0) { throw "cmake install client_notices failed with exit code $LASTEXITCODE" }

$zipPath = Join-Path $out 'Lighthop.zip'
if (Test-Path $zipPath) {
  Remove-Item -Force $zipPath
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($app, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $true)
if (-not (Test-Path $zipPath)) {
  throw "Failed to create $zipPath"
}

Write-Host "Built Windows package: $zipPath"
