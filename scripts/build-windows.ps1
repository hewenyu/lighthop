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

$rawVersion = if ($env:APP_VERSION) { $env:APP_VERSION } elseif ($env:RELEASE_TAG) { $env:RELEASE_TAG } else { '0.1.0' }
$appVersion = if ($rawVersion.StartsWith('v')) { $rawVersion.Substring(1) } else { $rawVersion }
if ($appVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$') {
  throw "Invalid Windows APP_VERSION: $appVersion"
}

$cmakeArgs = @(
  '-S', 'core',
  '-B', $buildDir,
  '-DCMAKE_BUILD_TYPE=Release',
  '-DLIGHTHOP_CONTROLLER_ONLY=OFF',
  "-DLIGHTHOP_CORE_VERSION=$appVersion"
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

$nshStage = Join-Path $out 'nsh-stage'
if (Test-Path $nshStage) {
  Remove-Item -Recurse -Force $nshStage
}
if (Test-Path $app) {
  Remove-Item -Recurse -Force $app
}
New-Item -ItemType Directory -Force -Path $nshStage, $app | Out-Null

& $nshCmd.Source package --target windows app --out $nshStage
if ($LASTEXITCODE -ne 0) { throw "nsh package failed with exit code $LASTEXITCODE" }

$stagedApp = Join-Path $nshStage 'Lighthop'
$stagedUi = Join-Path $stagedApp 'Lighthop.exe'
if (-not (Test-Path $stagedUi)) {
  throw "Expected packaged NSH UI binary at $stagedUi"
}

$runtimeDir = Join-Path $app 'runtime'
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
Get-ChildItem -Path $stagedApp -Force | ForEach-Object {
  Move-Item -Force $_.FullName (Join-Path $runtimeDir $_.Name)
}
Move-Item -Force (Join-Path $runtimeDir 'Lighthop.exe') (Join-Path $runtimeDir 'lighthop-ui.exe')
Remove-Item -Recurse -Force $nshStage

& cmake --install $buildDir --config Release --component desktop --prefix $app
if ($LASTEXITCODE -ne 0) { throw "cmake install desktop failed with exit code $LASTEXITCODE" }

$installedDaemon = Join-Path $app 'lighthop_ipc_daemon.exe'
if (-not (Test-Path $installedDaemon)) {
  throw "Expected desktop install daemon at $installedDaemon"
}
Move-Item -Force $installedDaemon (Join-Path $runtimeDir 'lighthop_ipc_daemon.exe')

& cmake --install $buildDir --config Release --component client_notices --prefix $app
if ($LASTEXITCODE -ne 0) { throw "cmake install client_notices failed with exit code $LASTEXITCODE" }

$topLevelExes = @(Get-ChildItem -Path $app -Filter '*.exe' -File | ForEach-Object { $_.Name })
if ($topLevelExes.Count -ne 1 -or $topLevelExes[0] -ne 'Lighthop.exe') {
  throw "Expected Lighthop.exe as sole top-level executable, found: $($topLevelExes -join ', ')"
}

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
