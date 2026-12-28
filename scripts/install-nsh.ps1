# SPDX-License-Identifier: LicenseRef-MITNC-1.0
param(
  [string]$InstallDir = ""
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) {
  $PSNativeCommandUseErrorActionPreference = $true
}

$nshVersion = if ($env:NSH_VERSION) { $env:NSH_VERSION } else { 'v0.6.1' }
if ($nshVersion -ne 'v0.6.1') {
  throw "Unsupported NSH_VERSION=$nshVersion; pinned SHA-256 digests exist only for v0.6.1"
}

$targetDir = if ($InstallDir) {
  $InstallDir
} elseif ($env:NSH_INSTALL_DIR) {
  $env:NSH_INSTALL_DIR
} else {
  Join-Path $HOME '.local\nsh'
}

$archRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
switch ($archRaw) {
  'X64' {
    $asset = 'nsh-windows-x86_64.zip'
    $expectedSha256 = '7952c84b165e13515bd2ad2787ef22622e49ce88cb8d877825e40b40f3aff4be'
  }
  'Arm64' {
    $asset = 'nsh-windows-arm64.zip'
    $expectedSha256 = '28e4001f1cbcf8ad704d0c6c9cd317859996764713109ec0f9f4dc54215650ea'
  }
  default {
    throw "Unsupported Windows architecture for NSH ${nshVersion}: $archRaw"
  }
}

$url = "https://github.com/longbridge/nsh/releases/download/$nshVersion/$asset"
$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("lighthop-nsh-" + [Guid]::NewGuid().ToString('N'))
$archive = Join-Path $tmpDir $asset
$extractDir = Join-Path $tmpDir 'extract'
$stageDir = "$targetDir.tmp.$PID"

try {
  New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive

  $actualSha256 = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLowerInvariant()
  if ($actualSha256 -ne $expectedSha256) {
    throw "SHA-256 mismatch for ${asset}: got $actualSha256, expected $expectedSha256"
  }

  Expand-Archive -Path $archive -DestinationPath $extractDir -Force

  $srcDir = $null
  if (Test-Path (Join-Path $extractDir 'bin\nsh.exe')) {
    $srcDir = $extractDir
  } else {
    foreach ($candidate in Get-ChildItem -Path $extractDir -Directory) {
      if (Test-Path (Join-Path $candidate.FullName 'bin\nsh.exe')) {
        $srcDir = $candidate.FullName
        break
      }
    }
  }
  if (-not $srcDir) {
    throw "Extracted $asset does not contain bin\nsh.exe"
  }

  $parentDir = Split-Path -Parent $targetDir
  if ($parentDir) {
    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
  }
  if (Test-Path $stageDir) {
    Remove-Item -Recurse -Force $stageDir
  }
  Move-Item -Force $srcDir $stageDir
  if (Test-Path $targetDir) {
    Remove-Item -Recurse -Force $targetDir
  }
  Move-Item -Force $stageDir $targetDir

  & (Join-Path $targetDir 'bin\nsh.exe') --version
} finally {
  if (Test-Path $stageDir) {
    Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
  }
  if (Test-Path $tmpDir) {
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
  }
}
