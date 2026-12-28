param(
  [string]$Archive = "build\windows\Lighthop.zip"
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ge 7) {
  $PSNativeCommandUseErrorActionPreference = $true
}

$archivePath = (Resolve-Path $Archive).Path
$sandbox = Join-Path ([IO.Path]::GetTempPath()) ("lighthop-pkg-verify-" + [Guid]::NewGuid().ToString('N'))
$tmpDir = Join-Path $sandbox 'tmp'
$stateDir = Join-Path $sandbox 'state'
New-Item -ItemType Directory -Force -Path $tmpDir, $stateDir | Out-Null

$launcher = $null
try {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $sandbox)

  $appDir = Join-Path $sandbox 'Lighthop'
  $topExes = @(Get-ChildItem -Path $appDir -Filter '*.exe' -File | ForEach-Object { $_.Name })
  if ($topExes.Count -ne 1 -or $topExes[0] -ne 'Lighthop.exe') {
    throw "Expected Lighthop.exe as sole top-level executable, found: $($topExes -join ', ')"
  }
  $required = @(
    'Lighthop.exe',
    'runtime\lighthop-ui.exe',
    'runtime\lighthop_ipc_daemon.exe',
    'LICENSE',
    'licenses\libsodium.txt',
    'licenses\opus.txt',
    'licenses\nsh.txt'
  )
  foreach ($rel in $required) {
    $full = Join-Path $appDir $rel
    if (-not (Test-Path $full) -or (Get-Item $full).Length -le 0) {
      throw "Missing or empty package file: $rel"
    }
  }

  $standaloneUi = $null
  $prevEndpoint = $env:LH_ENDPOINT
  $env:LH_ENDPOINT = $null
  try {
    $runtimeDir = Join-Path $appDir 'runtime'
    $standaloneUi = Start-Process -FilePath (Join-Path $runtimeDir 'lighthop-ui.exe') -WorkingDirectory $runtimeDir -PassThru
    Start-Sleep -Seconds 2
    $standaloneUi.Refresh()
    if ($standaloneUi.HasExited) {
      throw "Standalone runtime\\lighthop-ui.exe exited unexpectedly with code $($standaloneUi.ExitCode)"
    }
  } finally {
    $env:LH_ENDPOINT = $prevEndpoint
    if ($standaloneUi -and -not $standaloneUi.HasExited) {
      if ($standaloneUi.MainWindowHandle -ne [IntPtr]::Zero) {
        [void]$standaloneUi.CloseMainWindow()
        [void]$standaloneUi.WaitForExit(3000)
      }
      if (-not $standaloneUi.HasExited) {
        Stop-Process -Id $standaloneUi.Id -Force -ErrorAction SilentlyContinue
        [void]$standaloneUi.WaitForExit(3000)
      }
    }
  }

  $prevTemp = $env:TEMP
  $prevTmp = $env:TMP
  $prevState = $env:LIGHTHOP_STATE_DIR
  $env:TEMP = $tmpDir
  $env:TMP = $tmpDir
  $env:LIGHTHOP_STATE_DIR = $stateDir
  try {
    $launcherExe = Join-Path $appDir 'Lighthop.exe'
    $launcher = Start-Process -FilePath $launcherExe -WorkingDirectory $appDir -PassThru
  } finally {
    $env:TEMP = $prevTemp
    $env:TMP = $prevTmp
    $env:LIGHTHOP_STATE_DIR = $prevState
  }

  $endpointFile = $null
  $deadline = (Get-Date).AddSeconds(15)
  while ((Get-Date) -lt $deadline) {
    if ($launcher.HasExited) {
      throw "Lighthop.exe exited early with code $($launcher.ExitCode)"
    }
    $found = Get-ChildItem -Path $tmpDir -Directory -Filter 'lighthop-*' -ErrorAction SilentlyContinue |
      ForEach-Object { Join-Path $_.FullName 'endpoint.json' } |
      Where-Object { (Test-Path $_) -and (Get-Item $_).Length -gt 0 } |
      Select-Object -First 1
    if ($found) {
      $endpointFile = $found
      break
    }
    Start-Sleep -Milliseconds 100
  }
  if (-not $endpointFile) {
    throw "Timed out waiting for private IPC endpoint.json under $tmpDir"
  }

  $rawVersion = if ($env:APP_VERSION) { $env:APP_VERSION } elseif ($env:RELEASE_TAG) { $env:RELEASE_TAG } else { '0.1.0' }
  $expectedCoreVersion = if ($rawVersion.StartsWith('v')) { $rawVersion.Substring(1) } else { $rawVersion }
  if ($expectedCoreVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$') {
    throw "Invalid expected core version: $expectedCoreVersion"
  }

  $probeScript = @'
const fs = require('node:fs');
const http = require('node:http');
const crypto = require('node:crypto');
const ep = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const expectedVersion = process.argv[2];
const u = new URL(ep.url);
const key = crypto.randomBytes(16).toString('base64');
const req = http.request({
  hostname: '127.0.0.1',
  port: Number(u.port),
  path: u.pathname,
  method: 'GET',
  headers: {
    Host: `127.0.0.1:${u.port}`,
    Upgrade: 'websocket',
    Connection: 'Upgrade',
    'Sec-WebSocket-Key': key,
    'Sec-WebSocket-Version': '13',
    Authorization: `Bearer ${ep.token}`,
  },
});
req.on('upgrade', (_res, sock) => {
  const payload = Buffer.from(JSON.stringify({ v: 1, id: 1, method: 'engine.status', params: {} }));
  const mask = crypto.randomBytes(4);
  const hdr = Buffer.alloc(6);
  hdr[0] = 0x81;
  hdr[1] = 0x80 | payload.length;
  mask.copy(hdr, 2);
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
  sock.write(Buffer.concat([hdr, masked]));
  let rx = Buffer.alloc(0);
  sock.on('data', (chunk) => {
    rx = Buffer.concat([rx, chunk]);
    if (rx.length < 2) return;
    let len = rx[1] & 0x7f;
    let off = 2;
    if (len === 126) { if (rx.length < 4) return; len = rx.readUInt16BE(2); off = 4; }
    if (rx.length < off + len) return;
    const msg = JSON.parse(rx.subarray(off, off + len).toString('utf8'));
    if (!msg.result || msg.result.abiVersion !== 1 || msg.result.coreVersion !== expectedVersion || typeof msg.result.hostSupported !== 'boolean') {
      console.error('Unexpected engine.status:', msg);
      process.exit(1);
    }
    sock.destroy();
    process.exit(0);
  });
});
req.on('response', (res) => { console.error('HTTP', res.statusCode); process.exit(1); });
req.on('error', (err) => { console.error(err); process.exit(1); });
setTimeout(() => { console.error('IPC probe timed out'); process.exit(1); }, 5000);
req.end();
'@
  & node -e $probeScript $endpointFile $expectedCoreVersion
  if ($LASTEXITCODE -ne 0) {
    throw "IPC engine.status probe failed against $endpointFile"
  }

  Start-Sleep -Seconds 31
  $launcher.Refresh()
  if ($launcher.HasExited) {
    throw "Lighthop.exe exited before diagnostic timeout (exit code $($launcher.ExitCode))"
  }
  & node -e $probeScript $endpointFile $expectedCoreVersion
  if ($LASTEXITCODE -ne 0) {
    throw "Core IPC daemon did not survive past 30s diagnostic timeout"
  }

  $uiProcs = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($launcher.Id)" |
    Where-Object { $_.Name -ieq 'lighthop-ui.exe' }
  if (-not $uiProcs) {
    throw "lighthop-ui.exe child process was not running"
  }
  foreach ($up in $uiProcs) {
    $p = Get-Process -Id $up.ProcessId -ErrorAction SilentlyContinue
    if ($p) {
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
        [void]$p.CloseMainWindow()
        [void]$p.WaitForExit(3000)
      }
      if (-not $p.HasExited) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
      }
    }
  }

  if (-not $launcher.WaitForExit(10000)) {
    throw "Lighthop.exe did not exit after lighthop-ui.exe closed"
  }

  $leftovers = Get-ChildItem -Path $tmpDir -Filter 'lighthop-*' -ErrorAction SilentlyContinue
  if ($leftovers) {
    throw "Private IPC runtime directory survived exit: $($leftovers.FullName -join ', ')"
  }

  Write-Host 'Windows package: launched UI and core, survived the diagnostic timeout and cleaned up on exit'
} finally {
  if ($launcher -and -not $launcher.HasExited) {
    try { Stop-Process -Id $launcher.Id -Force -ErrorAction SilentlyContinue } catch {}
    try { [void]$launcher.WaitForExit(5000) } catch {}
  }
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($sandbox, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 300
  if (Test-Path $sandbox) {
    Remove-Item -Recurse -Force $sandbox -ErrorAction SilentlyContinue
  }
}
