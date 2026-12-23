#!/usr/bin/env node
/**
 * verify-desktop-ipc-e2e: orchestrate real cross-process verification between
 * the compiled C++ lighthop_ipc_daemon and the pure TSX NSH desktop control plane.
 *
 * Zero dependencies; Node.js >= 20.
 */

import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

function parseArgs(argv) {
  let daemon = null
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--daemon') {
      daemon = argv[++i]
      if (!daemon) throw new Error('--daemon requires a path')
    } else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node scripts/verify-desktop-ipc-e2e.mjs [--daemon <path>]')
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return { daemon }
}

function findDaemonBinary(explicitPath) {
  if (explicitPath) {
    const abs = resolve(explicitPath)
    if (!existsSync(abs)) throw new Error(`Daemon binary not found: ${abs}`)
    return abs
  }
  const candidates = [
    'build/core/lighthop_ipc_daemon',
    'build/core/Release/lighthop_ipc_daemon.exe',
    'build/core/Debug/lighthop_ipc_daemon.exe',
    'build/core/lighthop_ipc_daemon.exe',
  ]
  for (const rel of candidates) {
    const abs = resolve(rel)
    if (existsSync(abs)) return abs
  }
  throw new Error(`Could not locate lighthop_ipc_daemon in: ${candidates.join(', ')}`)
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms))
}

async function waitForEndpointFile(filePath, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(filePath)) {
      try {
        const raw = readFileSync(filePath, 'utf8')
        const parsed = JSON.parse(raw)
        if (parsed && typeof parsed.url === 'string' && typeof parsed.token === 'string' && typeof parsed.port === 'number') {
          return { raw: raw.trim(), parsed }
        }
      } catch {
        // Wait for atomic rename to complete.
      }
    }
    await sleep(25)
  }
  throw new Error(`Timed out waiting for IPC endpoint file: ${filePath}`)
}

function sendRawHttpProbe(port, rawRequest) {
  return new Promise((resolvePromise, rejectPromise) => {
    const sock = createConnection({ host: '127.0.0.1', port })
    let response = ''
    let settled = false
    const finish = (fn, value) => {
      if (settled) return
      settled = true
      sock.destroy()
      fn(value)
    }
    sock.setTimeout(3000, () => finish(rejectPromise, new Error('HTTP probe timed out')))
    sock.on('error', (err) => finish(rejectPromise, err))
    sock.on('connect', () => {
      sock.write(rawRequest)
    })
    sock.on('data', (chunk) => {
      response += chunk.toString('utf8')
      if (response.includes('\r\n\r\n')) {
        finish(resolvePromise, response)
      }
    })
    sock.on('end', () => finish(resolvePromise, response))
  })
}

async function runNegativeProbes(port, token) {
  const wsHeaders = [
    'Upgrade: websocket',
    'Connection: Upgrade',
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
    'Sec-WebSocket-Version: 13',
  ].join('\r\n')

  const probes = [
    {
      name: 'missing Authorization header',
      request: `GET /ipc HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${wsHeaders}\r\n\r\n`,
      expected: /^HTTP\/1\.1 401\b/,
    },
    {
      name: 'wrong Bearer token',
      request: `GET /ipc HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${wsHeaders}\r\nAuthorization: Bearer ${'0'.repeat(64)}\r\n\r\n`,
      expected: /^HTTP\/1\.1 401\b/,
    },
    {
      name: 'valid token with forbidden Origin header',
      request: `GET /ipc HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${wsHeaders}\r\nOrigin: http://evil.example\r\nAuthorization: Bearer ${token}\r\n\r\n`,
      expected: /^HTTP\/1\.1 (401|403)\b/,
    },
    {
      name: 'valid token with forged Host localhost',
      request: `GET /ipc HTTP/1.1\r\nHost: localhost:${port}\r\n${wsHeaders}\r\nAuthorization: Bearer ${token}\r\n\r\n`,
      expected: /^HTTP\/1\.1 (400|403)\b/,
    },
  ]

  for (const probe of probes) {
    const response = await sendRawHttpProbe(port, probe.request)
    const statusLine = response.split('\r\n')[0] ?? ''
    if (!probe.expected.test(statusLine)) {
      throw new Error(`Negative probe "${probe.name}" failed: got "${statusLine}"`)
    }
    console.log(`verify-desktop-ipc-e2e: negative probe passed (${probe.name} -> ${statusLine})`)
  }
}

async function waitForExit(child, timeoutMs = 5000) {
  if (child.exitCode !== null) return child.exitCode
  return new Promise((resolvePromise) => {
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL')
      } catch {
        // Ignore already-exited child.
      }
      resolvePromise(-1)
    }, timeoutMs)
    child.once('exit', (code) => {
      clearTimeout(timer)
      resolvePromise(code ?? 0)
    })
  })
}

async function main() {
  const { daemon: explicitDaemon } = parseArgs(process.argv.slice(2))
  const daemonPath = findDaemonBinary(explicitDaemon)
  const tempDir = mkdtempSync(join(tmpdir(), 'lighthop-ipc-e2e-'))
  const endpointFile = join(tempDir, 'endpoint.json')
  let daemon = null

  try {
    daemon = spawn(daemonPath, ['--endpoint-file', endpointFile, '--max-lifetime-ms', '30000'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    })

    let daemonStderr = ''
    daemon.stderr.on('data', (chunk) => {
      daemonStderr += chunk.toString('utf8')
    })

    const { raw, parsed } = await waitForEndpointFile(endpointFile)
    if (process.platform !== 'win32') {
      const mode = statSync(endpointFile).mode & 0o777
      if (mode !== 0o600) {
        throw new Error(`Expected endpoint file mode 0600, got 0${mode.toString(8)}`)
      }
      console.log('verify-desktop-ipc-e2e: verified endpoint file permissions 0600')
    }

    await runNegativeProbes(parsed.port, parsed.token)

    const appDir = resolve('app')
    const nshTmpDir = join(appDir, '.nsh')
    mkdirSync(nshTmpDir, { recursive: true })
    const e2eRunner = join(nshTmpDir, 'desktop-ipc.e2e.test.tsx')
    writeFileSync(e2eRunner, 'import "../e2e/desktop-ipc.live";\n', 'utf8')
    try {
      const nshBin = process.platform === 'win32' ? 'nsh.exe' : 'nsh'
      const nshResult = spawnSync(nshBin, ['test', '.nsh/desktop-ipc.e2e.test.tsx'], {
        cwd: appDir,
        env: { ...process.env, LH_ENDPOINT: raw },
        stdio: 'inherit',
        timeout: 30000,
      })
      if (nshResult.error) {
        throw new Error(`Failed to execute ${nshBin}: ${nshResult.error.message}\n${daemonStderr}`)
      }
      if (nshResult.signal) {
        throw new Error(`NSH live E2E tests terminated by signal ${nshResult.signal}\n${daemonStderr}`)
      }
      if (nshResult.status !== 0) {
        throw new Error(`NSH live E2E tests failed with exit code ${nshResult.status}\n${daemonStderr}`)
      }
    } finally {
      rmSync(e2eRunner, { force: true })
    }

    console.log('verify-desktop-ipc-e2e: live C++ Core <-> pure TSX NSH E2E passed')
  } finally {
    if (daemon) {
      try {
        daemon.stdin.end()
      } catch {
        // Ignore broken pipe.
      }
      const exitCode = await waitForExit(daemon, 5000)
      if (exitCode !== 0 && process.exitCode === undefined) {
        console.error(`verify-desktop-ipc-e2e: daemon exited with code ${exitCode}`)
        process.exitCode = 1
      }
    }
    rmSync(tempDir, { recursive: true, force: true })
  }
}

main().catch((err) => {
  console.error(`verify-desktop-ipc-e2e: ${err instanceof Error ? err.message : String(err)}`)
  process.exitCode = 1
})
