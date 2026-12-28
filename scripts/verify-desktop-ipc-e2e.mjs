#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { createConnection, createServer } from 'node:net'
import { createSocket } from 'node:dgram'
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

function findOrBuildGoBinary(name, pkg) {
  const ext = process.platform === 'win32' ? '.exe' : ''
  const abs = resolve('build/bin', `${name}${ext}`)
  if (existsSync(abs)) return abs
  mkdirSync(resolve('build/bin'), { recursive: true })
  const res = spawnSync('go', ['build', '-o', abs, pkg], { stdio: 'inherit' })
  if (res.status !== 0 || !existsSync(abs)) {
    throw new Error(`Failed to build ${name} from ${pkg}`)
  }
  return abs
}

function getFreeTcpPort() {
  return new Promise((res, rej) => {
    const s = createServer()
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      s.close(() => res(port))
    })
    s.on('error', rej)
  })
}

function getFreeUdpPort() {
  return new Promise((res, rej) => {
    const s = createSocket('udp4')
    s.bind(0, '127.0.0.1', () => {
      const port = s.address().port
      s.close(() => res(port))
    })
    s.on('error', rej)
  })
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms))
}

async function waitForHealth(url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url)
      if (r.status === 200) return
    } catch {
      // retry
    }
    await sleep(40)
  }
  throw new Error(`Timed out waiting for ${url}`)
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
        // retry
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
    sock.on('connect', () => sock.write(rawRequest))
    sock.on('data', (chunk) => {
      response += chunk.toString('utf8')
      if (response.includes('\r\n\r\n')) finish(resolvePromise, response)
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
      try { child.kill('SIGKILL') } catch { /* ignore */ }
      resolvePromise(-1)
    }, timeoutMs)
    child.once('exit', (code) => {
      clearTimeout(timer)
      resolvePromise(code ?? 0)
    })
  })
}

function createPermissionStubIpcServer(onRotateHostKey) {
  const token = randomBytes(32).toString('hex')
  const state = {
    hostSupported: true,
    screenCaptureOk: false,
    accessibilityOk: false,
    screenCaptureRestartRequired: true,
    loggedIn: false,
    canHost: false,
    openedTargets: [],
    setHostCalls: [],
  }
  const sockets = new Set()

  const sendTextFrame = (sock, text) => {
    const payload = Buffer.from(text, 'utf8')
    let hdr
    if (payload.length <= 125) {
      hdr = Buffer.from([0x81, payload.length])
    } else {
      hdr = Buffer.alloc(4)
      hdr[0] = 0x81
      hdr[1] = 126
      hdr.writeUInt16BE(payload.length, 2)
    }
    sock.write(Buffer.concat([hdr, payload]))
  }

  const server = createHttpServer((_req, res) => {
    res.writeHead(404)
    res.end()
  })

  server.on('upgrade', (req, sock) => {
    if (req.url !== '/ipc' || req.headers.authorization !== `Bearer ${token}` || !req.headers['sec-websocket-key']) {
      sock.write('HTTP/1.1 401 Unauthorized\r\n\r\n')
      sock.destroy()
      return
    }
    const accept = createHash('sha1')
      .update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64')
    sock.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    sockets.add(sock)
    let isAdmin = false
    let buf = Buffer.alloc(0)
    sock.on('close', () => sockets.delete(sock))
    sock.on('error', () => sockets.delete(sock))
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk])
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f
        const masked = (buf[1] & 0x80) !== 0
        let len = buf[1] & 0x7f
        let off = 2
        if (len === 126) {
          if (buf.length < 4) return
          len = buf.readUInt16BE(2)
          off = 4
        } else if (len === 127) {
          if (buf.length < 10) return
          len = Number(buf.readBigUInt64BE(2))
          off = 10
        }
        const need = off + (masked ? 4 : 0) + len
        if (buf.length < need) return
        const payload = Buffer.alloc(len)
        if (masked) {
          const mask = buf.subarray(off, off + 4)
          for (let i = 0; i < len; i++) payload[i] = buf[off + 4 + i] ^ mask[i & 3]
        } else {
          buf.copy(payload, 0, off, off + len)
        }
        buf = buf.subarray(need)
        if (opcode === 0x8) {
          sock.end()
          return
        }
        if (opcode !== 0x1) continue
        const msg = JSON.parse(payload.toString('utf8'))
        const reply = (result) => sendTextFrame(sock, JSON.stringify({ v: 1, id: msg.id, result }))
        const perms = () => ({
          hostSupported: state.hostSupported,
          canShareDesktop: state.hostSupported && state.screenCaptureOk && state.accessibilityOk,
          screenCaptureOk: state.screenCaptureOk,
          accessibilityOk: state.accessibilityOk,
          screenCaptureRestartRequired: state.screenCaptureRestartRequired,
        })
        if (msg.method === 'test.set_state') {
          isAdmin = true
          const p = msg.params ?? {}
          if (p.resetLogs) {
            state.openedTargets = []
            state.setHostCalls = []
          }
          for (const k of ['hostSupported', 'screenCaptureOk', 'accessibilityOk', 'screenCaptureRestartRequired', 'loggedIn', 'canHost']) {
            if (k in p) state[k] = Boolean(p[k])
          }
          if (p.dropAppConnections) {
            for (const s of [...sockets]) {
              if (s !== sock) s.destroy()
            }
          }
          reply({ ok: true, openedTargets: state.openedTargets, setHostCalls: state.setHostCalls, canHost: state.canHost })
        } else if (msg.method === 'test.rotate_host_key') {
          isAdmin = true
          Promise.resolve()
            .then(() => onRotateHostKey(String(msg.params?.deviceId ?? '')))
            .then(() => reply({ ok: true }))
            .catch((err) => sendTextFrame(sock, JSON.stringify({ v: 1, id: msg.id, error: { code: -1, message: String(err) } })))
        } else if (msg.method === 'engine.status') {
          reply({ abiVersion: 1, coreVersion: '0.1.0', activeSessions: 0, ...perms() })
        } else if (msg.method === 'permissions.status') {
          reply(perms())
        } else if (msg.method === 'permissions.open_settings') {
          state.openedTargets.push(String(msg.params?.target ?? ''))
          reply({ opened: true })
        } else if (msg.method === 'auth.status') {
          reply({
            configured: true,
            loggedIn: state.loggedIn,
            insecureHttp: false,
            serverUrl: 'https://lighthop.local',
            userId: 'u1',
            username: state.loggedIn ? 'alice' : '',
            deviceId: 'dev-mac',
            deviceName: 'MacBook Pro',
            canHost: state.canHost,
            relayPolicy: 'public_fallback',
          })
        } else if (msg.method === 'devices.list') {
          reply({
            localDeviceId: 'dev-mac',
            devices: [{
              id: 'dev-mac',
              name: 'MacBook Pro',
              platform: 'macos',
              canHost: state.canHost,
              identityPubkeyHex: 'aa'.repeat(32),
              online: true,
              busy: false,
              isSelf: true,
              lastSeenAtMs: 1,
            }],
          })
        } else if (msg.method === 'devices.set_host_enabled') {
          const enabled = Boolean(msg.params?.enabled)
          state.setHostCalls.push(enabled)
          state.canHost = enabled
          reply({ enabled })
        } else {
          reply({})
        }
        void isAdmin
      }
    })
  })

  return {
    async start() {
      await new Promise((res) => server.listen(0, '127.0.0.1', res))
      const port = server.address().port
      return JSON.stringify({ url: `ws://127.0.0.1:${port}/ipc`, token, port })
    },
    close() {
      for (const s of sockets) {
        try { s.destroy() } catch { /* ignore */ }
      }
      try { server.close() } catch { /* ignore */ }
    },
  }
}

async function main() {
  const { daemon: explicitDaemon } = parseArgs(process.argv.slice(2))
  const daemonPath = findDaemonBinary(explicitDaemon)
  const serverBin = findOrBuildGoBinary('lighthop-server', './cmd/lighthop-server')
  const relayBin = findOrBuildGoBinary('lighthop-relay', './cmd/lighthop-relay')
  const tempDir = mkdtempSync(join(tmpdir(), 'lighthop-ipc-e2e-'))
  const children = []
  const daemonLogs = []
  const rotateCtx = { serverPort: 0, hostStateDir: '', hostRotatedStateDir: '' }
  const deviceIdentitySeal = 'a8fc52aba50ff0ecd2abbc867931aed1c2fbf488d3ed69e618f11218aee3a05e.seal'
  const permStub = createPermissionStubIpcServer(async (deviceId) => {
    const loginRes = await fetch(`http://127.0.0.1:${rotateCtx.serverPort}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'desktop-alice', password: 'StrongPass!123' }),
    })
    if (!loginRes.ok) throw new Error(`login failed: ${loginRes.status}`)
    const { access_token: token } = await loginRes.json()
    const delRes = await fetch(`http://127.0.0.1:${rotateCtx.serverPort}/api/v1/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` },
    })
    if (!delRes.ok) throw new Error(`revoke failed: ${delRes.status}`)
    rmSync(rotateCtx.hostRotatedStateDir, { recursive: true, force: true })
    cpSync(rotateCtx.hostStateDir, rotateCtx.hostRotatedStateDir, { recursive: true })
    if (process.platform !== 'win32') chmodSync(rotateCtx.hostRotatedStateDir, 0o700)
    rmSync(join(rotateCtx.hostRotatedStateDir, deviceIdentitySeal), { force: true })
  })

  const spawnDaemon = (name, endpointFile, stateDir) => {
    const child = spawn(daemonPath, ['--endpoint-file', endpointFile, '--max-lifetime-ms', '90000'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, LIGHTHOP_STATE_DIR: stateDir, LIGHTHOP_DISABLE_OS_KEYCHAIN: '1' },
    })
    let buf = ''
    child.stdout.on('data', (c) => { buf += c.toString('utf8') })
    child.stderr.on('data', (c) => { buf += c.toString('utf8') })
    children.push(child)
    daemonLogs.push({ name, getText: () => buf })
    return child
  }

  try {
    const serverPort = await getFreeTcpPort()
    const relayHttpPort = await getFreeTcpPort()
    const relayUdpPort = await getFreeUdpPort()
    rotateCtx.serverPort = serverPort
    const serverCfg = join(tempDir, 'server.json')
    const relayCfg = join(tempDir, 'relay.json')
    writeFileSync(serverCfg, JSON.stringify({
      listen_addr: `127.0.0.1:${serverPort}`,
      database: { driver: 'sqlite', path: join(tempDir, 'server.db') },
      auth: { allow_registration: true },
      admin: { runtime_dir: join(tempDir, 'admin-run') },
      relays: [{
        id: 'r1',
        name: 'Relay 1',
        udp_addr: `127.0.0.1:${relayUdpPort}`,
        wss_url: `ws://127.0.0.1:${relayHttpPort}/relay/v1/ws`,
        mode: 'public',
        enabled: true,
      }],
    }))
    writeFileSync(relayCfg, JSON.stringify({
      listen_addr: `127.0.0.1:${relayHttpPort}`,
      udp_listen_addr: `127.0.0.1:${relayUdpPort}`,
      relay_id: 'r1',
      public_mode: true,
      private_mode: false,
    }))

    const srv = spawn(serverBin, ['serve', '--config', serverCfg], { stdio: 'ignore' })
    const rly = spawn(relayBin, ['serve', '--config', relayCfg], { stdio: 'ignore' })
    children.push(srv, rly)
    await waitForHealth(`http://127.0.0.1:${serverPort}/healthz`)
    await waitForHealth(`http://127.0.0.1:${relayHttpPort}/healthz`)

    const ctrlEpFile = join(tempDir, 'ctrl.json')
    const hostEpFile = join(tempDir, 'host.json')
    const busyEpFile = join(tempDir, 'busy.json')
    const ctrlStateDir = join(tempDir, 'ctrl-state')
    const hostStateDir = join(tempDir, 'host-state')
    const hostRotatedStateDir = join(tempDir, 'host-state-rotated')
    const busyStateDir = join(tempDir, 'busy-state')
    rotateCtx.hostStateDir = hostStateDir
    rotateCtx.hostRotatedStateDir = hostRotatedStateDir

    spawnDaemon('ctrl', ctrlEpFile, ctrlStateDir)
    spawnDaemon('host', hostEpFile, hostStateDir)
    spawnDaemon('busy', busyEpFile, busyStateDir)

    const ctrlEp = await waitForEndpointFile(ctrlEpFile)
    const hostEp = await waitForEndpointFile(hostEpFile)
    const busyEp = await waitForEndpointFile(busyEpFile)
    if (process.platform !== 'win32') {
      const mode = statSync(ctrlEpFile).mode & 0o777
      if (mode !== 0o600) {
        throw new Error(`Expected endpoint file mode 0600, got 0${mode.toString(8)}`)
      }
      console.log('verify-desktop-ipc-e2e: verified endpoint file permissions 0600')
    }

    await runNegativeProbes(ctrlEp.parsed.port, ctrlEp.parsed.token)

    const permStubEndpointRaw = await permStub.start()
    const appDir = resolve('app')
    const nshTmpDir = join(appDir, '.nsh')
    mkdirSync(nshTmpDir, { recursive: true })
    const e2eRunner = join(nshTmpDir, 'desktop-ipc.e2e.test.tsx')
    const cfgLiteral = JSON.stringify({
      serverUrl: `http://127.0.0.1:${serverPort}`,
      ctrlEndpointRaw: ctrlEp.raw,
      hostEndpointRaw: hostEp.raw,
      busyEndpointRaw: busyEp.raw,
      permStubEndpointRaw,
      ctrlStateDir,
      hostStateDir,
      hostRotatedStateDir,
      busyStateDir,
    })
    writeFileSync(
      e2eRunner,
      `import { registerDualDaemonE2eTest } from "../e2e/desktop-ipc.live";\nregisterDualDaemonE2eTest(${cfgLiteral});\n`,
      'utf8',
    )
    try {
      const nshBin = process.platform === 'win32' ? 'nsh.exe' : 'nsh'
      const nshResult = await new Promise((resolveRun, rejectRun) => {
        const proc = spawn(nshBin, ['test', '.nsh/desktop-ipc.e2e.test.tsx'], {
          cwd: appDir,
          env: { ...process.env, LH_ENDPOINT: ctrlEp.raw },
          stdio: 'inherit',
        })
        const timer = setTimeout(() => {
          try { proc.kill('SIGKILL') } catch { /* ignore */ }
          rejectRun(new Error(`NSH live E2E tests timed out after 60000ms`))
        }, 60000)
        proc.on('error', (err) => {
          clearTimeout(timer)
          rejectRun(new Error(`Failed to execute ${nshBin}: ${err.message}`))
        })
        proc.on('close', (status, signal) => {
          clearTimeout(timer)
          resolveRun({ status, signal })
        })
      })
      if (nshResult.signal) throw new Error(`NSH live E2E tests terminated by signal ${nshResult.signal}`)
      if (nshResult.status !== 0) throw new Error(`NSH live E2E tests failed with exit code ${nshResult.status}`)
    } finally {
      rmSync(e2eRunner, { force: true })
    }

    for (const log of daemonLogs) {
      const txt = log.getText()
      if (txt.includes('StrongPass!123')) {
        throw new Error(`Secret leak detected: password appeared in ${log.name} daemon log`)
      }
      if (txt.includes(ctrlEp.parsed.token) || txt.includes(hostEp.parsed.token)) {
        throw new Error(`Secret leak detected: bearer token appeared in ${log.name} daemon log`)
      }
    }
    console.log('verify-desktop-ipc-e2e: live C++ Core <-> pure TSX NSH E2E + secret log audit passed')
  } finally {
    permStub.close()
    for (const child of children.reverse()) {
      try { child.stdin?.end() } catch { /* ignore */ }
      try { child.kill('SIGTERM') } catch { /* ignore */ }
      await waitForExit(child, 3000)
    }
    rmSync(tempDir, { recursive: true, force: true })
  }
}

main().catch((err) => {
  console.error(`verify-desktop-ipc-e2e: ${err instanceof Error ? err.message : String(err)}`)
  process.exitCode = 1
})
