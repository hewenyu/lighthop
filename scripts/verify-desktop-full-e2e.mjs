#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { createServer } from 'node:net'
import { networkInterfaces, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { checkConnectionTimeouts, checkViewerClosed, startDesktopCheck } from './linux-desktop-check.mjs'

function parseArgs(argv) {
  let selfTestCanary = false
  let requirePostgres = false
  let longPrivateRelay = false
  for (const arg of argv) {
    if (arg === '--self-test-canary') selfTestCanary = true
    else if (arg === '--require-postgres') requirePostgres = true
    else if (arg === '--long-private-relay') longPrivateRelay = true
    else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node scripts/verify-desktop-full-e2e.mjs [--self-test-canary] [--require-postgres] [--long-private-relay]')
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return { selfTestCanary, requirePostgres, longPrivateRelay }
}

function assertNoPlaintextCanary(capturedBuffers, canary) {
  const needle = Buffer.from(canary, 'utf8')
  for (const buf of capturedBuffers) {
    if (buf.includes(needle)) {
      throw new Error(`Canary plaintext leak detected in captured relay traffic: ${canary}`)
    }
  }
}

function findBinary(candidates, label) {
  for (const rel of candidates) {
    const abs = resolve(rel)
    if (existsSync(abs)) return abs
  }
  throw new Error(`Could not locate ${label} in: ${candidates.join(', ')}`)
}

function findOrBuildGoBinary(name, pkg) {
  const ext = process.platform === 'win32' ? '.exe' : ''
  const abs = resolve('build/bin', `${name}${ext}`)
  if (existsSync(abs)) return abs
  mkdirSync(resolve('build/bin'), { recursive: true })
  const res = spawnSync('go', ['build', '-o', abs, pkg], { stdio: 'inherit' })
  if (res.status !== 0 || !existsSync(abs)) {
    throw new Error(`Failed to build ${name}`)
  }
  return abs
}

function getFreeTcpPort() {
  return new Promise((res, rej) => {
    const s = createServer()
    s.listen(0, '127.0.0.1', () => {
      const a = s.address()
      const p = typeof a === 'object' && a ? a.port : 0
      s.close(() => res(p))
    })
    s.on('error', rej)
  })
}

function getFreeUdpPort() {
  return new Promise((res, rej) => {
    const s = createSocket('udp4')
    s.bind(0, '127.0.0.1', () => {
      const p = s.address().port
      s.close(() => res(p))
    })
    s.on('error', rej)
  })
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms))
}

async function waitForHealth(url, proc = null, label = url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (proc && proc.exitCode !== null) {
      const detail = typeof proc.__stderrText === 'function' ? proc.__stderrText().trim() : ''
      throw new Error(`${label} exited early with code ${proc.exitCode}${detail ? `: ${detail}` : ''}`)
    }
    try {
      const r = await fetch(url)
      if (r.status === 200) return await r.json()
    } catch {
      // retry
    }
    await sleep(40)
  }
  const detail = proc && typeof proc.__stderrText === 'function' ? proc.__stderrText().trim() : ''
  throw new Error(`Timed out waiting for ${url}${detail ? ` (${label} stderr: ${detail})` : ''}`)
}

async function waitForEndpointFile(filePath, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(filePath)) {
      try {
        const raw = readFileSync(filePath, 'utf8')
        const parsed = JSON.parse(raw)
        if (parsed && typeof parsed.url === 'string' && typeof parsed.token === 'string') {
          return { raw: raw.trim(), parsed }
        }
      } catch {
        // retry
      }
    }
    await sleep(25)
  }
  throw new Error(`Timed out waiting for ${filePath}`)
}

async function waitForExit(child, timeoutMs = 5000) {
  if (!child || child.exitCode !== null) return
  await new Promise((res) => {
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL') } catch { /* ignore */ }
      res()
    }, timeoutMs)
    child.once('exit', () => {
      clearTimeout(timer)
      res()
    })
  })
}

function attachStderrCapture(proc) {
  let buf = ''
  if (proc.stderr) {
    proc.stderr.on('data', (chunk) => {
      if (buf.length < 16384) buf += chunk.toString('utf8')
    })
  }
  proc.__stderrText = () => buf
  return proc
}

function createUdpRelayProxy(targetPort) {
  const sock = createSocket('udp4')
  const unreachableMapping = createSocket('udp4')
  const mappedClients = new Set()
  const captured = []
  let drop = false
  const clients = new Map()
  const clientPorts = new Set()
  return {
    captured,
    clientPorts,
    mappedClients,
    setDrop(v) { drop = v },
    async start() {
      const local = Object.values(networkInterfaces()).flat().find(addr => addr.family === 'IPv4' && !addr.internal)
      unreachableMapping.bind(0, local?.address ?? '127.0.0.1')
      await once(unreachableMapping, 'listening')
      const mappedIp = Buffer.from((local?.address ?? '192.0.2.1').split('.').map(Number))
      await new Promise((res) => sock.bind(0, '127.0.0.1', res))
      sock.on('message', (msg, rinfo) => {
        clientPorts.add(rinfo.port)
        if (drop) return
        captured.push(Buffer.from(msg))
        const key = `${rinfo.address}:${rinfo.port}`
        let upstream = clients.get(key)
        if (!upstream) {
          upstream = createSocket('udp4')
          upstream.on('message', (reply) => {
            if (drop) return
            if (reply.length === 32 && reply.readUInt16BE(0) === 0x0101 && reply.readUInt32BE(4) === 0x2112a442
                && reply.readUInt16BE(20) === 0x0020 && reply[25] === 1) {
              reply.writeUInt16BE(unreachableMapping.address().port ^ reply.readUInt16BE(4), 26)
              for (let i = 0; i < 4; i++) reply[28 + i] = mappedIp[i] ^ reply[4 + i]
              mappedClients.add(key)
            }
            captured.push(Buffer.from(reply))
            sock.send(reply, rinfo.port, rinfo.address)
          })
          upstream.bind(0, '127.0.0.1')
          clients.set(key, upstream)
        }
        upstream.send(msg, targetPort, '127.0.0.1')
      })
      return sock.address().port
    },
    close() {
      for (const u of clients.values()) {
        try { u.close() } catch { /* ignore */ }
      }
      clients.clear()
      try { unreachableMapping.close() } catch { /* ignore */ }
      try { sock.close() } catch { /* ignore */ }
    },
  }
}

function encodeWsTextFrame(text) {
  const payload = Buffer.from(text, 'utf8')
  const mask = randomBytes(4)
  let header
  if (payload.length <= 125) {
    header = Buffer.alloc(6)
    header[0] = 0x81
    header[1] = 0x80 | payload.length
    mask.copy(header, 2)
  } else if (payload.length <= 65535) {
    header = Buffer.alloc(8)
    header[0] = 0x81
    header[1] = 0x80 | 126
    header.writeUInt16BE(payload.length, 2)
    mask.copy(header, 4)
  } else {
    header = Buffer.alloc(14)
    header[0] = 0x81
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(payload.length), 2)
    mask.copy(header, 10)
  }
  const masked = Buffer.alloc(payload.length)
  for (let i = 0; i < payload.length; i++) {
    masked[i] = payload[i] ^ mask[i & 3]
  }
  return Buffer.concat([header, masked])
}

function createRpcClient(endpoint) {
  let socket = null
  let rx = Buffer.alloc(0)
  let nextId = 1
  const pending = new Map()
  const events = []

  const handleText = (text) => {
    let msg
    try { msg = JSON.parse(text) } catch { return }
    if (typeof msg.id === 'number') {
      const entry = pending.get(msg.id)
      if (!entry) return
      pending.delete(msg.id)
      clearTimeout(entry.timer)
      if (msg.error) entry.reject(new Error(`RPC ${msg.error.code}: ${msg.error.message}`))
      else entry.resolve(msg.result)
    } else if (msg.v === 1 && typeof msg.event === 'string') {
      events.push(msg)
    }
  }

  const drainFrames = () => {
    while (rx.length >= 2) {
      const b0 = rx[0]
      const b1 = rx[1]
      const op = b0 & 0x0f
      const masked = (b1 & 0x80) !== 0
      let len = b1 & 0x7f
      let off = 2
      if (len === 126) {
        if (rx.length < 4) return
        len = rx.readUInt16BE(2)
        off = 4
      } else if (len === 127) {
        if (rx.length < 10) return
        len = Number(rx.readBigUInt64BE(2))
        off = 10
      }
      if (masked) off += 4
      if (rx.length < off + len) return
      const payload = Buffer.from(rx.subarray(off, off + len))
      if (masked) {
        const m = rx.subarray(off - 4, off)
        for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3]
      }
      rx = rx.subarray(off + len)
      if (op === 0x1) {
        handleText(payload.toString('utf8'))
      } else if (op === 0x9 && socket && !socket.destroyed) {
        const mask = randomBytes(4)
        const hdr = Buffer.alloc(6)
        hdr[0] = 0x8a
        hdr[1] = 0x80 | payload.length
        mask.copy(hdr, 2)
        const out = Buffer.from(payload)
        for (let i = 0; i < out.length; i++) out[i] ^= mask[i & 3]
        socket.write(Buffer.concat([hdr, out]))
      } else if (op === 0x8) {
        try { socket?.destroy() } catch { /* ignore */ }
        return
      }
    }
  }

  return {
    events,
    async connect() {
      const u = new URL(endpoint.url)
      const port = Number(u.port || 80)
      await new Promise((res, rej) => {
        const key = randomBytes(16).toString('base64')
        const req = httpRequest({
          hostname: '127.0.0.1',
          port,
          path: u.pathname,
          method: 'GET',
          headers: {
            Host: `127.0.0.1:${port}`,
            Upgrade: 'websocket',
            Connection: 'Upgrade',
            'Sec-WebSocket-Key': key,
            'Sec-WebSocket-Version': '13',
            Authorization: `Bearer ${endpoint.token}`,
          },
        })
        req.on('upgrade', (_resp, sock, head) => {
          socket = sock
          socket.setNoDelay(true)
          if (head && head.length > 0) {
            rx = Buffer.concat([rx, head])
            drainFrames()
          }
          socket.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk])
            drainFrames()
          })
          res()
        })
        req.on('response', (resp) => {
          rej(new Error(`WS upgrade rejected: HTTP ${resp.statusCode}`))
          resp.resume()
        })
        req.on('error', (err) => rej(err))
        req.end()
      })
    },
    request(method, params = {}, timeoutMs = 10000) {
      const id = nextId++
      return new Promise((res, rej) => {
        const timer = setTimeout(() => {
          pending.delete(id)
          rej(new Error(`RPC timeout: ${method}`))
        }, timeoutMs)
        pending.set(id, { resolve: res, reject: rej, timer })
        socket.write(encodeWsTextFrame(JSON.stringify({ v: 1, id, method, params })))
      })
    },
    async waitForEvent(pred, timeoutMs = 5000, label = 'event') {
      const deadline = Date.now() + timeoutMs
      while (Date.now() < deadline) {
        const found = events.find(pred)
        if (found) return found
        await sleep(25)
      }
      throw new Error(`Timed out waiting for ${label}`)
    },
    close() {
      for (const entry of pending.values()) {
        clearTimeout(entry.timer)
        entry.reject(new Error('IPC closed'))
      }
      pending.clear()
      if (socket) {
        try { socket.destroy() } catch { /* ignore */ }
      }
    },
  }
}

async function checkStatusDuringLogin(client, endpoint) {
  const observer = createRpcClient(endpoint)
  const server = createHttpServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try {
    await observer.connect()
    await client.request('server.configure', { url: `http://127.0.0.1:${server.address().port}`, allowInsecureHttp: true })
    const arrived = once(server, 'request')
    const login = client.request('auth.login', { username: 'slow-login', password: 'test-only' }).catch(error => error)
    const [request, response] = await Promise.race([arrived, login.then(() => { throw new Error('Expected HTTP login request') })])
    request.resume()
    let policy
    try {
      const statuses = await Promise.all([observer, client].map(c => c.request('engine.status', {}, 2000)))
      if (statuses.some(s => s.abiVersion !== 1)) throw new Error('Invalid status while login pending')
      policy = observer.request('relays.get_policy').catch(error => error)
      await observer.request('engine.status', {}, 2000)
    } finally {
      response.writeHead(503, { 'Content-Length': 0, Connection: 'close' })
      response.end()
    }
    const error = await login
    if (!error.message?.startsWith('RPC -9:')) throw new Error('Login response routed incorrectly')
    if ((await policy).policy !== 'public_fallback') throw new Error('Response delivered to the wrong IPC connection')
  } finally {
    observer.close()
    server.close()
    server.closeAllConnections()
  }
}

function findPostgresBinaries() {
  const initdbName = process.platform === 'win32' ? 'initdb.exe' : 'initdb'
  const pgCtlName = process.platform === 'win32' ? 'pg_ctl.exe' : 'pg_ctl'

  const pathDirs = (process.env.PATH ?? '').split(process.platform === 'win32' ? ';' : ':').filter(Boolean)
  const extraDirs = []
  if (process.platform === 'linux') {
    for (const v of ['18', '17', '16', '15', '14']) extraDirs.push(`/usr/lib/postgresql/${v}/bin`)
  } else if (process.platform === 'darwin') {
    for (const v of ['18', '17', '16', '15', '14']) {
      extraDirs.push(`/opt/homebrew/opt/postgresql@${v}/bin`, `/usr/local/opt/postgresql@${v}/bin`)
    }
    extraDirs.push('/opt/homebrew/bin', '/usr/local/bin')
  } else if (process.platform === 'win32') {
    if (process.env.PGBIN) extraDirs.push(process.env.PGBIN)
    if (process.env.PGROOT) extraDirs.push(join(process.env.PGROOT, 'bin'))
    for (const v of ['18', '17', '16', '15', '14']) extraDirs.push(`C:\\Program Files\\PostgreSQL\\${v}\\bin`)
  }

  for (const dir of [...pathDirs, ...extraDirs]) {
    const initdbPath = join(dir, initdbName)
    const pgCtlPath = join(dir, pgCtlName)
    if (existsSync(initdbPath) && existsSync(pgCtlPath)) {
      return { initdbPath, pgCtlPath }
    }
  }
  return null
}

function runPgCtlToFile(pgCtlPath, tempDir, env, args) {
  const outPath = join(tempDir, `pgctl-${randomBytes(4).toString('hex')}.out`)
  const fd = spawnSync(process.execPath, ['-e', `
    const fs = require('node:fs');
    const cp = require('node:child_process');
    const out = fs.openSync(process.argv[1], 'w');
    const res = cp.spawnSync(process.argv[2], process.argv.slice(3), { stdio: ['ignore', out, out], env: process.env });
    fs.closeSync(out);
    process.exit(res.status ?? 1);
  `, outPath, pgCtlPath, ...args], { env, stdio: 'ignore' })
  const output = existsSync(outPath) ? readFileSync(outPath, 'utf8') : ''
  try { rmSync(outPath, { force: true }) } catch { /* ignore */ }
  return { status: fd.status ?? 1, output }
}

async function startTempPostgres(baseDir, pgBins) {
  const pgData = join(baseDir, 'pgdata')
  const pwFile = join(baseDir, 'pgpw')
  const logFile = join(baseDir, 'postgres.log')
  const password = randomBytes(16).toString('hex')
  writeFileSync(pwFile, `${password}\n`, { mode: 0o600 })

  const initRes = spawnSync(pgBins.initdbPath, [
    '-D', pgData,
    '-U', 'postgres',
    `--pwfile=${pwFile}`,
    '--auth=scram-sha-256',
    '--no-sync',
    '--encoding=UTF8',
    '--locale=C',
  ], { stdio: 'pipe' })
  try { rmSync(pwFile, { force: true }) } catch { /* ignore */ }
  if (initRes.status !== 0) {
    throw new Error(`initdb failed: ${initRes.stderr?.toString('utf8') ?? ''}`)
  }

  const confPath = join(pgData, 'postgresql.conf')
  const baseConf = readFileSync(confPath, 'utf8')
  const port = await getFreeTcpPort()
  const extraConf = [
    '',
    "listen_addresses = '127.0.0.1'",
    `port = ${port}`,
    "unix_socket_directories = ''",
    'fsync = off',
    'synchronous_commit = off',
    'full_page_writes = off',
    'max_connections = 50',
    '',
  ].join('\n')
  writeFileSync(confPath, baseConf + extraConf, { mode: 0o600 })

  const pgEnv = { ...process.env, PGHOST: '127.0.0.1', PGPORT: String(port) }
  const startRes = runPgCtlToFile(pgBins.pgCtlPath, baseDir, pgEnv, ['-D', pgData, '-l', logFile, '-w', 'start'])
  if (startRes.status !== 0) {
    runPgCtlToFile(pgBins.pgCtlPath, baseDir, pgEnv, ['-D', pgData, '-m', 'immediate', '-w', 'stop'])
    const logText = existsSync(logFile) ? readFileSync(logFile, 'utf8') : ''
    throw new Error(`pg_ctl start failed: ${startRes.output}\n${logText}`)
  }

  return {
    dsn: `postgres://postgres:${password}@127.0.0.1:${port}/postgres?sslmode=disable`,
    stop() {
      runPgCtlToFile(pgBins.pgCtlPath, baseDir, pgEnv, ['-D', pgData, '-m', 'immediate', '-w', 'stop'])
    },
  }
}

async function checkPrivateRelay(ctrl, host, targetDeviceId, relayProxy, health, path) {
  const direct = createSocket('udp4')
  const localAddresses = new Set(Object.values(networkInterfaces()).flat().map(entry => entry.address))
  let drop = false
  direct.on('message', (msg, { address, port }) => {
    if (drop || !localAddresses.has(address) || !relayProxy.clientPorts.has(port)) return
    for (const peer of relayProxy.clientPorts) {
      if (peer !== port) direct.send(msg, peer, '127.0.0.1')
    }
  })
  direct.bind(0)
  await once(direct, 'listening')
  const transfer = async (sender, receiver, text) => {
    await sender.request('session.send_clipboard', { text })
    await receiver.waitForEvent(e => e.event === 'clipboard.received' && e.text === text, 5000, text)
    if (path === 'UDP Relay') assertNoPlaintextCanary(relayProxy.captured, text)
  }
  try {
    await ctrl.request('relays.set_policy', { policy: 'private_relay' })
    const initial = await ctrl.request('devices.connect', { targetDeviceId, p2pOverridePort: direct.address().port })
    if (initial.path !== 'P2P 直连' || (await health()).active_sessions !== 1) {
      throw new Error(`Expected P2P with a prewarmed private relay, got ${initial.path}`)
    }
    console.log(`verify-desktop-full-e2e: [${path}] holding P2P for 125s past relay idle timeout and private ticket expiry`)
    await sleep(125000)
    await transfer(ctrl, host, 'P2P_AFTER_TICKET_EXPIRY')
    const idle = await health()
    if (idle.active_sessions !== 0 || idle.forwarded_business_bytes !== 0) {
      throw new Error('Private relay binding did not expire while P2P was active')
    }
    ctrl.events.length = host.events.length = 0
    drop = true
    const started = Date.now()
    const migrated = e => e.event === 'session.metrics' && e.active && e.path === path
    await Promise.all([ctrl, host].map(client => client.waitForEvent(migrated, 10000, `private ${path} migration`)))
    await transfer(ctrl, host, 'PRIVATE_RELAY_REQUEST')
    await transfer(host, ctrl, 'PRIVATE_RELAY_REPLY')
    const bound = await health()
    if (bound.active_sessions !== 1 || !(bound.forwarded_business_bytes > 0) || bound.dropped_bad_ticket_frames !== 0) {
      throw new Error('Expected a fresh private binding and encrypted traffic without rejected tickets')
    }
    console.log(`verify-desktop-full-e2e: private ${path} recovered bidirectional traffic in ${Date.now() - started}ms`)
    await ctrl.request('session.disconnect')
  } finally {
    direct.close()
  }
}

async function runDriverSuite(driver, pgBins, daemonPath, serverBin, relayBin, privatePath = '') {
  const privateRelay = Boolean(privatePath)
  const tempDir = mkdtempSync(join(tmpdir(), `lighthop-full-e2e-${driver}-`))
  const children = []
  let serverProc = null
  let relayProxy = null
  let ctrl = null
  let host = null
  let pg = null

  try {
    let databaseConfig
    if (driver === 'postgres') {
      pg = await startTempPostgres(tempDir, pgBins)
      databaseConfig = { driver: 'postgres', dsn: pg.dsn }
    } else {
      databaseConfig = { driver: 'sqlite', path: join(tempDir, 'server.db') }
    }

    const serverPort = await getFreeTcpPort()
    const relayHttpPort = await getFreeTcpPort()
    const relayUdpPort = await getFreeUdpPort()
    relayProxy = createUdpRelayProxy(relayUdpPort)
    if (privatePath === 'WSS Relay') relayProxy.setDrop(true)
    const relayProxyPort = await relayProxy.start()

    const writeServerCfg = (seedHex) => {
      const serverCfgPath = join(tempDir, 'server.json')
      writeFileSync(serverCfgPath, JSON.stringify({
        listen_addr: `127.0.0.1:${serverPort}`,
        database: databaseConfig,
        auth: { allow_registration: true },
        admin: { runtime_dir: join(tempDir, 'admin-run') },
        ticket_signing_seed_hex: seedHex,
        relays: [{
          id: 'r1',
          name: 'Relay 1',
          udp_addr: `127.0.0.1:${relayProxyPort}`,
          wss_url: `ws://127.0.0.1:${relayHttpPort}/relay/v1/ws`,
          mode: privateRelay ? 'private' : 'public',
          enabled: true,
        }],
      }))
      return serverCfgPath
    }

    const key = privateRelay ? generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) : null
    const serverCfgPath = writeServerCfg((key ? Buffer.from(key.d, 'base64url') : randomBytes(32)).toString('hex'))
    const relayCfgPath = join(tempDir, 'relay.json')
    writeFileSync(relayCfgPath, JSON.stringify({
      listen_addr: `127.0.0.1:${relayHttpPort}`,
      udp_listen_addr: `127.0.0.1:${relayUdpPort}`,
      relay_id: 'r1',
      public_mode: !privateRelay,
      private_mode: privateRelay,
      ticket_verify_pubkey_hex: key ? Buffer.from(key.x, 'base64url').toString('hex') : undefined,
      session_max_bps: 8000000,
    }))

    serverProc = attachStderrCapture(spawn(serverBin, ['serve', '--config', serverCfgPath], { stdio: ['ignore', 'ignore', 'pipe'] }))
    const relayProc = attachStderrCapture(spawn(relayBin, ['serve', '--config', relayCfgPath], { stdio: ['ignore', 'ignore', 'pipe'] }))
    children.push(relayProc)
    await waitForHealth(`http://127.0.0.1:${serverPort}/healthz`, serverProc, 'lighthop-server')
    await waitForHealth(`http://127.0.0.1:${relayHttpPort}/healthz`, relayProc, 'lighthop-relay')

    const ctrlEpFile = join(tempDir, 'ctrl.json')
    const hostEpFile = join(tempDir, 'host.json')
    const ctrlState = join(tempDir, 'ctrl-state')
    const hostState = join(tempDir, 'host-state')
    const desktop = !privateRelay && Boolean(process.env.LH_TEST_HOST_DISPLAY)
    const hostEnv = { ...process.env, LIGHTHOP_STATE_DIR: hostState, LIGHTHOP_DISABLE_OS_KEYCHAIN: '1' }
    if (desktop) {
      hostEnv.DISPLAY = process.env.LH_TEST_HOST_DISPLAY
      hostEnv.XAUTHORITY = process.env.LH_TEST_HOST_AUTHORITY
    }
    const verifyDesktop = desktop ? startDesktopCheck(hostEnv, children, tempDir) : null
    const lifetime = privateRelay ? '180000' : '90000'
    const ctrlProc = attachStderrCapture(spawn(daemonPath, ['--endpoint-file', ctrlEpFile, '--max-lifetime-ms', lifetime], {
      stdio: ['pipe', 'ignore', 'pipe'],
      env: { ...process.env, LIGHTHOP_STATE_DIR: ctrlState, LIGHTHOP_DISABLE_OS_KEYCHAIN: '1' },
    }))
    const hostProc = attachStderrCapture(spawn(daemonPath, ['--endpoint-file', hostEpFile, '--max-lifetime-ms', lifetime], {
      stdio: ['pipe', 'ignore', 'pipe'],
      env: hostEnv,
    }))
    children.push(ctrlProc, hostProc)
    const ctrlEp = await waitForEndpointFile(ctrlEpFile)
    const hostEp = await waitForEndpointFile(hostEpFile)

    ctrl = createRpcClient(ctrlEp.parsed)
    host = createRpcClient(hostEp.parsed)
    await ctrl.connect()
    await host.connect()
    if (!privateRelay) await checkStatusDuringLogin(ctrl, ctrlEp.parsed)

    const serverUrl = `http://127.0.0.1:${serverPort}`
    if (desktop) {
      for (const canHost of [undefined, null, 'false']) {
        const state = await host.request('server.configure', { url: serverUrl, allowInsecureHttp: true, desktop, canHost })
        if (state.canHost !== false) throw new Error('Desktop sharing requires an explicit boolean opt-in')
      }
    }
    await ctrl.request('server.configure', { url: serverUrl, allowInsecureHttp: true, stateDir: ctrlState, deviceName: 'Ctrl', canHost: false, desktop })
    await host.request('server.configure', { url: serverUrl, allowInsecureHttp: true, stateDir: hostState, deviceName: 'Host', canHost: true, desktop })
    const hostAuth = await host.request('auth.register', { username: 'e2e-user', password: 'StrongPassword!99' })
    await ctrl.request('auth.login', { username: 'e2e-user', password: 'StrongPassword!99' })
    if (privateRelay) {
      await checkPrivateRelay(ctrl, host, hostAuth.deviceId, relayProxy,
        () => waitForHealth(`http://127.0.0.1:${relayHttpPort}/healthz`, relayProc, 'lighthop-relay'), privatePath)
      return
    }
    const setSharing = async enabled => {
      await host.request('devices.set_host_enabled', { enabled })
      const list = await ctrl.request('devices.list')
      const entry = list.devices.find(d => d.id === hostAuth.deviceId)
      if (!entry?.online || entry.canHost !== enabled) throw new Error('Desktop sharing status did not update')
    }
    if (verifyDesktop) {
      await setSharing(false)
      await setSharing(true)
      await checkConnectionTimeouts(ctrl, ctrlProc, host, hostProc, hostAuth.deviceId)
    }

    const p2pMetrics = await ctrl.request('devices.connect', { targetDeviceId: hostAuth.deviceId, profile: 'office' })
    if (relayProxy.mappedClients.size !== 2) {
      throw new Error(`[${driver}] expected unreachable STUN mappings for both peers`)
    }
    if (p2pMetrics.path !== 'P2P 直连') {
      throw new Error(`[${driver}] expected P2P 直连, got ${p2pMetrics.path}`)
    }
    if (verifyDesktop) await verifyDesktop(ctrl, p2pMetrics.path)
    const canaryUdp = 'CANARY_CLIPBOARD_E2EE_9917'
    await ctrl.request('session.send_clipboard', { text: canaryUdp })
    await host.waitForEvent(e => e.event === 'clipboard.received' && e.text === canaryUdp, 5000, 'P2P clipboard')
    const rHealth1 = await waitForHealth(`http://127.0.0.1:${relayHttpPort}/healthz`, relayProc, 'lighthop-relay')
    if (rHealth1.forwarded_business_bytes !== 0) {
      throw new Error(`[${driver}] expected 0 forwarded_business_bytes on P2P, got ${rHealth1.forwarded_business_bytes}`)
    }
    await ctrl.request('session.disconnect')
    if (verifyDesktop) checkViewerClosed()

    await ctrl.request('relays.set_policy', { policy: 'p2p_only' })
    let p2pOnlyRejected = false
    try {
      await ctrl.request('devices.connect', {
        targetDeviceId: hostAuth.deviceId,
        profile: 'office',
        disableP2p: true,
      })
    } catch {
      p2pOnlyRejected = true
    }
    if (!p2pOnlyRejected) {
      throw new Error(`[${driver}] p2p_only must not fall back to relay when P2P is disabled`)
    }
    await ctrl.request('relays.set_policy', { policy: 'public_fallback' })
    if ((await ctrl.request('relays.get_policy')).policy !== 'public_fallback') {
      throw new Error(`[${driver}] failed to restore public_fallback policy`)
    }

    relayProxy.captured.length = 0
    const udpMetrics = await ctrl.request('devices.connect', {
      targetDeviceId: hostAuth.deviceId,
      profile: 'office',
      disableP2p: true,
    })
    if (udpMetrics.path !== 'UDP Relay') {
      throw new Error(`[${driver}] expected UDP Relay, got ${udpMetrics.path}`)
    }
    if (verifyDesktop) await verifyDesktop(ctrl, udpMetrics.path)
    host.events.length = 0
    const resent = await ctrl.request('session.send_clipboard', { text: canaryUdp })
    if (!resent.sent) throw new Error('Identical text suppressed across sessions')
    await host.waitForEvent(e => e.event === 'clipboard.received' && e.text === canaryUdp, 5000, 'same clipboard text after reconnect')
    const duplicate = await ctrl.request('session.send_clipboard', { text: canaryUdp })
    if (duplicate.sent) throw new Error('Duplicate reported as sent within the same session')
    assertNoPlaintextCanary(relayProxy.captured, canaryUdp)
    const rHealth2 = await waitForHealth(`http://127.0.0.1:${relayHttpPort}/healthz`, relayProc, 'lighthop-relay')
    if (!(rHealth2.forwarded_business_bytes > 0)) {
      throw new Error(`[${driver}] expected >0 forwarded_business_bytes on UDP Relay`)
    }

    const restartServer = async whileOffline => {
      serverProc.kill('SIGTERM')
      await waitForExit(serverProc, 4000)
      serverProc = null
      if (whileOffline) await whileOffline()
      writeServerCfg(randomBytes(32).toString('hex'))
      serverProc = attachStderrCapture(spawn(serverBin, ['serve', '--config', serverCfgPath], { stdio: ['ignore', 'ignore', 'pipe'] }))
      await waitForHealth(`${serverUrl}/healthz`, serverProc, 'lighthop-server')
    }
    await restartServer()
    const canaryPostRotate = 'CANARY_AFTER_SERVER_ROTATE_7712'
    host.events.length = 0
    await ctrl.request('session.send_clipboard', { text: canaryPostRotate })
    await host.waitForEvent((e) => e.event === 'clipboard.received' && e.text === canaryPostRotate, 5000, 'post-rotation clipboard')
    assertNoPlaintextCanary(relayProxy.captured, canaryPostRotate)
    host.events.length = 0
    await ctrl.request('session.disconnect')
    await host.waitForEvent(e => e.event === 'session.metrics' && !e.active, 5000, 'controller disconnected without signaling')
    if (verifyDesktop) checkViewerClosed()

    const refreshed = await host.request('devices.list')
    const self = refreshed.devices.find(d => d.isSelf)
    if (!self || self.id !== hostAuth.deviceId || !self.online || !self.canHost) {
      throw new Error(`[${driver}] device refresh did not restore host presence after server restart`)
    }

    relayProxy.setDrop(true)
    const wssMetrics = await ctrl.request('devices.connect', {
      targetDeviceId: hostAuth.deviceId,
      profile: 'gaming',
      disableP2p: true,
    })
    if (wssMetrics.path !== 'WSS Relay') {
      throw new Error(`[${driver}] expected WSS Relay, got ${wssMetrics.path}`)
    }
    if (verifyDesktop) await verifyDesktop(ctrl, wssMetrics.path)
    const canaryWss = 'CANARY_WSS_BLIND_4419'
    host.events.length = 0
    await ctrl.request('session.send_clipboard', { text: canaryWss })
    await host.waitForEvent((e) => e.event === 'clipboard.received' && e.text === canaryWss, 5000, 'WSS Relay canary clipboard')
    relayProxy.setDrop(false)
    if (verifyDesktop) {
      ctrl.events.length = 0
      await setSharing(false)
      await ctrl.waitForEvent(e => e.event === 'session.metrics' && !e.active, 5000, 'desktop sharing off')
      checkViewerClosed()
      await setSharing(true)
      ctrl.events.length = 0
      await ctrl.request('devices.connect', { targetDeviceId: hostAuth.deviceId, profile: 'office' })
      await ctrl.waitForEvent(e => e.event === 'session.metrics' && e.active && e.fps > 0, 8000, 'desktop before outage')
      await restartServer(async () => {
        ctrl.events.length = 0
        await host.request('devices.set_host_enabled', { enabled: false }).catch(error => {
          if (!error.message.startsWith('RPC -9:')) throw error
        })
        if ((await host.request('auth.status')).canHost) throw new Error('Offline host did not revoke local access')
        await ctrl.waitForEvent(e => e.event === 'session.metrics' && !e.active, 5000, 'host disconnected without signaling')
        checkViewerClosed()
      })
      await host.request('devices.list')
      const devices = await ctrl.request('devices.list')
      const recovered = devices.devices.find(d => d.id === hostAuth.deviceId)
      if (!recovered?.online || recovered.canHost !== false) {
        throw new Error(`[${driver}] host still advertised sharing after access was revoked offline`)
      }
      console.log('Linux desktop synchronized the offline sharing change after refresh')
    } else {
      await ctrl.request('session.disconnect')
    }

    console.log(`verify-desktop-full-e2e: [${driver}] all phases passed (P2P=0B relay, UDP Relay canary=0 leaks, disconnect without signaling, server restart and WSS Relay without another login)`)
  } finally {
    ctrl?.close()
    host?.close()
    relayProxy?.close()
    if (serverProc) {
      try { serverProc.kill('SIGTERM') } catch { /* ignore */ }
      await waitForExit(serverProc, 4000)
      serverProc = null
    }
    for (const c of children.reverse()) {
      try { c.kill('SIGTERM') } catch { /* ignore */ }
      await waitForExit(c, 4000)
    }
    if (pg) {
      try { pg.stop() } catch { /* ignore */ }
    }
    rmSync(tempDir, { recursive: true, force: true })
  }
}

async function main() {
  const { selfTestCanary, requirePostgres, longPrivateRelay } = parseArgs(process.argv.slice(2))
  if (selfTestCanary) {
    let caught = false
    try {
      assertNoPlaintextCanary([Buffer.from('header CANARY_CLIPBOARD_E2EE_9917 trailer')], 'CANARY_CLIPBOARD_E2EE_9917')
    } catch {
      caught = true
    }
    if (!caught) {
      throw new Error('Canary auditor negative self-test failed: did not detect plaintext canary')
    }
    console.log('verify-desktop-full-e2e: canary auditor negative self-test passed')
    return
  }

  const daemonPath = findBinary([
    'build/core/lighthop_ipc_daemon',
    'build/core/Release/lighthop_ipc_daemon.exe',
    'build/core/Debug/lighthop_ipc_daemon.exe',
    'build/core/lighthop_ipc_daemon.exe',
  ], 'lighthop_ipc_daemon')
  const serverBin = findOrBuildGoBinary('lighthop-server', './cmd/lighthop-server')
  const relayBin = findOrBuildGoBinary('lighthop-relay', './cmd/lighthop-relay')

  if (longPrivateRelay) {
    const results = await Promise.allSettled(['UDP Relay', 'WSS Relay'].map(path =>
      runDriverSuite('sqlite', null, daemonPath, serverBin, relayBin, path)))
    const failures = results.filter(r => r.status === 'rejected')
    if (failures.length) throw new Error(failures.map(r => r.reason.message).join(', '))
    return
  }
  await runDriverSuite('sqlite', null, daemonPath, serverBin, relayBin)

  const pgBins = findPostgresBinaries()
  if (pgBins) {
    await runDriverSuite('postgres', pgBins, daemonPath, serverBin, relayBin)
  } else if (requirePostgres) {
    throw new Error('--require-postgres specified, but initdb/pg_ctl not found on PATH or standard directories')
  } else {
    console.log('verify-desktop-full-e2e: postgres binaries not found, skipping postgres driver')
  }
}

main().catch((err) => {
  console.error(`verify-desktop-full-e2e: ${err instanceof Error ? err.message : String(err)}`)
  process.exit(1)
})
