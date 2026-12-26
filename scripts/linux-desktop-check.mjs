import { spawn, spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

function command(env, name, args) {
  const result = spawnSync(name, args, { env, timeout: 3000 })
  if (result.error || result.status !== 0) {
    throw new Error(`${name} ${args.join(" ")} failed (${result.status}): ${result.error ?? result.stderr}`)
  }
  return result.stdout
}

async function checkVirtualKeyboard(ctrl, readEvents) {
  await ctrl.request('input.key_tap', { hidUsage: 6, modifierMask: 2 })
  await ctrl.request('input.key_tap', { hidUsage: 6 })
  const expected = ['Press:Shift_L', 'Press:C', 'Release:C', 'Release:Shift_L', 'Press:c', 'Release:c']
  const keyEvent = /^Key(Press|Release) event,.*\n.*\n.*\(keysym [^,]+, (\w+)\)/gm
  const deadline = Date.now() + 3000
  let keys
  do {
    await delay(25)
    keys = Array.from(readEvents().matchAll(keyEvent), ([, action, key]) => action + ':' + key)
  } while (keys.length < expected.length && Date.now() < deadline)
  if (keys.join() !== expected.join()) throw new Error('Expected two separate taps Shift+C and c, got ' + keys)
}

async function checkPausedDrag(id, readEvents) {
  const waitFor = async pattern => {
    const deadline = Date.now() + 3000
    while (!pattern.test(readEvents())) {
      if (Date.now() > deadline) throw new Error('Missing drag event ' + pattern + ': ' + readEvents().slice(-900))
      await delay(25)
    }
  }
  command(process.env, 'xdotool', ['mousemove', '--window', id, '270', '170', 'keydown', 'Shift_L', 'mousedown', '1'])
  try {
    await waitFor(/ButtonPress event/)
    await delay(2100)
    if (/ButtonRelease event|KeyRelease event/.test(readEvents())) {
      throw new Error('Host released Shift or button 1 while the drag was paused')
    }
    command(process.env, 'xdotool', ['mousemove', '--window', id, '300', '180'])
    await waitFor(/MotionNotify event,.*\n.*\n.*state 0x101,/)
  } finally {
    command(process.env, 'xdotool', ['mouseup', '1', 'keyup', 'Shift_L'])
  }
  await waitFor(/ButtonRelease event[\s\S]*KeyRelease event/)
}

export function startDesktopCheck(hostEnv, children, tempDir) {
  if (!hostEnv.DISPLAY || !hostEnv.XAUTHORITY || !process.env.DISPLAY || hostEnv.DISPLAY === process.env.DISPLAY) {
    throw new Error('Run scripts/verify-linux-desktop.sh with separate virtual displays')
  }
  const events = spawn('stdbuf', ['-oL', 'xev', '-name', 'LighthopInputTest',
    '-geometry', '400x240+120+80', '-event', 'keyboard', '-event', 'mouse'],
  { env: hostEnv, stdio: ['ignore', 'pipe', 'inherit'] })
  let log = ''
  events.stdout.on('data', data => { log += data })
  children.push(events)
  command(hostEnv, 'xdotool', ['search', '--sync', '--name', '^LighthopInputTest$', 'windowfocus'])
  const bitmap = join(tempDir, 'content.xbm')
  command(hostEnv, 'convert', ['-limit', 'thread', '1', '-size', '640x400', '-seed', '101', 'xc:gray', '+noise', 'Random',
    '-threshold', '50%', '-fill', 'white', '-draw', 'rectangle 0,0 57,52', '-monochrome', bitmap])
  command(hostEnv, 'xsetroot', ['-fg', '#fff', '-bg', '#21a365', '-bitmap', bitmap])
  return async (ctrl, path) => {
    ctrl.events.length = 0
    log = ''
    await ctrl.waitForEvent(e => e.event === 'session.metrics' && e.path === path && e.fps > 0 && e.bitrateKbps > 0, 8000, 'decoded desktop frames')
    const id = command(process.env, 'xdotool', ['search', '--name', '^Lighthop .* Remote$']).toString().trim()
    const [r, g, b] = command(process.env, 'import', ['-window', id, '-crop', '1x1+14+14', '-depth', '8', 'rgb:-'])
    if (!(Math.abs(r - 33) < 12 && Math.abs(g - 163) < 12 && Math.abs(b - 101) < 12)) {
      throw new Error(`Unexpected remote background pixel [${r}, ${g}, ${b}]`)
    }
    command(process.env, 'xdotool', ['windowfocus', id, 'mousemove', '--window', id, '270', '170', 'click', '1', 'key', 'Escape'])
    const deadline = Date.now() + 5000
    while (Date.now() < deadline) {
      if (log.includes('ButtonPress event') && log.includes('ButtonRelease event') &&
          log.includes('KeyPress event') && log.includes('KeyRelease event') && log.includes('Escape')) {
        const locked = await ctrl.request('session.set_controls', { relativeMouse: true })
        if (!locked.relativeMouse) throw new Error('Relative mouse lock was not enabled')
        ctrl.events.length = 0
        await delay(100)
        command(process.env, 'xdotool', ['key', 'Escape'])
        await ctrl.waitForEvent(e => e.event === 'session.metrics' && e.active && !e.relativeMouse, 2500, 'Esc to unlock mouse')
        log = ''
        await checkVirtualKeyboard(ctrl, () => log)
        log = ''
        await checkPausedDrag(id, () => log)
        console.log(`Linux desktop [${path}]: verified H.264 pixels, mouse, paused drag, keyboard and virtual key taps on separate X servers`)
        return
      }
      await delay(25)
    }
    throw new Error('No matching input events on host: ' + log.slice(-700))
  }
}

export function checkViewerClosed() {
  const result = spawnSync('xdotool', ['search', '--name', '^Lighthop .* Remote$'], { timeout: 3000 })
  if (result.status !== 1 || result.stdout.length) throw new Error('Remote desktop window survived disconnect')
}

async function whilePaused(child, check) {
  if (!child.kill('SIGSTOP')) throw new Error('Could not pause the test client')
  try {
    await check()
  } finally {
    child.kill('SIGCONT')
  }
}

export async function checkConnectionTimeouts(ctrl, ctrlProc, host, hostProc, targetDeviceId) {
  const { policy } = await ctrl.request('relays.get_policy')
  await ctrl.request('relays.set_policy', { policy: 'p2p_only' })
  const presence = e => e.event === 'presence.updated' && e.deviceId === targetDeviceId && e.online
  const attempt = () => ctrl.request('devices.connect', { targetDeviceId, disableP2p: true }, 16000)
    .then(() => null, error => error)
  const expectTimeout = failure => {
    if (!failure?.message.startsWith('RPC -18:')) throw new Error('Expected a controller timeout, got ' + failure)
  }
  const checkRelease = async (client, busy, label) => {
    const start = client.events.indexOf(busy)
    await client.waitForEvent((e, i) => i > start && presence(e) && !e.busy, 8000, label)
    const { devices } = await client.request('devices.list')
    const target = devices.find(d => d.id === targetDeviceId)
    if (!target?.online || !target.canHost || target.busy) throw new Error('Host did not become available again')
  }

  host.events.length = 0
  const pending = attempt()
  const busy = await host.waitForEvent(e => presence(e) && e.busy, 5000, 'busy host')
  await whilePaused(ctrlProc, () => checkRelease(host, busy, 'host to release a stalled connection'))
  expectTimeout(await pending)

  ctrl.events.length = 0
  await whilePaused(hostProc, async () => {
    expectTimeout(await attempt())
    const offer = await ctrl.waitForEvent(e => presence(e) && e.busy, 5000, 'pending offer')
    await checkRelease(ctrl, offer, 'controller to cancel an unanswered offer')
  })
  await ctrl.request('relays.set_policy', { policy })
  console.log('Linux desktop released the host after both connection timeouts')
}
