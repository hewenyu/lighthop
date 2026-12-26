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
  command(hostEnv, 'convert', ['-size', '640x400', '-seed', '101', 'xc:gray', '+noise', 'Random',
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
        console.log(`Linux desktop [${path}]: verified H.264 pixels, mouse and keyboard on separate X servers`)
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
