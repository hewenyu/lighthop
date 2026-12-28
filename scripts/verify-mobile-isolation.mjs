#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'

const FORBIDDEN_DEFINED_SYMBOLS = [
  'create_platform_screen_capturer',
  'create_platform_input_injector',
  'MacScreenAudioCapture',
  'MacScreenCapturer',
  'MacInputInjector',
  'WinScreenAudioCapture',
  'WinScreenCapturer',
  'WinInputInjector',
  'X11ScreenCapturer',
  'X11InputInjector',
  'XTestFake',
  'XShmGetImage',
  'SyntheticScreenCapturer',
  'NullInputInjector',
]

const FORBIDDEN_MOBILE_SOURCE_TOKENS = [
  'FOREGROUND_SERVICE_MEDIA_PROJECTION',
  'MediaProjectionManager',
  'BIND_ACCESSIBILITY_SERVICE',
  'AccessibilityService',
  'RPBroadcastSampleHandler',
  'RECORD_AUDIO',
  'FOREGROUND_SERVICE_MICROPHONE',
  'AudioPlaybackCaptureConfiguration',
  'NSMicrophoneUsageDescription',
]

function parseArgs(argv) {
  const libs = []
  let selfTest = null
  let root = process.cwd()
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--lib') {
      const v = argv[++i]
      if (!v) throw new Error('--lib requires a path')
      libs.push(v)
    } else if (arg === '--self-test') {
      selfTest = argv[++i]
      if (!selfTest) throw new Error('--self-test requires a desktop lib path')
    } else if (arg === '--root') {
      root = argv[++i]
      if (!root) throw new Error('--root requires a directory')
    } else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node scripts/verify-mobile-isolation.mjs [--root <dir>] [--self-test <desktop-lib>] [--lib <mobile-artifact> ...]')
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return { root: resolve(root), libs, selfTest }
}

function findNmTool() {
  for (const cmd of ['llvm-nm', 'nm']) {
    const res = spawnSync(cmd, ['--version'], { stdio: 'ignore' })
    if (res.status === 0) return { cmd, prefixArgs: [] }
  }
  const sdkDirs = [process.env.ANDROID_HOME, process.env.ANDROID_SDK_ROOT, '/opt/android-sdk'].filter(Boolean)
  for (const sdk of sdkDirs) {
    const ndkRoot = join(sdk, 'ndk')
    if (!existsSync(ndkRoot)) continue
    for (const ver of readdirSync(ndkRoot).sort().reverse()) {
      const prebuilt = join(ndkRoot, ver, 'toolchains', 'llvm', 'prebuilt')
      if (!existsSync(prebuilt)) continue
      for (const host of readdirSync(prebuilt)) {
        const candidate = join(prebuilt, host, 'bin', process.platform === 'win32' ? 'llvm-nm.exe' : 'llvm-nm')
        if (existsSync(candidate)) return { cmd: candidate, prefixArgs: [] }
      }
    }
  }
  if (process.platform === 'darwin') {
    const xc = spawnSync('xcrun', ['--find', 'nm'], { stdio: 'ignore' })
    if (xc.status === 0) return { cmd: 'xcrun', prefixArgs: ['nm'] }
  }
  throw new Error('Could not find llvm-nm or nm for mobile symbol audit')
}

function findForbiddenDefinedSymbols(nmTool, artifactPath) {
  const abs = resolve(artifactPath)
  if (!existsSync(abs)) {
    throw new Error(`Artifact not found: ${abs}`)
  }
  const flagSets = [
    ['--defined-only', abs],
    ['-U', abs],
    [abs],
  ]
  let lastErr = ''
  for (const args of flagSets) {
    const res = spawnSync(nmTool.cmd, [...nmTool.prefixArgs, ...args], {
      encoding: 'utf8',
      maxBuffer: 128 * 1024 * 1024,
    })
    if (res.status === 0) {
      return scanNmLines(res.stdout)
    }
    lastErr = (res.stderr || '').trim()
  }
  throw new Error(`Symbol inspection failed on ${abs}: ${lastErr}`)
}

function scanNmLines(output) {
  const hits = new Set()
  for (const line of output.split(/\r?\n/u)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.endsWith(':')) continue
    const parts = trimmed.split(/\s+/u)
    if (parts.length < 2) continue
    const type = parts.length === 2 ? parts[0] : parts[parts.length - 2]
    const sym = parts[parts.length - 1]
    if (type === 'U' || type === 'u' || type === 'w' || type === 'v') continue
    for (const forbidden of FORBIDDEN_DEFINED_SYMBOLS) {
      if (sym.includes(forbidden)) {
        hits.add(`${forbidden} (${sym})`)
      }
    }
  }
  return [...hits].sort()
}

function walkMobileFiles(dir, out = []) {
  if (!existsSync(dir)) return out
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) walkMobileFiles(full, out)
    else if (entry.isFile()) out.push(full)
  }
  return out
}

function scanMobileSources(root) {
  const violations = []
  const mobileDir = join(root, 'mobile')
  for (const file of walkMobileFiles(mobileDir)) {
    if (file.toLowerCase().endsWith('.md')) continue
    const st = statSync(file)
    if (st.size > 2 * 1024 * 1024) continue
    const text = readFileSync(file, 'utf8')
    for (const token of FORBIDDEN_MOBILE_SOURCE_TOKENS) {
      if (text.includes(token)) {
        violations.push(`${file}: forbidden host capability token "${token}"`)
      }
    }
  }
  return violations
}

function main() {
  const opts = parseArgs(process.argv.slice(2))
  const nmTool = findNmTool()

  if (opts.selfTest) {
    const hits = findForbiddenDefinedSymbols(nmTool, opts.selfTest)
    if (hits.length === 0) {
      throw new Error(`Negative self-test failed: expected host symbols in desktop library ${opts.selfTest}, found 0`)
    }
    console.log(`verify-mobile-isolation: self-test passed (detected ${hits.length} host symbol(s) in ${opts.selfTest})`)
  }

  const failures = [...scanMobileSources(opts.root)]
  for (const lib of opts.libs) {
    const hits = findForbiddenDefinedSymbols(nmTool, lib)
    for (const h of hits) {
      failures.push(`${lib}: forbidden host symbol defined in controller-only artifact: ${h}`)
    }
    console.log(`verify-mobile-isolation: audited ${lib} (${hits.length} forbidden symbol(s))`)
  }

  if (failures.length > 0) {
    console.error(`verify-mobile-isolation failed (${failures.length} violation(s)):`)
    for (const f of failures) console.error(`  ${f}`)
    process.exit(1)
  }
  console.log('verify-mobile-isolation: all mobile controller-only isolation checks passed')
}

try {
  main()
} catch (err) {
  console.error(`verify-mobile-isolation: ${err instanceof Error ? err.message : String(err)}`)
  process.exit(1)
}
