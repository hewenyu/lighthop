#!/usr/bin/env node
/**
 * verify-boundaries: enforce Go module isolation, zero business Rust, own-license
 * consistency, and the third-party dependency license allowlist.
 *
 * Zero dependencies; Node.js >= 18.
 *
 * Exit codes: 0 all checks pass, 1 violations found, 2 usage or environment error.
 */

import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative, resolve, sep } from 'node:path'

const VERSION = '1.0.0'
const MODULE_PREFIX = 'github.com/hewenyu/lighthop'
const SELF_LICENSE = 'LicenseRef-MITNC-1.0'
const LEDGER_PATH = 'scripts/governance/dependency-licenses.json'
const ALLOWED_SPDX = ['MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Apache-2.0', '0BSD', 'CC0-1.0', 'Unlicense']
const FORBIDDEN_LICENSE_PREFIXES = ['GPL', 'AGPL', 'LGPL', 'SSPL', 'MPL']
const SPDX_OPERATORS = new Set(['AND', 'OR', 'WITH'])
const HELP = `Usage: node verify-boundaries.mjs [--root <dir>]

Enforce repository boundaries:
  1. A single root go.mod; Relay, Server, and Wire Go packages stay isolated.
  2. No business Rust (.rs, Cargo.toml, Cargo.lock; app/nsh.json rust/root keys).
  3. LICENSE and package.json files carry SPDX-License-Identifier: LicenseRef-MITNC-1.0.
  4. Third-party Go modules, npm/pnpm lockfiles, CMake FetchContent/ExternalProject
     dependencies, and third_party/ subdirectories are registered in
     ${LEDGER_PATH} with an allowed permissive SPDX license.

Options:
  --root <dir>   Repository root (default: cwd).
  --version      Print the version.
  -h, --help     Show this help.

Exit codes: 0 ok, 1 violations, 2 usage or environment error.`

class UsageError extends Error {}
class GoCommandError extends Error {}

function parseArgs(argv) {
  const options = { root: process.cwd(), help: false, version: false }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '-h' || arg === '--help') options.help = true
    else if (arg === '--version') options.version = true
    else if (arg === '--root') {
      const value = argv[++i]
      if (value === undefined) throw new UsageError('--root requires a value')
      options.root = value
    } else throw new UsageError(`unknown argument: ${arg}`)
  }
  return options
}

function isGitWorkTree(root) {
  try {
    return execFileSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim() === 'true'
  } catch (error) {
    if (error.code === 'ENOENT') return false
    const stderr = String(error.stderr ?? '')
    if (/not a git repository/iu.test(stderr)) return false
    throw new UsageError(`git rev-parse failed in ${root}: ${stderr.trim() || error.message}`)
  }
}

function listRepositoryFiles(root) {
  if (isGitWorkTree(root)) {
    let output
    try {
      output = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
        cwd: root, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch (error) {
      throw new UsageError(`git ls-files failed: ${String(error.stderr || error.message).trim()}`)
    }
    const files = []
    for (const path of output.split('\0')) {
      if (!path) continue
      const stat = lstatSync(join(root, path), { throwIfNoEntry: false })
      if (stat?.isFile()) files.push(path)
    }
    return files.sort()
  }
  const files = []
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile()) files.push(relative(root, full).split(sep).join('/'))
    }
  }
  walk(root)
  return files.sort()
}

function runGo(root, args) {
  try {
    return execFileSync('go', args, {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, GOWORK: 'off' },
      maxBuffer: 256 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (error) {
    if (error.code === 'ENOENT') throw new UsageError('go is not installed or not on PATH')
    const stderr = String(error.stderr ?? '').trim()
    throw new GoCommandError(`go ${args.join(' ')} failed: ${stderr || error.message}`)
  }
}

function licenseTokens(expression) {
  return expression.split(/[^A-Za-z0-9.+-]+/u).filter(Boolean)
}

function isForbiddenLicenseToken(token) {
  const upper = token.toUpperCase()
  return FORBIDDEN_LICENSE_PREFIXES.some(prefix => upper === prefix || upper.startsWith(`${prefix}-`) || upper.startsWith(`${prefix}+`) || upper.startsWith(`${prefix}V`))
}

function evaluateLicense(expression) {
  if (typeof expression !== 'string' || expression.trim() === '') {
    return { ok: false, reason: 'license must be a non-empty SPDX expression' }
  }
  const tokens = licenseTokens(expression.trim())
  if (tokens.length === 0) return { ok: false, reason: 'license has no SPDX tokens' }
  const ids = []
  for (const token of tokens) {
    if (SPDX_OPERATORS.has(token.toUpperCase())) continue
    if (isForbiddenLicenseToken(token)) {
      return { ok: false, reason: `forbidden copyleft license token "${token}"` }
    }
    ids.push(token)
  }
  if (ids.length === 0) return { ok: false, reason: 'license has no license identifier' }
  const allowed = new Set(ALLOWED_SPDX)
  for (const id of ids) {
    if (!allowed.has(id)) {
      return { ok: false, reason: `license identifier "${id}" is not in the allowed permissive set (${ALLOWED_SPDX.join(', ')})` }
    }
  }
  return { ok: true }
}

function loadLedger(root, failures) {
  const path = join(root, LEDGER_PATH)
  if (!existsSync(path)) {
    failures.push(`${LEDGER_PATH}: dependency license ledger is missing`)
    return { dependencies: [] }
  }
  let value
  try {
    value = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    failures.push(`${LEDGER_PATH}: invalid JSON: ${error.message}`)
    return { dependencies: [] }
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    failures.push(`${LEDGER_PATH}: must be a JSON object`)
    return { dependencies: [] }
  }
  if (!Array.isArray(value.allowed_spdx)) {
    failures.push(`${LEDGER_PATH}: allowed_spdx must be an array`)
  } else {
    for (const item of value.allowed_spdx) {
      if (typeof item !== 'string' || !ALLOWED_SPDX.includes(item)) {
        failures.push(`${LEDGER_PATH}: allowed_spdx entry ${JSON.stringify(item)} is not in the permissive set (${ALLOWED_SPDX.join(', ')})`)
      }
    }
  }
  if (!Array.isArray(value.dependencies)) {
    failures.push(`${LEDGER_PATH}: dependencies must be an array`)
    return { dependencies: [] }
  }
  const dependencies = []
  value.dependencies.forEach((entry, index) => {
    const label = `${LEDGER_PATH}: dependencies[${index}]`
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      failures.push(`${label}: entry must be an object`)
      return
    }
    if (typeof entry.name !== 'string' || entry.name.trim() === '') {
      failures.push(`${label}: name must be a non-empty string`)
      return
    }
    if (typeof entry.version !== 'string' || entry.version.trim() === '') {
      failures.push(`${label}: version must be a non-empty string`)
      return
    }
    const evaluation = evaluateLicense(entry.license)
    if (!evaluation.ok) {
      failures.push(`${label} (${entry.name} ${entry.version}): ${evaluation.reason}`)
      return
    }
    if (entry.ecosystem !== undefined && typeof entry.ecosystem !== 'string') {
      failures.push(`${label}: ecosystem must be a string when present`)
      return
    }
    dependencies.push(entry)
  })
  return { dependencies }
}

function findLedgerEntry(ledger, ecosystem, name, version) {
  return ledger.dependencies.find(entry =>
    (entry.ecosystem === undefined || entry.ecosystem === '' || entry.ecosystem === ecosystem)
    && entry.name === name
    && entry.version === version)
}

function checkGoModuleUniqueness(files, failures) {
  const goMods = files.filter(path => basename(path).toLowerCase() === 'go.mod')
  if (!goMods.includes('go.mod')) {
    failures.push('go.mod: root module file is missing')
  }
  for (const path of goMods) {
    if (path !== 'go.mod') failures.push(`${path}: nested go.mod is not allowed; the repository keeps a single root go.mod`)
  }
  for (const path of files) {
    if (basename(path).toLowerCase() === 'go.work') {
      failures.push(`${path}: go.work is not allowed; it can bypass Go dependency isolation`)
    }
  }
}

function normalizeGoPackage(line) {
  const stripped = line.replace(/\s*\[[^\]]*\]\s*$/u, '').trim()
  const token = stripped.split(/\s+/u)[0] ?? ''
  return token.replace(/\.test$/u, '')
}

function matchesPackage(pkg, prefix) {
  return pkg === prefix || pkg.startsWith(`${prefix}/`)
}

function checkGoIsolation(root, failures) {
  const rules = [
    {
      label: 'Relay',
      targets: ['./cmd/lighthop-relay/...', './internal/relay/...'],
      forbidden: [`${MODULE_PREFIX}/cmd/lighthop-server`, `${MODULE_PREFIX}/internal/server`],
    },
    {
      label: 'Server',
      targets: ['./cmd/lighthop-server/...', './internal/server/...'],
      forbidden: [`${MODULE_PREFIX}/cmd/lighthop-relay`, `${MODULE_PREFIX}/internal/relay`],
    },
    {
      label: 'Wire',
      targets: ['./internal/wire/...'],
      forbidden: [
        `${MODULE_PREFIX}/internal/server`,
        `${MODULE_PREFIX}/internal/relay`,
        `${MODULE_PREFIX}/cmd/lighthop-server`,
        `${MODULE_PREFIX}/cmd/lighthop-relay`,
      ],
    },
  ]
  for (const rule of rules) {
    let output
    try {
      output = runGo(root, ['list', '-mod=readonly', '-deps', '-test', ...rule.targets])
    } catch (error) {
      if (error instanceof GoCommandError) {
        failures.push(error.message)
        continue
      }
      throw error
    }
    const packages = output.split(/\r?\n/u).map(normalizeGoPackage).filter(Boolean)
    for (const pkg of packages) {
      for (const forbidden of rule.forbidden) {
        if (matchesPackage(pkg, forbidden)) {
          failures.push(`${rule.label} dependency isolation broken: ${pkg} is forbidden for ${rule.targets.join(' ')}`)
        }
      }
    }
  }
}

function checkNoRust(root, files, failures) {
  for (const path of files) {
    const lower = path.toLowerCase()
    const name = basename(lower)
    if (lower.endsWith('.rs') || name === 'cargo.toml' || name === 'cargo.lock') {
      failures.push(`${path}: Rust sources or manifests are not allowed in this repository`)
    }
  }
  const manifestPath = join(root, 'app', 'nsh.json')
  if (!existsSync(manifestPath)) return
  let manifest
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  } catch (error) {
    failures.push(`app/nsh.json: invalid JSON: ${error.message}`)
    return
  }
  if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) {
    failures.push('app/nsh.json: must be a JSON object')
    return
  }
  for (const key of ['rust', 'root']) {
    if (Object.prototype.hasOwnProperty.call(manifest, key)) {
      failures.push(`app/nsh.json: "${key}" is not allowed; the app is pure TSX`)
    }
  }
}

function checkOwnLicenses(root, files, failures) {
  const licensePath = join(root, 'LICENSE')
  if (!existsSync(licensePath)) {
    failures.push('LICENSE: root license file is missing')
  } else {
    const text = readFileSync(licensePath, 'utf8')
    if (!text.includes(`SPDX-License-Identifier: ${SELF_LICENSE}`)) {
      failures.push(`LICENSE: must contain "SPDX-License-Identifier: ${SELF_LICENSE}"`)
    }
  }
  for (const path of files) {
    const name = basename(path)
    if (name !== 'package.json' && name !== 'nsh.json') continue
    let manifest
    try {
      manifest = JSON.parse(readFileSync(join(root, path), 'utf8'))
    } catch (error) {
      failures.push(`${path}: invalid JSON: ${error.message}`)
      continue
    }
    if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) {
      failures.push(`${path}: must be a JSON object`)
      continue
    }
    if (name === 'package.json' || Object.prototype.hasOwnProperty.call(manifest, 'license')) {
      if (manifest.license !== SELF_LICENSE) {
        failures.push(`${path}: "license" must be "${SELF_LICENSE}", got ${JSON.stringify(manifest.license)}`)
      }
    }
  }
}

function parseJsonStream(text) {
  const values = []
  let depth = 0
  let inString = false
  let escaped = false
  let start = -1
  for (let i = 0; i < text.length; i++) {
    const char = text[i]
    if (inString) {
      if (escaped) escaped = false
      else if (char === '\\') escaped = true
      else if (char === '"') inString = false
      continue
    }
    if (char === '"') inString = true
    else if (char === '{') {
      if (depth === 0) start = i
      depth++
    } else if (char === '}') {
      depth--
      if (depth === 0 && start !== -1) {
        values.push(JSON.parse(text.slice(start, i + 1)))
        start = -1
      }
    }
  }
  return values
}

function checkGoDependencies(root, ledger, failures) {
  if (!existsSync(join(root, 'go.mod'))) return
  let output
  try {
    output = runGo(root, ['list', '-mod=readonly', '-m', '-json', 'all'])
  } catch (error) {
    if (error instanceof GoCommandError) {
      failures.push(error.message)
      return
    }
    throw error
  }
  let modules
  try {
    modules = parseJsonStream(output)
  } catch (error) {
    failures.push(`go list -m -json all: invalid JSON output: ${error.message}`)
    return
  }
  for (const module of modules) {
    if (!module || module.Main === true) continue
    const target = module.Replace ?? module
    const name = typeof target.Path === 'string' ? target.Path : ''
    const rawVersion = typeof target.Version === 'string' ? target.Version : ''
    const version = rawVersion || (module.Replace ? 'local' : '')
    if (!name) {
      failures.push('go modules: external module entry has no Path')
      continue
    }
    if (findLedgerEntry(ledger, 'go', name, version) === undefined) {
      failures.push(`go module ${name}@${version || '(no version)'}: not registered in ${LEDGER_PATH}`)
    }
  }
}

function scanPackageLock(root, path, ledger, failures) {
  let lock
  try {
    lock = JSON.parse(readFileSync(join(root, path), 'utf8'))
  } catch (error) {
    failures.push(`${path}: invalid JSON: ${error.message}`)
    return
  }
  const packages = new Map()
  if (lock && typeof lock === 'object' && lock.packages && typeof lock.packages === 'object') {
    const marker = 'node_modules/'
    for (const [key, entry] of Object.entries(lock.packages)) {
      if (!key || !entry || typeof entry !== 'object' || entry.link === true) continue
      const index = key.lastIndexOf(marker)
      if (index === -1) continue
      const name = key.slice(index + marker.length)
      if (!name || typeof entry.version !== 'string') continue
      packages.set(`${name}@${entry.version}`, { name, version: entry.version })
    }
  }
  if (packages.size === 0 && lock && typeof lock === 'object' && lock.dependencies && typeof lock.dependencies === 'object') {
    const walk = (dependencies) => {
      for (const [name, entry] of Object.entries(dependencies)) {
        if (!entry || typeof entry !== 'object') continue
        if (typeof entry.version === 'string') packages.set(`${name}@${entry.version}`, { name, version: entry.version })
        if (entry.dependencies && typeof entry.dependencies === 'object') walk(entry.dependencies)
      }
    }
    walk(lock.dependencies)
  }
  for (const { name, version } of packages.values()) {
    if (findLedgerEntry(ledger, 'npm', name, version) === undefined) {
      failures.push(`${path}: npm dependency ${name}@${version} is not registered in ${LEDGER_PATH}`)
    }
  }
}

function parsePnpmPackageKey(rawKey) {
  let key = rawKey.trim()
  if (key.startsWith('/')) key = key.slice(1)
  const paren = key.indexOf('(')
  if (paren !== -1) key = key.slice(0, paren)
  const at = key.lastIndexOf('@')
  if (at > 0) return { name: key.slice(0, at), version: key.slice(at + 1) }
  const parts = key.split('/')
  if (parts.length >= 2) {
    const version = parts.pop()
    const name = parts.join('/')
    if (/^\d/u.test(version) && name) return { name, version }
  }
  return null
}

function scanPnpmLock(root, path, ledger, failures) {
  const text = readFileSync(join(root, path), 'utf8')
  const packages = new Map()
  let inPackages = false
  let baseIndent = null
  for (const line of text.split(/\r?\n/u)) {
    if (/^packages:\s*$/u.test(line)) {
      inPackages = true
      baseIndent = null
      continue
    }
    if (!inPackages) continue
    if (/^[A-Za-z0-9_-]+\s*:/u.test(line)) {
      inPackages = false
      continue
    }
    const match = /^(\s+)(?:'([^']+)'|"([^"]+)"|([^:\s][^:]*)):\s*$/u.exec(line)
    if (!match) continue
    const indent = match[1].length
    if (baseIndent === null) baseIndent = indent
    if (indent !== baseIndent) continue
    const parsed = parsePnpmPackageKey(match[2] ?? match[3] ?? match[4])
    if (parsed) packages.set(`${parsed.name}@${parsed.version}`, parsed)
  }
  for (const { name, version } of packages.values()) {
    if (findLedgerEntry(ledger, 'npm', name, version) === undefined) {
      failures.push(`${path}: pnpm dependency ${name}@${version} is not registered in ${LEDGER_PATH}`)
    }
  }
}

function tokenizeCmakeArgs(text) {
  const args = []
  const pattern = /"([^"]*)"|'([^']*)'|([^\s]+)/gu
  let match
  while ((match = pattern.exec(text)) !== null) args.push(match[1] ?? match[2] ?? match[3])
  return args
}

function cmakeDependencyVersion(args) {
  for (let i = 1; i + 1 < args.length; i++) {
    const key = args[i].toUpperCase()
    if (key === 'GIT_TAG' || key === 'URL') return args[i + 1]
  }
  return ''
}

function checkCmakeDependencies(root, files, ledger, failures) {
  for (const path of files) {
    const name = basename(path).toLowerCase()
    if (name !== 'cmakelists.txt' && !path.toLowerCase().endsWith('.cmake')) continue
    const text = readFileSync(join(root, path), 'utf8')
    const invocation = /\b(FetchContent_Declare|ExternalProject_Add)\s*\(([\s\S]*?)\)/giu
    let match
    while ((match = invocation.exec(text)) !== null) {
      const kind = match[1]
      const args = tokenizeCmakeArgs(match[2])
      if (args.length === 0) {
        failures.push(`${path}: ${kind} has no dependency name`)
        continue
      }
      const dependency = args[0]
      const version = cmakeDependencyVersion(args)
      if (findLedgerEntry(ledger, 'cmake', dependency, version) === undefined) {
        failures.push(`${path}: CMake dependency ${dependency}@${version || '(no version)'} is not registered in ${LEDGER_PATH}`)
      }
    }
  }
}

function checkThirdParty(files, ledger, failures) {
  const directories = new Set()
  for (const path of files) {
    if (!path.startsWith('third_party/')) continue
    const rest = path.slice('third_party/'.length)
    const slash = rest.indexOf('/')
    if (slash > 0) directories.add(rest.slice(0, slash))
  }
  for (const name of [...directories].sort()) {
    const entry = ledger.dependencies.find(item => item.ecosystem === 'vendored' && item.name === name)
    if (entry === undefined) {
      failures.push(`third_party/${name}: vendored dependency is not registered in ${LEDGER_PATH}`)
    }
  }
}

function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) {
    console.log(HELP)
    return 0
  }
  if (options.version) {
    console.log(`verify-boundaries ${VERSION}`)
    return 0
  }
  const root = resolve(options.root)
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new UsageError(`root is not a directory: ${options.root}`)
  }
  const files = listRepositoryFiles(root)
  const failures = []
  const ledger = loadLedger(root, failures)
  checkGoModuleUniqueness(files, failures)
  if (existsSync(join(root, 'go.mod'))) checkGoIsolation(root, failures)
  checkNoRust(root, files, failures)
  checkOwnLicenses(root, files, failures)
  checkGoDependencies(root, ledger, failures)
  for (const path of files) {
    const name = basename(path).toLowerCase()
    if (name === 'package-lock.json') scanPackageLock(root, path, ledger, failures)
    else if (name === 'pnpm-lock.yaml') scanPnpmLock(root, path, ledger, failures)
  }
  checkCmakeDependencies(root, files, ledger, failures)
  checkThirdParty(files, ledger, failures)
  if (failures.length > 0) {
    console.error(`verify-boundaries failed (${failures.length} violation(s)):`)
    for (const failure of failures) console.error(`  ${failure}`)
    return 1
  }
  console.log(`verify-boundaries: boundaries verified across ${files.length} files.`)
  return 0
}

try {
  process.exitCode = main()
} catch (error) {
  if (error instanceof UsageError) {
    console.error(`verify-boundaries: ${error.message}\nRun with --help for usage.`)
    process.exitCode = 2
  } else throw error
}
