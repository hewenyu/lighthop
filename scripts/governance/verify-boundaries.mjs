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
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'

const VERSION = '1.1.0'
const EXPECTED_MODULE_PREFIX = 'github.com/hewenyu/lighthop'
const SELF_LICENSE = 'LicenseRef-MITNC-1.0'
const LEDGER_PATH = 'scripts/governance/dependency-licenses.json'
const ALLOWED_SPDX = ['MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Apache-2.0', '0BSD', 'CC0-1.0', 'Unlicense']
const ALLOWED_ECOSYSTEMS = new Set(['go', 'npm', 'cmake', 'third_party'])
const FORBIDDEN_LICENSE_PREFIXES = ['GPL', 'AGPL', 'LGPL', 'SSPL', 'MPL']
const UNSUPPORTED_LOCKFILES = new Set([
  'pnpm-lock.yaml',
  'pnpm-workspace.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'npm-shrinkwrap.json',
])
const GOVERNED_SYMLINK_MANIFESTS = new Set([
  'package.json',
  'package-lock.json',
  'nsh.json',
  'go.mod',
  'go.work',
  'cmakelists.txt',
])
const ALLOWED_THIRD_PARTY_ROOT_FILES = new Set(['README.md', '.gitkeep'])
const NPM_DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']
const SUPPORTED_NPM_LOCKFILE_VERSIONS = new Set([2, 3])
const HELP = `Usage: node verify-boundaries.mjs [--root <dir>]

Enforce repository boundaries:
  1. A single root go.mod (${EXPECTED_MODULE_PREFIX}); Relay, Server, and Wire Go packages stay isolated.
  2. No business Rust (.rs, Cargo.toml, Cargo.lock; nsh.json rust/root/license keys).
  3. Root LICENSE has a single exact SPDX-License-Identifier: ${SELF_LICENSE} line and
     non-third_party package.json files carry license "${SELF_LICENSE}".
  4. Third-party Go modules, npm dependencies (package-lock.json only), CMake FetchContent/
     ExternalProject dependencies, and third_party/ subdirectories are registered in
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

function isInThirdParty(path) {
  const lower = path.toLowerCase()
  return lower === 'third_party' || lower.startsWith('third_party/')
}

function posixDirname(path) {
  const index = path.lastIndexOf('/')
  return index === -1 ? '' : path.slice(0, index)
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
    const symlinks = []
    for (const path of output.split('\0')) {
      if (!path) continue
      const stat = lstatSync(join(root, path), { throwIfNoEntry: false })
      if (stat?.isSymbolicLink()) symlinks.push(path)
      else if (stat?.isFile()) files.push(path)
    }
    return { files: files.sort(), symlinks: symlinks.sort() }
  }
  const files = []
  const symlinks = []
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue
      const full = join(dir, entry.name)
      const rel = relative(root, full).split(sep).join('/')
      if (entry.isSymbolicLink()) symlinks.push(rel)
      else if (entry.isDirectory()) walk(full)
      else if (entry.isFile()) files.push(rel)
    }
  }
  walk(root)
  return { files: files.sort(), symlinks: symlinks.sort() }
}

function checkSymlinks(symlinks, failures) {
  const ledgerLower = LEDGER_PATH.toLowerCase()
  for (const path of symlinks) {
    const lower = path.toLowerCase()
    const name = basename(lower)
    if (UNSUPPORTED_LOCKFILES.has(name)) {
      failures.push(`${path}: symlink for unsupported lockfile "${name}" is not allowed`)
      continue
    }
    if (lower.endsWith('.rs') || name === 'cargo.toml' || name === 'cargo.lock') {
      failures.push(`${path}: symlink for Rust source or manifest is not allowed`)
      continue
    }
    if (
      GOVERNED_SYMLINK_MANIFESTS.has(name)
      || lower.endsWith('.cmake')
      || lower === 'license'
      || lower === ledgerLower
    ) {
      failures.push(`${path}: symlink for governed manifest or config "${basename(path)}" is not allowed`)
      continue
    }
    if (isInThirdParty(path)) {
      failures.push(`${path}: symlink under third_party/ is not allowed`)
    }
  }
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

function isForbiddenLicenseToken(token) {
  const upper = token.toUpperCase()
  return FORBIDDEN_LICENSE_PREFIXES.some(prefix => upper === prefix || upper.startsWith(`${prefix}-`) || upper.startsWith(`${prefix}+`) || upper.startsWith(`${prefix}V`))
}

function tokenizeSpdx(expression) {
  const tokens = []
  let i = 0
  while (i < expression.length) {
    const ch = expression[i]
    if (/\s/u.test(ch)) {
      i++
      continue
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(' })
      i++
      continue
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')' })
      i++
      continue
    }
    if (/[A-Za-z0-9.+-]/u.test(ch)) {
      let end = i + 1
      while (end < expression.length && /[A-Za-z0-9.+-]/u.test(expression[end])) end++
      const word = expression.slice(i, end)
      if (word === 'AND' || word === 'OR') tokens.push({ type: 'OP', value: word })
      else tokens.push({ type: 'ID', value: word })
      i = end
      continue
    }
    return { ok: false, reason: `invalid character ${JSON.stringify(ch)} in SPDX expression ${JSON.stringify(expression)}` }
  }
  return { ok: true, tokens }
}

function evaluateLicense(expression, allowedSpdx) {
  if (typeof expression !== 'string' || expression.trim() === '') {
    return { ok: false, reason: 'license must be a non-empty SPDX expression' }
  }
  const trimmed = expression.trim()
  const lexed = tokenizeSpdx(trimmed)
  if (!lexed.ok) return lexed
  const { tokens } = lexed
  if (tokens.length === 0) return { ok: false, reason: 'license has no SPDX tokens' }

  let expectOperand = true
  let depth = 0
  const ids = []
  for (const token of tokens) {
    if (expectOperand) {
      if (token.type === 'LPAREN') {
        depth++
      } else if (token.type === 'ID') {
        ids.push(token.value)
        expectOperand = false
      } else if (token.type === 'RPAREN') {
        return { ok: false, reason: `unexpected ")" in SPDX expression ${JSON.stringify(trimmed)}` }
      } else {
        return { ok: false, reason: `unexpected operator "${token.value}" in SPDX expression ${JSON.stringify(trimmed)}` }
      }
    } else if (token.type === 'OP') {
      expectOperand = true
    } else if (token.type === 'RPAREN') {
      if (depth === 0) return { ok: false, reason: `unmatched ")" in SPDX expression ${JSON.stringify(trimmed)}` }
      depth--
    } else {
      return { ok: false, reason: `missing operator before "${token.value}" in SPDX expression ${JSON.stringify(trimmed)}` }
    }
  }
  if (expectOperand) {
    return { ok: false, reason: `incomplete SPDX expression ${JSON.stringify(trimmed)}` }
  }
  if (depth !== 0) {
    return { ok: false, reason: `unclosed "(" in SPDX expression ${JSON.stringify(trimmed)}` }
  }
  if (ids.length === 0) return { ok: false, reason: 'license has no license identifier' }

  for (const id of ids) {
    if (isForbiddenLicenseToken(id)) {
      return { ok: false, reason: `forbidden copyleft license token "${id}"` }
    }
    if (!allowedSpdx.has(id)) {
      const allowedList = [...allowedSpdx].join(', ')
      return { ok: false, reason: `license identifier "${id}" is not in allowed_spdx (${allowedList || 'empty'})` }
    }
  }
  return { ok: true }
}

function loadLedger(root, failures) {
  const path = join(root, LEDGER_PATH)
  const empty = { allowedSpdx: new Set(), dependencies: [] }
  if (!existsSync(path)) {
    failures.push(`${LEDGER_PATH}: dependency license ledger is missing`)
    return empty
  }
  let value
  try {
    value = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    failures.push(`${LEDGER_PATH}: invalid JSON: ${error.message}`)
    return empty
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    failures.push(`${LEDGER_PATH}: must be a JSON object`)
    return empty
  }
  const allowedSpdx = new Set()
  if (!Array.isArray(value.allowed_spdx) || value.allowed_spdx.length === 0) {
    failures.push(`${LEDGER_PATH}: allowed_spdx must be a non-empty array`)
  } else {
    for (const item of value.allowed_spdx) {
      if (typeof item !== 'string' || !ALLOWED_SPDX.includes(item)) {
        failures.push(`${LEDGER_PATH}: allowed_spdx entry ${JSON.stringify(item)} is not in the permissive set (${ALLOWED_SPDX.join(', ')})`)
      } else {
        allowedSpdx.add(item)
      }
    }
  }
  if (!Array.isArray(value.dependencies)) {
    failures.push(`${LEDGER_PATH}: dependencies must be an array`)
    return { allowedSpdx, dependencies: [] }
  }
  const dependencies = []
  value.dependencies.forEach((entry, index) => {
    const label = `${LEDGER_PATH}: dependencies[${index}]`
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      failures.push(`${label}: entry must be an object`)
      return
    }
    if (typeof entry.ecosystem !== 'string' || !ALLOWED_ECOSYSTEMS.has(entry.ecosystem)) {
      failures.push(`${label}: ecosystem must be one of ${[...ALLOWED_ECOSYSTEMS].join(', ')}`)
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
    const evaluation = evaluateLicense(entry.license, allowedSpdx)
    if (!evaluation.ok) {
      failures.push(`${label} (${entry.name} ${entry.version}): ${evaluation.reason}`)
      return
    }
    dependencies.push({
      ecosystem: entry.ecosystem,
      name: entry.name.trim(),
      version: entry.version.trim(),
      license: entry.license.trim(),
    })
  })
  return { allowedSpdx, dependencies }
}

function findLedgerEntry(ledger, ecosystem, name, version) {
  return ledger.dependencies.find(entry =>
    entry.ecosystem === ecosystem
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

function parseGoModulePath(root, failures) {
  const goModPath = join(root, 'go.mod')
  if (!existsSync(goModPath)) return null
  const text = readFileSync(goModPath, 'utf8')
  const modulePaths = []
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.replace(/\/\/.*$/u, '').trim()
    const match = /^module\s+(?:"([^"]+)"|`([^`]+)`|([^\s]+))$/u.exec(line)
    if (match) modulePaths.push(match[1] ?? match[2] ?? match[3])
  }
  if (modulePaths.length === 0) {
    failures.push('go.mod: missing module declaration')
    return null
  }
  if (modulePaths.length > 1) {
    failures.push('go.mod: multiple module declarations are not allowed')
    return null
  }
  const modulePath = modulePaths[0]
  if (modulePath !== EXPECTED_MODULE_PREFIX) {
    failures.push(`go.mod: module path must be "${EXPECTED_MODULE_PREFIX}", got "${modulePath}"`)
  }
  return modulePath
}

function normalizeGoPackage(line) {
  const stripped = line.replace(/\s*\[[^\]]*\]\s*$/u, '').trim()
  const token = stripped.split(/\s+/u)[0] ?? ''
  return token.replace(/\.test$/u, '')
}

function matchesPackage(pkg, prefix) {
  return pkg === prefix || pkg.startsWith(`${prefix}/`)
}

function checkGoIsolation(root, modulePath, failures) {
  const rules = [
    {
      label: 'Relay',
      targets: ['./cmd/lighthop-relay/...', './internal/relay/...'],
      forbidden: [
        `${modulePath}/cmd/lighthop-server`,
        `${modulePath}/internal/server`,
        'database/sql',
        'modernc.org/sqlite',
        'github.com/jackc/pgx',
        'golang.org/x/crypto/argon2',
      ],
    },
    {
      label: 'Server',
      targets: ['./cmd/lighthop-server/...', './internal/server/...'],
      forbidden: [`${modulePath}/cmd/lighthop-relay`, `${modulePath}/internal/relay`],
    },
    {
      label: 'Wire',
      targets: ['./internal/wire/...'],
      forbidden: [
        `${modulePath}/internal/server`,
        `${modulePath}/internal/relay`,
        `${modulePath}/cmd/lighthop-server`,
        `${modulePath}/cmd/lighthop-relay`,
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
  for (const path of files) {
    if (basename(path).toLowerCase() !== 'nsh.json') continue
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
    for (const key of ['rust', 'root']) {
      if (Object.prototype.hasOwnProperty.call(manifest, key)) {
        failures.push(`${path}: "${key}" is not allowed; the app is pure TSX`)
      }
    }
    if (Object.prototype.hasOwnProperty.call(manifest, 'license')) {
      failures.push(`${path}: "license" key is not allowed in nsh.json`)
    }
  }
}

function checkOwnLicenses(root, files, failures) {
  const licensePath = join(root, 'LICENSE')
  if (!existsSync(licensePath)) {
    failures.push('LICENSE: root license file is missing')
  } else {
    const text = readFileSync(licensePath, 'utf8')
    const spdxLines = text.split(/\r?\n/u).filter(line => /SPDX-License-Identifier\s*:/iu.test(line))
    const expectedLine = `SPDX-License-Identifier: ${SELF_LICENSE}`
    if (spdxLines.length !== 1) {
      failures.push(`LICENSE: must contain exactly one "${expectedLine}" line, found ${spdxLines.length}`)
    } else if (spdxLines[0].trim() !== expectedLine) {
      failures.push(`LICENSE: SPDX-License-Identifier line must be exactly "${expectedLine}", got ${JSON.stringify(spdxLines[0].trim())}`)
    }
  }
  for (const path of files) {
    if (isInThirdParty(path) || basename(path).toLowerCase() !== 'package.json') continue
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
    if (manifest.license !== SELF_LICENSE) {
      failures.push(`${path}: "license" must be "${SELF_LICENSE}", got ${JSON.stringify(manifest.license)}`)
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

function appendLicenseList(target, items, label) {
  if (items.length === 0) {
    target.invalids.push(`${label} must not be empty`)
    return
  }
  const parts = []
  for (const item of items) {
    if (typeof item === 'string' && item.trim() !== '') {
      parts.push(item.trim())
    } else if (item && typeof item === 'object' && !Array.isArray(item) && typeof item.type === 'string' && item.type.trim() !== '') {
      parts.push(item.type.trim())
    } else {
      target.invalids.push(`${label} contains invalid entry`)
      return
    }
  }
  target.declarations.push({ expr: parts.join(' AND '), parts })
}

function extractLockfileLicenses(entry) {
  const result = { declarations: [], invalids: [] }
  if (Object.prototype.hasOwnProperty.call(entry, 'license') && entry.license !== undefined) {
    if (typeof entry.license === 'string') {
      result.declarations.push({ expr: entry.license })
    } else if (entry.license && typeof entry.license === 'object' && !Array.isArray(entry.license) && typeof entry.license.type === 'string') {
      result.declarations.push({ expr: entry.license.type })
    } else {
      result.invalids.push('license field must be a string')
    }
  }
  if (Object.prototype.hasOwnProperty.call(entry, 'licenses') && entry.licenses !== undefined) {
    if (typeof entry.licenses === 'string') {
      result.declarations.push({ expr: entry.licenses })
    } else if (Array.isArray(entry.licenses)) {
      appendLicenseList(result, entry.licenses, 'licenses array')
    } else {
      result.invalids.push('licenses field must be a string or array')
    }
  }
  return result
}

function validateStrictSelfLicenses(path, label, lockLicenses, failures) {
  let ok = true
  for (const invalid of lockLicenses.invalids) {
    failures.push(`${path}: ${label} has invalid license metadata: ${invalid}`)
    ok = false
  }
  for (const decl of lockLicenses.declarations) {
    const items = decl.parts ?? [decl.expr]
    for (const item of items) {
      if (item.trim() !== SELF_LICENSE) {
        failures.push(`${path}: ${label} lockfile license ${JSON.stringify(item)} rejected: must be "${SELF_LICENSE}"`)
        ok = false
      }
    }
  }
  return ok
}

function validateLockfileLicenses(path, label, pkg, ledger, ledgerEntry, failures) {
  for (const invalid of pkg.lockLicenses.invalids) {
    failures.push(`${path}: ${label} dependency ${pkg.name}@${pkg.version} has invalid license metadata: ${invalid}`)
  }
  for (const decl of pkg.lockLicenses.declarations) {
    let partFailed = false
    if (decl.parts && decl.parts.length > 1) {
      for (const part of decl.parts) {
        const partEval = evaluateLicense(part, ledger.allowedSpdx)
        if (!partEval.ok) {
          failures.push(`${path}: ${label} dependency ${pkg.name}@${pkg.version} lockfile license ${JSON.stringify(part)} rejected: ${partEval.reason}`)
          partFailed = true
        }
      }
    }
    if (partFailed) continue
    const evaluation = evaluateLicense(decl.expr, ledger.allowedSpdx)
    if (!evaluation.ok) {
      failures.push(`${path}: ${label} dependency ${pkg.name}@${pkg.version} lockfile license ${JSON.stringify(decl.expr)} rejected: ${evaluation.reason}`)
      continue
    }
    if (ledgerEntry !== undefined && decl.expr.trim() !== ledgerEntry.license) {
      failures.push(`${path}: ${label} dependency ${pkg.name}@${pkg.version} lockfile license ${JSON.stringify(decl.expr.trim())} does not match ledger license ${JSON.stringify(ledgerEntry.license)}`)
    }
  }
}

function validateLockfilePackage(path, label, pkg, ledger, failures) {
  const before = failures.length
  const ledgerEntry = findLedgerEntry(ledger, 'npm', pkg.name, pkg.version)
  if (ledgerEntry === undefined) {
    failures.push(`${path}: ${label} dependency ${pkg.name}@${pkg.version} is not registered in ${LEDGER_PATH}`)
  }
  validateLockfileLicenses(path, label, pkg, ledger, ledgerEntry, failures)
  return failures.length === before
}

function resolveLocalWorkspaceTarget(root, lockPath, rawTarget, repoFilesLower, requireScheme = false) {
  if (isInThirdParty(lockPath)) return null
  if (typeof rawTarget !== 'string') return null
  const target = rawTarget.trim()
  if (!target) return null
  let localTarget = target
  if (/^(?:file|link):/iu.test(target)) {
    localTarget = target.replace(/^(?:file|link):/iu, '')
    if (!localTarget || localTarget.startsWith('//')) return null
  } else if (requireScheme || /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(target)) {
    return null
  }
  if (isAbsolute(localTarget) || /^[A-Za-z]:/u.test(localTarget) || localTarget.includes('\\')) return null
  const lockDir = dirname(join(root, lockPath))
  const full = resolve(lockDir, localTarget)
  const rel = relative(root, full).split(sep).join('/').replace(/\/+$/u, '')
  if (!rel || rel === '..' || rel.startsWith('../') || isAbsolute(rel)) return null
  if (isInThirdParty(rel) || rel.toLowerCase().split('/').includes('node_modules')) {
    return null
  }
  const normalized = rel.toLowerCase()
  return repoFilesLower.has(`${normalized}/package.json`) ? normalized : null
}

function isLocalWorkspaceLink(root, lockPath, entry, repoFilesLower) {
  if (entry.link !== true || typeof entry.resolved !== 'string') return null
  return resolveLocalWorkspaceTarget(root, lockPath, entry.resolved, repoFilesLower, false)
}

function resolveDependencyWorkspaceLink(root, lockPath, entry, repoFilesLower) {
  if (typeof entry.version !== 'string') return null
  const target = resolveLocalWorkspaceTarget(root, lockPath, entry.version, repoFilesLower, true)
  if (target === null) return null
  if (Object.prototype.hasOwnProperty.call(entry, 'resolved') && entry.resolved !== undefined) {
    if (typeof entry.resolved !== 'string') return null
    const resolvedTarget = resolveLocalWorkspaceTarget(root, lockPath, entry.resolved, repoFilesLower, false)
    if (resolvedTarget !== target) return null
  }
  return target
}

function resolveWorkspacePackageKey(root, lockPath, key, repoFilesLower) {
  if (typeof key !== 'string' || !key || key !== key.trim()) return null
  if (/^(?:file|link):/iu.test(key)) return null
  return isLocalWorkspaceLink(root, lockPath, { link: true, resolved: key }, repoFilesLower)
}

function collectEntryDeclaredDeps(path, ownerLabel, declDirAbs, entry, declaredDeps, failures) {
  let ok = true
  for (const field of NPM_DEP_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(entry, field) || entry[field] === undefined) continue
    const section = entry[field]
    if (typeof section !== 'object' || section === null || Array.isArray(section)) {
      failures.push(`${path}: ${ownerLabel} "${field}" must be a JSON object`)
      ok = false
      continue
    }
    for (const depName of Object.keys(section)) {
      declaredDeps.push({ ownerLabel, declDirAbs, depName })
    }
  }
  return ok
}

function findNodeModulesMarkerIndex(key) {
  const segments = key.split('/')
  let lastIndex = -1
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i]
    if (segment === 'node_modules') {
      lastIndex = i
    } else if (segment.toLowerCase() === 'node_modules') {
      return -1
    }
  }
  if (lastIndex === -1 || lastIndex === segments.length - 1) return -1
  let offset = 0
  for (let i = 0; i < lastIndex; i++) {
    offset += segments[i].length + 1
  }
  return offset
}

function isInsideOrEqualDir(baseAbs, targetAbs) {
  const rel = relative(baseAbs.toLowerCase(), targetAbs.toLowerCase()).split(sep).join('/')
  return rel === '' || (rel !== '..' && !rel.startsWith('../') && !isAbsolute(rel))
}

function canResolveLockedDep(root, lockDir, validPackageKeys, declDirAbs, depName, stopDirAbs = root) {
  const rootAbs = resolve(root)
  const lockDirAbs = resolve(lockDir)
  const stopAbs = resolve(stopDirAbs)
  if (!isInsideOrEqualDir(rootAbs, stopAbs)) return false
  let curAbs = resolve(declDirAbs)
  if (!isInsideOrEqualDir(rootAbs, curAbs) || !isInsideOrEqualDir(stopAbs, curAbs)) return false
  while (true) {
    const relToLock = curAbs.toLowerCase() === lockDirAbs.toLowerCase()
      ? ''
      : relative(lockDirAbs, curAbs).split(sep).join('/')
    const candidateKey = relToLock ? `${relToLock}/node_modules/${depName}` : `node_modules/${depName}`
    if (validPackageKeys.has(candidateKey)) return true
    if (curAbs.toLowerCase() === stopAbs.toLowerCase()) return false
    const parentAbs = dirname(curAbs)
    if (parentAbs === curAbs || !isInsideOrEqualDir(stopAbs, parentAbs)) return false
    curAbs = parentAbs
  }
}

function matchesPackagesWorkspaceLink(packagesByKey, prefixes, name, target) {
  for (let i = prefixes.length - 1; i >= 0; i--) {
    const candidateKey = `${prefixes[i]}node_modules/${name}`
    if (packagesByKey.has(candidateKey)) {
      return packagesByKey.get(candidateKey) === target
    }
  }
  return false
}

function scanPackageLock(root, path, repoFilesLower, ledger, failures) {
  const validPackageKeys = new Set()
  let lock
  try {
    lock = JSON.parse(readFileSync(join(root, path), 'utf8'))
  } catch (error) {
    failures.push(`${path}: invalid JSON: ${error.message}`)
    return validPackageKeys
  }
  if (typeof lock !== 'object' || lock === null || Array.isArray(lock)) {
    failures.push(`${path}: must be a JSON object`)
    return validPackageKeys
  }
  if (!SUPPORTED_NPM_LOCKFILE_VERSIONS.has(lock.lockfileVersion)) {
    failures.push(`${path}: unsupported lockfileVersion ${JSON.stringify(lock.lockfileVersion)}; only lockfileVersion 2 or 3 is allowed`)
  }
  const lockDir = dirname(join(root, path))
  const entries = []
  const packagesByKey = new Map()
  const invalidWorkspaceTargets = new Set()
  const declaredLockfileDeps = []
  const hasPackages = Object.prototype.hasOwnProperty.call(lock, 'packages')
    && typeof lock.packages === 'object'
    && lock.packages !== null
    && !Array.isArray(lock.packages)
  if (!hasPackages) {
    failures.push(`${path}: "packages" must be a JSON object`)
  } else {
    const marker = 'node_modules/'
    const nodeModulesEntries = []
    for (const [key, entry] of Object.entries(lock.packages)) {
      if (key === '') {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          failures.push(`${path}: npm root package ("") entry must be an object`)
          continue
        }
        const rootLicenses = extractLockfileLicenses(entry)
        if (isInThirdParty(path)) {
          validateLockfileLicenses(
            path,
            'npm root',
            { name: '<root>', version: '""', lockLicenses: rootLicenses },
            ledger,
            undefined,
            failures,
          )
        } else {
          validateStrictSelfLicenses(path, 'npm root package ("")', rootLicenses, failures)
        }
        collectEntryDeclaredDeps(path, 'npm root package ("")', lockDir, entry, declaredLockfileDeps, failures)
        continue
      }
      const index = findNodeModulesMarkerIndex(key)
      if (index !== -1) {
        nodeModulesEntries.push([key, entry, index])
        continue
      }
      const workspaceTarget = resolveWorkspacePackageKey(root, path, key, repoFilesLower)
      if (workspaceTarget === null) {
        failures.push(`${path}: npm workspace target ${JSON.stringify(key)} is not an allowed local workspace package`)
        continue
      }
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        invalidWorkspaceTargets.add(workspaceTarget)
        failures.push(`${path}: npm workspace target ${JSON.stringify(key)} entry must be an object`)
        continue
      }
      const ownerLabel = `npm workspace target ${JSON.stringify(key)}`
      if (entry.link === true) {
        invalidWorkspaceTargets.add(workspaceTarget)
        failures.push(`${path}: ${ownerLabel} must not set "link": true`)
      }
      if (Object.prototype.hasOwnProperty.call(entry, 'resolved') && entry.resolved !== undefined) {
        const resolvedTarget = resolveLocalWorkspaceTarget(root, path, entry.resolved, repoFilesLower, false)
        if (resolvedTarget !== workspaceTarget) {
          invalidWorkspaceTargets.add(workspaceTarget)
          failures.push(`${path}: ${ownerLabel} has unexpected resolved target ${JSON.stringify(entry.resolved)}`)
        }
      }
      const licenseOk = validateStrictSelfLicenses(path, ownerLabel, extractLockfileLicenses(entry), failures)
      const declDirAbs = resolve(lockDir, key)
      const depsOk = collectEntryDeclaredDeps(path, ownerLabel, declDirAbs, entry, declaredLockfileDeps, failures)
      if (!licenseOk || !depsOk) {
        invalidWorkspaceTargets.add(workspaceTarget)
      }
    }

    for (const [key, entry, index] of nodeModulesEntries) {
      const name = key.slice(index + marker.length)
      if (!name) {
        failures.push(`${path}: npm package key ${JSON.stringify(key)} has an empty package name`)
        continue
      }
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        packagesByKey.set(key, null)
        failures.push(`${path}: npm dependency "${name}" (${key}) entry must be an object`)
        continue
      }
      const workspaceTarget = isLocalWorkspaceLink(root, path, entry, repoFilesLower)
      if (workspaceTarget !== null && !invalidWorkspaceTargets.has(workspaceTarget)) {
        const linkLicensesOk = validateStrictSelfLicenses(
          path,
          `npm workspace link "${name}" (${key})`,
          extractLockfileLicenses(entry),
          failures,
        )
        packagesByKey.set(key, linkLicensesOk ? workspaceTarget : null)
        if (linkLicensesOk) {
          validPackageKeys.add(key)
        }
        continue
      }
      packagesByKey.set(key, null)
      const rawVersion = typeof entry.version === 'string' ? entry.version.trim() : ''
      const rawResolved = typeof entry.resolved === 'string' ? entry.resolved.trim() : ''
      const version = rawVersion || rawResolved
      if (!version) {
        failures.push(`${path}: npm dependency "${name}" (${key}) is missing both version and resolved`)
        continue
      }
      entries.push({ key, name, version, lockLicenses: extractLockfileLicenses(entry) })
    }
  }
  if (Object.prototype.hasOwnProperty.call(lock, 'dependencies') && lock.dependencies !== undefined) {
    if (typeof lock.dependencies !== 'object' || lock.dependencies === null || Array.isArray(lock.dependencies)) {
      failures.push(`${path}: "dependencies" must be a JSON object`)
    } else {
      const walk = (dependencies, prefixes = ['']) => {
        const prefix = prefixes[prefixes.length - 1]
        for (const [name, entry] of Object.entries(dependencies)) {
          if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
            failures.push(`${path}: npm dependency "${name}" entry must be an object`)
            continue
          }
          const expectedKey = `${prefix}node_modules/${name}`
          const rawVersion = typeof entry.version === 'string' ? entry.version.trim() : ''
          const rawResolved = typeof entry.resolved === 'string' ? entry.resolved.trim() : ''
          const version = rawVersion || rawResolved
          const workspaceTarget = resolveDependencyWorkspaceLink(root, path, entry, repoFilesLower)
          if (
            workspaceTarget !== null
            && !invalidWorkspaceTargets.has(workspaceTarget)
            && matchesPackagesWorkspaceLink(packagesByKey, prefixes, name, workspaceTarget)
          ) {
            validateStrictSelfLicenses(
              path,
              `npm dependency ${name}@${rawVersion}`,
              extractLockfileLicenses(entry),
              failures,
            )
          } else if (!version) {
            failures.push(`${path}: npm dependency "${name}" is missing both version and resolved`)
          } else {
            entries.push({ key: null, name, version, lockLicenses: extractLockfileLicenses(entry) })
          }
          if (Object.prototype.hasOwnProperty.call(entry, 'dependencies') && entry.dependencies !== undefined) {
            if (typeof entry.dependencies !== 'object' || entry.dependencies === null || Array.isArray(entry.dependencies)) {
              failures.push(`${path}: npm dependency "${name}" nested "dependencies" must be a JSON object`)
            } else {
              walk(entry.dependencies, [...prefixes, `${expectedKey}/`])
            }
          }
        }
      }
      walk(lock.dependencies)
    }
  }
  for (const pkg of entries) {
    const ok = validateLockfilePackage(path, 'npm', pkg, ledger, failures)
    if (ok && pkg.key !== null) {
      validPackageKeys.add(pkg.key)
    }
  }
  const stopDirAbs = isInThirdParty(path) ? lockDir : root
  for (const { ownerLabel, declDirAbs, depName } of declaredLockfileDeps) {
    if (!canResolveLockedDep(root, lockDir, validPackageKeys, declDirAbs, depName, stopDirAbs)) {
      failures.push(`${path}: ${ownerLabel} declares npm dependency "${depName}" that is not tracked in lockfile`)
    }
  }
  return validPackageKeys
}

function checkNpmDependencies(root, files, ledger, failures) {
  const repoFilesLower = new Set(files.map(file => file.toLowerCase()))

  for (const path of files) {
    const name = basename(path).toLowerCase()
    if (UNSUPPORTED_LOCKFILES.has(name)) {
      failures.push(`${path}: unsupported lockfile "${name}" is not allowed; use standard JSON package-lock.json`)
    }
  }

  const lockPackagesByFile = new Map()
  for (const path of files) {
    if (basename(path).toLowerCase() === 'package-lock.json') {
      lockPackagesByFile.set(path, scanPackageLock(root, path, repoFilesLower, ledger, failures))
    }
  }

  for (const path of files) {
    if (basename(path).toLowerCase() !== 'package.json') continue
    let manifest
    try {
      manifest = JSON.parse(readFileSync(join(root, path), 'utf8'))
    } catch (error) {
      if (isInThirdParty(path)) {
        failures.push(`${path}: invalid JSON: ${error.message}`)
      }
      continue
    }
    if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) {
      if (isInThirdParty(path)) {
        failures.push(`${path}: must be a JSON object`)
      }
      continue
    }

    const declared = new Set()
    for (const field of NPM_DEP_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(manifest, field) || manifest[field] === undefined) continue
      const section = manifest[field]
      if (typeof section !== 'object' || section === null || Array.isArray(section)) {
        failures.push(`${path}: "${field}" must be a JSON object`)
        continue
      }
      for (const depName of Object.keys(section)) {
        declared.add(depName)
      }
    }
    if (declared.size === 0) continue

    const dir = posixDirname(path)
    const candidateKeys = new Set([
      (dir ? `${dir}/package-lock.json` : 'package-lock.json').toLowerCase(),
    ])
    if (!isInThirdParty(path)) {
      candidateKeys.add('package-lock.json')
    }
    const companionLocks = [...lockPackagesByFile.keys()].filter(lockPath => candidateKeys.has(lockPath.toLowerCase()))
    if (companionLocks.length === 0) {
      failures.push(`${path}: declares npm dependencies (${[...declared].sort().join(', ')}) without a companion package-lock.json`)
      continue
    }

    const declDirAbs = dirname(join(root, path))
    for (const depName of [...declared].sort()) {
      const resolved = companionLocks.some((lockPath) => {
        const lockDir = dirname(join(root, lockPath))
        const stopDirAbs = isInThirdParty(lockPath) ? lockDir : root
        return canResolveLockedDep(root, lockDir, lockPackagesByFile.get(lockPath), declDirAbs, depName, stopDirAbs)
      })
      if (!resolved) {
        failures.push(`${path}: declared npm dependency "${depName}" is not tracked in companion lockfile (${companionLocks.join(', ')})`)
      }
    }
  }
}

function stripCmakeComments(text) {
  let out = ''
  let inQuotes = false
  let i = 0
  while (i < text.length) {
    const ch = text[i]
    if (inQuotes) {
      if (ch === '\\' && i + 1 < text.length) {
        out += ch + text[i + 1]
        i += 2
        continue
      }
      if (ch === '"') inQuotes = false
      out += ch
      i++
      continue
    }
    if (ch === '"') {
      inQuotes = true
      out += ch
      i++
      continue
    }
    if (ch === '#') {
      const bracketMatch = /^\[(=*)\[/u.exec(text.slice(i + 1))
      if (bracketMatch) {
        const closing = `]${bracketMatch[1]}]`
        const closeIndex = text.indexOf(closing, i + 1 + bracketMatch[0].length)
        if (closeIndex === -1) break
        out += ' '
        i = closeIndex + closing.length
        continue
      }
      while (i < text.length && text[i] !== '\n') i++
      continue
    }
    out += ch
    i++
  }
  return out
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
    const text = stripCmakeComments(readFileSync(join(root, path), 'utf8'))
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
    if (!path.toLowerCase().startsWith('third_party/')) continue
    if (!path.startsWith('third_party/')) {
      failures.push(`${path}: third_party directory must use lowercase "third_party/"`)
    }
    const rest = path.slice('third_party/'.length)
    const slash = rest.indexOf('/')
    if (slash === -1) {
      if (!ALLOWED_THIRD_PARTY_ROOT_FILES.has(rest)) {
        failures.push(`${path}: bare files directly under third_party/ are not allowed; place third-party code in a registered third_party/<name>/ directory`)
      }
      continue
    }
    if (slash > 0) directories.add(rest.slice(0, slash))
  }
  for (const name of [...directories].sort()) {
    const entry = ledger.dependencies.find(item => item.ecosystem === 'third_party' && item.name === name)
    if (entry === undefined) {
      failures.push(`third_party/${name}: third_party dependency is not registered in ${LEDGER_PATH}`)
    }
  }
}

const FORBIDDEN_MOBILE_TOKENS = [
  'FOREGROUND_SERVICE_MEDIA_PROJECTION',
  'BIND_ACCESSIBILITY_SERVICE',
  'RPBroadcastSampleHandler',
]

function checkMobileControllerOnlyBoundaries(root, files, failures) {
  for (const path of files) {
    if (!path.startsWith('mobile/')) continue
    const full = join(root, path)
    let text
    try {
      const st = statSync(full)
      if (st.size > 2 * 1024 * 1024) continue
      text = readFileSync(full, 'utf8')
    } catch {
      continue
    }
    for (const token of FORBIDDEN_MOBILE_TOKENS) {
      if (text.includes(token)) {
        failures.push(`${path}: forbidden host permission/extension token "${token}" in mobile controller-only host`)
      }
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
  const { files, symlinks } = listRepositoryFiles(root)
  const failures = []
  checkSymlinks(symlinks, failures)
  const ledger = loadLedger(root, failures)
  checkGoModuleUniqueness(files, failures)
  const modulePath = parseGoModulePath(root, failures)
  if (modulePath !== null) checkGoIsolation(root, modulePath, failures)
  checkNoRust(root, files, failures)
  checkOwnLicenses(root, files, failures)
  checkGoDependencies(root, ledger, failures)
  checkNpmDependencies(root, files, ledger, failures)
  checkCmakeDependencies(root, files, ledger, failures)
  checkThirdParty(files, ledger, failures)
  checkMobileControllerOnlyBoundaries(root, files, failures)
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
