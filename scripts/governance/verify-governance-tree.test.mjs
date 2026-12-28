import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT_PATH = resolve(dirname(fileURLToPath(import.meta.url)), 'verify-governance-tree.mjs')

function writeFixture(root, relPath, content) {
  const full = join(root, relPath)
  mkdirSync(dirname(full), { recursive: true })
  writeFileSync(full, content, 'utf8')
}

function git(root, args) {
  execFileSync('git', args, { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] })
}

function createRepoSandbox() {
  const root = mkdtempSync(join(tmpdir(), 'lighthop-gov-tree-'))
  writeFixture(root, 'AGENTS.md', '# Agents\n')
  writeFixture(root, 'CLAUDE.md', '@AGENTS.md\n')
  writeFixture(root, 'core/CMakeLists.txt', 'find_package(Threads REQUIRED)\n')
  writeFixture(root, 'core/cmake/dependencies.cmake', 'include(FetchContent)\n')
  git(root, ['init', '-b', 'main'])
  git(root, ['config', 'user.email', 'test@example.com'])
  git(root, ['config', 'user.name', 'Test'])
  git(root, ['add', '.'])
  git(root, ['commit', '-m', 'base'])
  return root
}

function runGate(root, extraArgs = []) {
  const result = spawnSync(process.execPath, [SCRIPT_PATH, '--root', root, '--base', 'main', ...extraArgs], {
    encoding: 'utf8',
  })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

function withRepo(fn) {
  const root = createRepoSandbox()
  try {
    fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('new dependency in core/CMakeLists.txt fails without an Agent Note and passes with one', () => {
  withRepo((root) => {
    writeFixture(root, 'core/CMakeLists.txt', 'find_package(Threads REQUIRED)\nfind_library(DEMO_LIB demo REQUIRED)\n')
    const failRes = runGate(root)
    assert.equal(failRes.status, 1)
    assert.match(failRes.stderr, /core\/CMakeLists\.txt: demo/u)

    writeFixture(root, '.agents/notes/implemented/deps/2026-12-28-add-demo.md', '# Add demo\n')
    const passRes = runGate(root)
    assert.equal(passRes.status, 0, passRes.stderr)
  })
})

test('new dependency in core/cmake/dependencies.cmake fails without an Agent Note and passes with one', () => {
  withRepo((root) => {
    writeFixture(
      root,
      'core/cmake/dependencies.cmake',
      'include(FetchContent)\nFetchContent_Declare(fmt URL https://example.com/fmt.tar.gz)\n',
    )
    const failRes = runGate(root)
    assert.equal(failRes.status, 1)
    assert.match(failRes.stderr, /core\/cmake\/dependencies\.cmake: fmt/u)

    writeFixture(root, '.agents/notes/proposed/deps/2026-12-28-add-fmt.md', '# Add fmt\n')
    const passRes = runGate(root)
    assert.equal(passRes.status, 0, passRes.stderr)
  })
})

test('non-dependency edit to core/CMakeLists.txt does not require an Agent Note', () => {
  withRepo((root) => {
    writeFixture(root, 'core/CMakeLists.txt', 'find_package(Threads REQUIRED)\nset(LIGHTHOP_CORE_VERSION "")\n')
    const res = runGate(root)
    assert.equal(res.status, 0, res.stderr)
  })
})
