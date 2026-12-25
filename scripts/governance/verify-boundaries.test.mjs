import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT_PATH = resolve(dirname(fileURLToPath(import.meta.url)), 'verify-boundaries.mjs')

const DEFAULT_LEDGER = {
  allowed_spdx: ['MIT', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Apache-2.0', '0BSD', 'CC0-1.0', 'Unlicense'],
  dependencies: [],
}

function writeFixture(root, relPath, content) {
  const full = join(root, relPath)
  mkdirSync(dirname(full), { recursive: true })
  writeFileSync(full, content, 'utf8')
}

function createSandbox(customize = () => {}) {
  const root = mkdtempSync(join(tmpdir(), 'lighthop-boundaries-'))
  writeFixture(root, 'LICENSE', 'MIT + NO CLAUDE License (MITNC-1.0)\nSPDX-License-Identifier: LicenseRef-MITNC-1.0\n')
  writeFixture(root, 'go.mod', 'module github.com/hewenyu/lighthop\n\ngo 1.21\n')
  writeFixture(root, 'internal/wire/wire.go', 'package wire\n')
  writeFixture(root, 'internal/server/server.go', 'package server\n\nimport _ "github.com/hewenyu/lighthop/internal/wire"\n')
  writeFixture(root, 'cmd/lighthop-server/main.go', 'package main\n\nimport _ "github.com/hewenyu/lighthop/internal/server"\n\nfunc main() {}\n')
  writeFixture(root, 'internal/relay/relay.go', 'package relay\n\nimport _ "github.com/hewenyu/lighthop/internal/wire"\n')
  writeFixture(root, 'cmd/lighthop-relay/main.go', 'package main\n\nimport _ "github.com/hewenyu/lighthop/internal/relay"\n\nfunc main() {}\n')
  writeFixture(root, 'app/nsh.json', JSON.stringify({ name: 'Lighthop', id: 'io.github.hewenyu.lighthop', version: '1.0.0', build: 1 }, null, 2))
  writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify(DEFAULT_LEDGER, null, 2))
  customize(root)
  return root
}

function runGate(root) {
  const result = spawnSync(process.execPath, [SCRIPT_PATH, '--root', root], { encoding: 'utf8' })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

function withSandbox(customize, fn) {
  const root = createSandbox(customize)
  try {
    fn(root, runGate(root))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('valid baseline repository passes', () => {
  withSandbox(() => {}, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('narrowed allowed_spdx in ledger is enforced and empty allowed_spdx is rejected', () => {
  withSandbox((root) => {
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      allowed_spdx: ['MIT'],
      dependencies: [{ ecosystem: 'cmake', name: 'fmt', version: 'v10.0.0', license: 'Apache-2.0' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /Apache-2\.0.*not in allowed_spdx/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      allowed_spdx: ['MIT'],
      dependencies: [{ ecosystem: 'cmake', name: 'fmt', version: 'v10.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      allowed_spdx: [],
      dependencies: [],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /allowed_spdx must be a non-empty array/u)
  })
})

test('ecosystem must be explicit and exact', () => {
  withSandbox((root) => {
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ name: 'fmt', version: 'v10.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /ecosystem must be one of/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'fmt', version: 'v10.0.0', license: 'MIT' }],
    }))
    writeFixture(root, 'core/CMakeLists.txt', 'FetchContent_Declare(fmt GIT_TAG v10.0.0)\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /CMake dependency fmt@v10\.0\.0 is not registered/u)
  })
})

test('SPDX expression grammar accepts valid compound expressions and rejects malformed or copyleft ones', () => {
  for (const validExpr of ['MIT', 'MIT OR Apache-2.0', '((MIT OR BSD-3-Clause) AND ISC)']) {
    withSandbox((root) => {
      writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
        ...DEFAULT_LEDGER,
        dependencies: [{ ecosystem: 'cmake', name: 'demo', version: '1.0.0', license: validExpr }],
      }))
    }, (_root, res) => {
      assert.equal(res.status, 0, `expected "${validExpr}" to pass: ${res.stderr}`)
    })
  }

  const invalidExprs = [
    'MIT/Apache-2.0',
    'MIT; Apache-2.0',
    '((MIT OR',
    '()',
    'MIT AND',
    'AND MIT',
    'MIT AND OR ISC',
    'MIT Apache-2.0',
    'MIT)',
    'MIT OR GPL-3.0-only',
    'LGPL-2.1-only',
    'MPL-2.0',
    'AGPL-3.0-only',
    'SSPL-1.0',
  ]
  for (const expr of invalidExprs) {
    withSandbox((root) => {
      writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
        ...DEFAULT_LEDGER,
        dependencies: [{ ecosystem: 'cmake', name: 'demo', version: '1.0.0', license: expr }],
      }))
    }, (_root, res) => {
      assert.equal(res.status, 1, `expected "${expr}" to fail`)
    })
  }
})

test('npm package.json requires package-lock.json, forbids pnpm/yarn/bun locks, and tracks declared deps', () => {
  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { leftpad: '^1.0.0' },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /without a companion package-lock\.json/u)
  })

  for (const lockName of ['pnpm-lock.yaml', 'PNPM-LOCK.YAML', 'pnpm-workspace.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'npm-shrinkwrap.json', 'NPM-SHRINKWRAP.JSON']) {
    withSandbox((root) => {
      writeFixture(root, `app/${lockName}`, '')
    }, (_root, res) => {
      assert.equal(res.status, 1)
      assert.match(res.stderr, /unsupported lockfile/u)
    })
  }

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/pnpm-lock.yaml', 'lockfileVersion: "9.0"\npackages: {}\n')
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/demo\/pnpm-lock\.yaml: unsupported lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      devDependencies: { ghost: '^1.0.0' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /declared npm dependency "ghost" is not tracked/u)
  })
})

test('package-lock.json handles resolved-only entries and enforces lockfile license consistency', () => {
  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { gitdep: 'git+https://example.com/gitdep.git#abc123' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/gitdep': { resolved: 'git+https://example.com/gitdep.git#abc123' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /gitdep@git\+https:\/\/example\.com\/gitdep\.git#abc123 is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { gitdep: 'git+https://example.com/gitdep.git#abc123' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/gitdep': { resolved: 'git+https://example.com/gitdep.git#abc123', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'gitdep', version: 'git+https://example.com/gitdep.git#abc123', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/broken': {} },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /missing both version and resolved/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/evil': { version: '1.0.0', license: 'GPL-3.0-only' } },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'evil', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/mismatch': { version: '1.0.0', license: 'Apache-2.0' } },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'mismatch', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /does not match ledger license/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/fake-link': { link: true, resolved: 'https://example.com/evil.tgz' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /fake-link@https:\/\/example\.com\/evil\.tgz is not registered/u)
  })
})

test('root LICENSE requires a single exact SPDX-License-Identifier line', () => {
  withSandbox((root) => {
    writeFixture(root, 'LICENSE', 'SPDX-License-Identifier: LicenseRef-MITNC-1.0 OR GPL-3.0-only\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /must be exactly/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'LICENSE', 'SPDX-License-Identifier: LicenseRef-MITNC-1.0\nSPDX-License-Identifier: MIT\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /exactly one/u)
  })
})

test('all nsh.json files (case-insensitive, including third_party) forbid rust, root, and license keys', () => {
  for (const key of ['rust', 'root', 'license']) {
    withSandbox((root) => {
      writeFixture(root, 'tools/nsh.json', JSON.stringify({ name: 'Tool', [key]: 'x' }))
    }, (_root, res) => {
      assert.equal(res.status, 1)
      assert.match(res.stderr, new RegExp(`tools/nsh\\.json: "${key}"`, 'u'))
    })

    withSandbox((root) => {
      writeFixture(root, 'tools/NSH.json', JSON.stringify({ name: 'Tool', [key]: 'x' }))
    }, (_root, res) => {
      assert.equal(res.status, 1)
      assert.match(res.stderr, new RegExp(`tools/NSH\\.json: "${key}"`, 'u'))
    })

    withSandbox((root) => {
      writeFixture(root, 'third_party/demo/nsh.json', JSON.stringify({ name: 'Demo', [key]: 'x' }))
      writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
        ...DEFAULT_LEDGER,
        dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
      }))
    }, (_root, res) => {
      assert.equal(res.status, 1)
      assert.match(res.stderr, new RegExp(`third_party/demo/nsh\\.json: "${key}"`, 'u'))
    })
  }
})

test('case-insensitive package.json enforces own license and companion lockfile tracking', () => {
  withSandbox((root) => {
    writeFixture(root, 'tools/PACKAGE.JSON', JSON.stringify({ name: 'tool', license: 'MIT' }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /tools\/PACKAGE\.JSON: "license" must be "LicenseRef-MITNC-1\.0"/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'tools/PACKAGE.JSON', JSON.stringify({
      name: 'tool',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { ghost: '^1.0.0' },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /tools\/PACKAGE\.JSON: declares npm dependencies.*without a companion/u)
  })
})

test('package-lock.json v2 scans both packages and dependencies tables without short-circuiting', () => {
  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/dual': { version: '1.0.0', license: 'MIT' },
      },
      dependencies: {
        dual: { version: '1.0.0', licenses: ['GPL-3.0-only'] },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'dual', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/good': { version: '1.0.0', license: 'MIT' },
      },
      dependencies: {
        good: {
          version: '1.0.0',
          license: 'MIT',
          dependencies: {
            nested_evil: { version: '2.0.0', license: 'GPL-3.0-only' },
          },
        },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'good', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /nested_evil@2\.0\.0 is not registered/u)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/good': { version: '1.0.0', license: 'MIT' },
      },
      dependencies: {
        good: { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'good', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('package-lock.json validates both license and licenses when both are present', () => {
  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/dual': { version: '1.0.0', license: 'MIT', licenses: ['GPL-3.0-only'] },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'dual', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/dual': { version: '1.0.0', license: 'MIT', licenses: ['Apache-2.0'] },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'dual', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /"Apache-2\.0" does not match ledger license "MIT"/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/dual': { version: '1.0.0', license: 'MIT', licenses: ['MIT'] },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'dual', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('package.json declared dependencies must exist in companion lockfile even if ledger has same name, and local links resolve relative to lockfile dir', () => {
  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { stale: '^2.0.0' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'stale', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /declared npm dependency "stale" is not tracked in companion lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:../shared' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:../shared' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: 'file:../shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'packages/shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: 'packages/shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /shared@packages\/shared is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/escape': { link: true, resolved: '../../outside' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /escape@\.\.\/\.\.\/outside is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'Third_Party/demo/package.json', JSON.stringify({ name: 'demo', license: 'MIT' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/sneaky': { link: true, resolved: '../Third_Party/demo' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /sneaky@\.\.\/Third_Party\/demo is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'foo/NODE_MODULES/bar/package.json', JSON.stringify({ name: 'bar', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/nm': { link: true, resolved: '../foo/NODE_MODULES/bar' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /nm@\.\.\/foo\/NODE_MODULES\/bar is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/package.json', JSON.stringify({ name: 'demo', license: 'MIT' }))
    symlinkSync(
      join(root, 'third_party/demo'),
      join(root, 'linked_dir'),
      process.platform === 'win32' ? 'junction' : 'dir',
    )
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/symdir': { link: true, resolved: '../linked_dir' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /symdir@\.\.\/linked_dir is not registered/u)
  })
})

test('third_party excludes own-license checks, rejects bare files, checks registered subdirs, and enforces npm lockfiles', () => {
  withSandbox((root) => {
    writeFixture(root, 'third_party/README.md', '# Third-party\n')
    writeFixture(root, 'third_party/zlib/package.json', JSON.stringify({ name: 'zlib', license: 'MIT' }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'zlib', version: '1.3.1', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/foo.h', '#pragma once\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /bare files directly under third_party\//u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/unlisted/lib.h', '#pragma once\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/unlisted: third_party dependency is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/Package.json', JSON.stringify({
      name: 'demo',
      license: 'MIT',
      dependencies: { secret: '^1.0.0' },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/demo\/Package\.json: declares npm dependencies.*without a companion package-lock\.json/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/Package.json', JSON.stringify({
      name: 'demo',
      license: 'MIT',
      dependencies: { secret: '^1.0.0' },
    }))
    writeFixture(root, 'third_party/demo/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/secret': { version: '1.0.0', license: 'GPL-3.0-only' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [
        { ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' },
        { ecosystem: 'npm', name: 'secret', version: '1.0.0', license: 'MIT' },
      ],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/demo\/package-lock\.json:.*GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/Package.json', JSON.stringify({
      name: 'demo',
      license: 'MIT',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'third_party/demo/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [
        { ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' },
        { ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' },
      ],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('CMake scanner strips line and bracket comments without stripping # inside quotes', () => {
  withSandbox((root) => {
    writeFixture(root, 'core/CMakeLists.txt', [
      '# FetchContent_Declare(commented_out GIT_TAG v1.0.0)',
      '#[[',
      'FetchContent_Declare(block_commented GIT_TAG v2.0.0)',
      ']]',
      '#[=[ ExternalProject_Add(eq_commented URL https://example.com/a.tgz) ]=]',
    ].join('\n'))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'core/CMakeLists.txt', 'FetchContent_Declare(reallib URL "https://example.com/lib.tgz#v1")\n')
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'cmake', name: 'reallib', version: 'https://example.com/lib.tgz#v1', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('package-lock.json v2 hybrid lockfile exempts verified local workspace links in dependencies while enforcing licenses, path consistency, and nested deps', () => {
  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0', shared: 'file:../shared' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
      dependencies: {
        helper: { version: '1.0.0' },
        shared: { version: 'file:../shared' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'link:../shared' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
      dependencies: {
        shared: { version: 'link:../shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
      dependencies: {
        helper: { version: '1.0.0' },
        shared: { version: 'file:../shared', licenses: ['GPL-3.0-only'] },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'Third_Party/demo/package.json', JSON.stringify({ name: 'demo', license: 'MIT' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
      dependencies: {
        helper: { version: '1.0.0' },
        shared: { version: 'file:../Third_Party/demo' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [
        { ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' },
        { ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' },
      ],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /shared@file:\.\.\/Third_Party\/demo is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'other_shared/package.json', JSON.stringify({ name: 'other_shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: '../other_shared' },
      },
      dependencies: {
        shared: { version: 'file:../shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /shared@file:\.\.\/shared is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': {},
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
      dependencies: {
        shared: {
          version: 'file:../shared',
          dependencies: {
            nested_evil: { version: '2.0.0', license: 'GPL-3.0-only' },
          },
        },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /nested_evil@2\.0\.0 is not registered/u)
    assert.match(res.stderr, /GPL-3\.0-only.*rejected/u)
  })
})

test('git-tracked and untracked symlinks matching unsupported lockfiles, Rust, governed manifests, or third_party are rejected', (t) => {
  const tryFileSymlink = (target, linkPath) => {
    try {
      symlinkSync(target, linkPath, 'file')
      return true
    } catch (error) {
      if (process.platform === 'win32' && error.code === 'EPERM') return false
      throw error
    }
  }

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    mkdirSync(join(root, 'third_party'), { recursive: true })
    symlinkSync(
      join(root, 'shared'),
      join(root, 'third_party/linked'),
      process.platform === 'win32' ? 'junction' : 'dir',
    )
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/linked: symlink under third_party\/ is not allowed/u)
  })

  let canCreateFileSymlink = true
  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }))
    const init = spawnSync('git', ['init'], { cwd: root, encoding: 'utf8' })
    assert.equal(init.status, 0, init.stderr)
    const config = spawnSync('git', ['config', 'core.symlinks', 'true'], { cwd: root, encoding: 'utf8' })
    assert.equal(config.status, 0, config.stderr)
    if (!tryFileSymlink('package-lock.json', join(root, 'app/PnPm-LoCk.YaMl'))) {
      canCreateFileSymlink = false
      return
    }
    tryFileSymlink('package-lock.json', join(root, 'app/npm-shrinkwrap.json'))
    const add = spawnSync('git', ['add', '-A'], { cwd: root, encoding: 'utf8' })
    assert.equal(add.status, 0, add.stderr)
    const stage = spawnSync('git', ['ls-files', '--stage', '--', 'app/PnPm-LoCk.YaMl', 'app/npm-shrinkwrap.json'], { cwd: root, encoding: 'utf8' })
    assert.equal(stage.status, 0, stage.stderr)
    assert.match(stage.stdout, /^120000 .*app\/PnPm-LoCk\.YaMl$/mu)
    assert.match(stage.stdout, /^120000 .*app\/npm-shrinkwrap\.json$/mu)
  }, (_root, res) => {
    if (!canCreateFileSymlink) {
      t.diagnostic('skipping file symlink assertions on Windows without SeCreateSymbolicLinkPrivilege')
      return
    }
    assert.equal(res.status, 1)
    assert.match(res.stderr, /app\/PnPm-LoCk\.YaMl: symlink for unsupported lockfile "pnpm-lock\.yaml" is not allowed/u)
    assert.match(res.stderr, /app\/npm-shrinkwrap\.json: symlink for unsupported lockfile "npm-shrinkwrap\.json" is not allowed/u)
  })

  if (!canCreateFileSymlink) return

  const forbiddenSymlinks = [
    { link: 'core/lib.rs', pattern: /symlink for Rust source or manifest is not allowed/u },
    { link: 'Cargo.toml', pattern: /symlink for Rust source or manifest is not allowed/u },
    { link: 'app/package.json', pattern: /symlink for governed manifest or config/u },
    { link: 'core/CMakeLists.txt', pattern: /symlink for governed manifest or config/u },
    { link: 'core/helper.cmake', pattern: /symlink for governed manifest or config/u },
    { link: 'tools/NSH.json', pattern: /symlink for governed manifest or config/u },
    { link: 'sub/go.mod', pattern: /symlink for governed manifest or config/u },
  ]
  for (const { link, pattern } of forbiddenSymlinks) {
    withSandbox((root) => {
      writeFixture(root, 'README.md', '# fixture\n')
      mkdirSync(dirname(join(root, link)), { recursive: true })
      symlinkSync(join(root, 'README.md'), join(root, link), 'file')
    }, (_root, res) => {
      assert.equal(res.status, 1, `expected symlink ${link} to fail`)
      assert.match(res.stderr, pattern)
    })
  }
})

test('package-lock.json validates workspace target entries, root license, lockfileVersion 2/3, and requires paired packages link for v2 dependencies', () => {
  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'package.json', JSON.stringify({
      name: 'lighthop-root',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:shared' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: { version: '1.0.0', license: 'LicenseRef-MITNC-1.0' },
        'node_modules/shared': { link: true, resolved: 'shared' },
      },
      dependencies: {
        shared: { version: 'file:shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'package.json', JSON.stringify({
      name: 'lighthop-root',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:shared' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: { version: '1.0.0', license: 'GPL-3.0-only' },
        'node_modules/shared': { link: true, resolved: 'shared' },
      },
      dependencies: {
        shared: { version: 'file:shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "shared".*GPL-3\.0-only.*rejected: must be "LicenseRef-MITNC-1\.0"/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: { version: '1.0.0', licenses: ['GPL-3.0-only'] },
        'node_modules/shared': { link: true, resolved: 'shared' },
      },
      dependencies: {
        shared: { version: 'file:shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "shared".*GPL-3\.0-only.*rejected: must be "LicenseRef-MITNC-1\.0"/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'package.json', JSON.stringify({
      name: 'lighthop-root',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:shared' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: { version: '1.0.0', license: 'LicenseRef-MITNC-1.0' },
      },
      dependencies: {
        shared: { version: 'file:shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /shared@file:shared is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        shared: { version: 'file:shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /unsupported lockfileVersion 1/u)
    assert.match(res.stderr, /"packages" must be a JSON object/u)
    assert.match(res.stderr, /shared@file:shared is not registered/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'MIT' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm root package \(""\).*MIT.*must be "LicenseRef-MITNC-1\.0"/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'GPL-3.0-only' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /third_party\/demo\/package-lock\.json:.*GPL-3\.0-only.*rejected/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'third_party/demo/sub/package.json', JSON.stringify({ name: 'sub', license: 'MIT' }))
    writeFixture(root, 'third_party/demo/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'MIT' },
        sub: { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'third_party', name: 'demo', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "sub" is not an allowed local workspace package/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        '../shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { ghost_dep: '^1.0.0' },
        },
        'node_modules/shared': { link: true, resolved: '../shared' },
      },
      dependencies: {
        shared: { version: 'file:../shared' },
      },
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "\.\.\/shared" declares npm dependency "ghost_dep" that is not tracked in lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        '../shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'node_modules/shared': { link: true, resolved: '../shared' },
        '../node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
      dependencies: {
        shared: { version: 'file:../shared' },
        helper: { version: '1.0.0' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('npm lockfile dependency resolution walks ancestor node_modules from declaring directory instead of matching unrelated nested scopes', () => {
  withSandbox((root) => {
    writeFixture(root, 'package.json', JSON.stringify({
      name: 'lighthop-root',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'other/node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm root package \(""\) declares npm dependency "helper" that is not tracked in lockfile/u)
    assert.match(res.stderr, /package\.json: declared npm dependency "helper" is not tracked in companion lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({
      name: 'shared',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'other/node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "shared" declares npm dependency "helper" that is not tracked in lockfile/u)
    assert.match(res.stderr, /shared\/package\.json: declared npm dependency "helper" is not tracked in companion lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'shared/package.json', JSON.stringify({
      name: 'shared',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        shared: {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'shared/node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'packages/shared/package.json', JSON.stringify({
      name: 'shared',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        'packages/shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'packages/node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'group/shared/package.json', JSON.stringify({
      name: 'shared',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        'group/shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'group/consumer/package.json', JSON.stringify({
      name: 'consumer',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:../shared' },
    }))
    writeFixture(root, 'group/consumer/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { shared: 'file:../shared' },
        },
        '../shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'node_modules/shared': { link: true, resolved: '../shared' },
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /group\/consumer\/package-lock\.json: npm workspace target "\.\.\/shared" declares npm dependency "helper" that is not tracked in lockfile/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'group/shared/package.json', JSON.stringify({
      name: 'shared',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { helper: '^1.0.0' },
    }))
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        'group/shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'group/consumer/package.json', JSON.stringify({
      name: 'consumer',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { shared: 'file:../shared' },
    }))
    writeFixture(root, 'group/consumer/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { shared: 'file:../shared' },
        },
        '../shared': {
          version: '1.0.0',
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { helper: '^1.0.0' },
        },
        'node_modules/shared': { link: true, resolved: '../shared' },
        '../../node_modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('package-lock.json v2 workspace link matching and node_modules markers enforce exact case', () => {
  for (const versionSpec of ['file:shared', 'link:shared']) {
    withSandbox((root) => {
      writeFixture(root, 'shared/package.json', JSON.stringify({ name: 'shared', license: 'LicenseRef-MITNC-1.0' }))
      writeFixture(root, 'package.json', JSON.stringify({
        name: 'lighthop-root',
        license: 'LicenseRef-MITNC-1.0',
        dependencies: { shared: versionSpec },
      }))
      writeFixture(root, 'package-lock.json', JSON.stringify({
        lockfileVersion: 2,
        packages: {
          '': { license: 'LicenseRef-MITNC-1.0' },
          shared: { version: '1.0.0', license: 'LicenseRef-MITNC-1.0' },
          'node_modules/Shared': { link: true, resolved: 'shared' },
        },
        dependencies: {
          shared: { version: versionSpec },
        },
      }))
    }, (_root, res) => {
      assert.equal(res.status, 1)
      assert.match(res.stderr, new RegExp(`shared@${versionSpec.replace(':', ':')} is not registered`, 'u'))
      assert.match(res.stderr, /package\.json: declared npm dependency "shared" is not tracked in companion lockfile/u)
    })
  }

  withSandbox((root) => {
    writeFixture(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { license: 'LicenseRef-MITNC-1.0' },
        'Node_Modules/helper': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: 'helper', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /npm workspace target "Node_Modules\/helper" is not an allowed local workspace package/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'app/package.json', JSON.stringify({
      name: 'lighthop-app',
      license: 'LicenseRef-MITNC-1.0',
      dependencies: { '@foo-node_modules/bar': '^1.0.0' },
    }))
    writeFixture(root, 'app/package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {
          license: 'LicenseRef-MITNC-1.0',
          dependencies: { '@foo-node_modules/bar': '^1.0.0' },
        },
        'node_modules/@foo-node_modules/bar': { version: '1.0.0', license: 'MIT' },
      },
    }))
    writeFixture(root, 'scripts/governance/dependency-licenses.json', JSON.stringify({
      ...DEFAULT_LEDGER,
      dependencies: [{ ecosystem: 'npm', name: '@foo-node_modules/bar', version: '1.0.0', license: 'MIT' }],
    }))
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })
})

test('Go module path is validated and used dynamically for isolation checks', () => {
  withSandbox((root) => {
    writeFixture(root, 'go.mod', 'module example.com/tampered\n\ngo 1.21\n')
    writeFixture(root, 'internal/server/server.go', 'package server\n\nimport _ "example.com/tampered/internal/relay"\n')
    writeFixture(root, 'cmd/lighthop-server/main.go', 'package main\n\nimport _ "example.com/tampered/internal/server"\n\nfunc main() {}\n')
    writeFixture(root, 'internal/relay/relay.go', 'package relay\n\nimport _ "example.com/tampered/internal/wire"\n')
    writeFixture(root, 'cmd/lighthop-relay/main.go', 'package main\n\nimport _ "example.com/tampered/internal/relay"\n\nfunc main() {}\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /module path must be "github\.com\/hewenyu\/lighthop"/u)
    assert.match(res.stderr, /Server dependency isolation broken: example\.com\/tampered\/internal\/relay/u)
  })
})

test('Relay is isolated from SQL database and password hashing stacks', () => {
  withSandbox((root) => {
    writeFixture(root, 'internal/relay/relay.go', 'package relay\n\nimport _ "database/sql"\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /Relay dependency isolation broken: database\/sql/u)
  })
})

test('mobile controller-only hosts reject forbidden host permissions and ReplayKit extensions', () => {
  withSandbox((root) => {
    writeFixture(root, 'mobile/android/AndroidManifest.xml', '<manifest><uses-permission android:name="android.permission.INTERNET" /></manifest>\n')
    writeFixture(root, 'mobile/ios/App.swift', 'import UIKit\n')
  }, (_root, res) => {
    assert.equal(res.status, 0, res.stderr)
  })

  withSandbox((root) => {
    writeFixture(root, 'mobile/android/AndroidManifest.xml', '<manifest><uses-permission android:name="android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION" /></manifest>\n')
    writeFixture(root, 'mobile/ios/Broadcast.swift', 'class SampleHandler: RPBroadcastSampleHandler {}\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /FOREGROUND_SERVICE_MEDIA_PROJECTION/u)
    assert.match(res.stderr, /RPBroadcastSampleHandler/u)
  })

  withSandbox((root) => {
    writeFixture(root, 'mobile/android/AndroidManifest.xml', '<service android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" />\n')
  }, (_root, res) => {
    assert.equal(res.status, 1)
    assert.match(res.stderr, /BIND_ACCESSIBILITY_SERVICE/u)
  })
})
