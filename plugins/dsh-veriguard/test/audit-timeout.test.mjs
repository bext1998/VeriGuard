import assert from 'node:assert/strict'
import { utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, mock, test } from 'node:test'
import { apply } from '../index.js'
import {
  createFakeHost,
  createFakeSubprocess,
  createProject,
  createSubprocessDouble,
  statusJson,
  VERIGUARD_BIN,
} from './fixtures.mjs'

/**
 * Let every pending microtask and immediate run, so scripted children settle.
 * @param {number} [rounds] - how many immediate turns to yield.
 * @returns {Promise<void>}
 */
async function drain(rounds = 12) {
  for (let index = 0; index < rounds; index += 1) await new Promise(resolve => setImmediate(resolve))
}

/**
 * Mount the plugin against a subprocess double.
 * @param {object} fake - subprocess seam.
 * @param {string} cwd - session working directory.
 * @param {object} config - plugin config overrides.
 * @returns {Promise<{ listeners: Map<string, Function>, state: object, agent: }>}
 */
async function mount(fake, cwd, config) {
  const host = createFakeHost(fake, () => cwd, 'timeout-session')
  await apply(host.ctx, config)
  return host
}

/**
 * A temp directory name is unique per project and survives path normalization,
 * so it identifies which project a scripted spawn belongs to.
 * @param {string} path - project root.
 * @returns {string} the project's unique directory name.
 */
function projectKey(path) {
  return path.split(/[\\/]/u).filter(Boolean).at(-1)
}

/**
 * Count `veriguard status --json` judge-timeout probes for one project.
 * @param {object} fake - subprocess double with `spawns`.
 * @param {string} root - project root to filter by.
 * @returns {number} probe count.
 */
function probeCount(fake, root = '') {
  const key = root === '' ? null : projectKey(root)
  return fake.spawns.filter(entry => {
    if (!entry.argv.includes('status') || !entry.argv.includes('--json')) return false
    return key === null || entry.argv.join(' ').includes(key)
  }).length
}

/**
 * The audit bound the bridge logged on its latest turn.
 * @param {object} state - fake host state.
 * @returns {string} the last bound log line.
 */
function lastBound(state) {
  const lines = state.infos.filter(message => message.startsWith('audit-intent bound for '))
  assert.ok(lines.length > 0, 'expected the effective audit bound to be logged')
  return lines.at(-1)
}

/**
 * Run one Stop turn and settle its audit child, so no timer has to elapse.
 * @param {object} host - fake host.
 * @param {object} fake - subprocess double.
 * @param {number} turn - turn number.
 * @param {{ exitCode: number, signal: string | null }} [outcome] - how the audit child exits.
 * @returns {Promise<void>}
 */
async function stopTurn(host, fake, turn, outcome = { exitCode: 0, signal: null }) {
  const pending = host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn,
    signal: new AbortController().signal,
  })
  await drain()
  const audit = fake.spawns.filter(entry => entry.argv.includes('audit-intent')).at(-1)
  assert.ok(audit, 'audit-intent must have started')
  audit.finish(outcome)
  await pending
}

/**
 * Rewrite a project's `veriguard.toml` with a new judge timeout and a strictly
 * newer mtime, the way editing the file on disk would.
 * @param {string} root - project root.
 * @param {number} timeoutSecs - new `cross_auditor.timeout_secs`.
 * @returns {void}
 */
function setJudgeTimeout(root, timeoutSecs) {
  const stamp = new Date(Date.now() + 60_000)
  const file = join(root, 'veriguard.toml')
  writeFileSync(file, [
    '[general]',
    'fail_closed = true',
    'desktop_alert = false',
    `vault_dir = "${join(root, '.vault').replaceAll('\\', '/')}"`,
    '',
    '[cross_auditor]',
    'enabled = true',
    'contract_file = "RESEARCH_CONTRACT.md"',
    'provider = "google"',
    'model = "gemini-2.5-flash"',
    `timeout_secs = ${String(timeoutSecs)}`,
    '',
  ].join('\n'))
  utimesSync(file, stamp, stamp)
}

/** @type {{ root: string, vault: string, cleanup(): void }} */
let project

before(() => {
  project = createProject()
})

after(() => {
  project.cleanup()
})

test('audit-intent inherits the longer judge timeout declared by the project config', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('audit-intent')) return {}
    return { stdout: statusJson({ enabled: true, timeout_secs: 360 }), exitCode: 0 }
  })
  mock.timers.enable({ apis: ['setTimeout'] })
  try {
    const host = await mount(fake, project.root, {
      binary: 'veriguard',
      sessionInit: false,
      auditTimeoutMs: 240_000,
    })
    const pending = host.listeners.get('agent/turn-stopping')({
      agent: host.agent,
      turn: 1,
      signal: new AbortController().signal,
    })
    await drain()
    assert.ok(
      fake.spawns.some(entry => entry.argv.includes('status') && entry.argv.includes('--json')),
      'the plugin must read the loaded judge timeout before auditing',
    )
    const audit = fake.spawns.find(entry => entry.argv.includes('audit-intent'))
    assert.ok(audit, 'audit-intent must have started')
    mock.timers.tick(240_000)
    assert.equal(audit.terminateCount, 0, 'the plugin floor alone must not cut a 360 s judge request short')
    mock.timers.tick(149_999)
    assert.equal(audit.terminateCount, 0, 'the bound is timeout_secs plus the headroom')
    mock.timers.tick(1)
    assert.equal(audit.terminateCount, 1, 'the outer bound must be 390000 ms')
    await pending
    assert.equal(host.state.steers.length, 1, 'a timed-out audit still fails closed')
    assert.ok(
      host.state.infos.some(message => /390000 ms/.test(message)),
      `the effective bound must be logged: ${host.state.infos.join(' | ')}`,
    )
  } finally {
    mock.timers.reset()
  }
})

test('a failed status probe keeps the plugin floor, warns, and still fails closed', async () => {
  const fake = createFakeSubprocess((spec) => (
    spec.argv.includes('audit-intent') ? {} : { stderr: 'config error\n', exitCode: 1 }
  ))
  mock.timers.enable({ apis: ['setTimeout'] })
  try {
    const host = await mount(fake, project.root, {
      binary: 'veriguard',
      sessionInit: false,
      auditTimeoutMs: 240_000,
    })
    const pending = host.listeners.get('agent/turn-stopping')({
      agent: host.agent,
      turn: 1,
      signal: new AbortController().signal,
    })
    await drain()
    const audit = fake.spawns.find(entry => entry.argv.includes('audit-intent'))
    assert.ok(audit, 'audit-intent must still start when the probe fails')
    mock.timers.tick(239_999)
    assert.equal(audit.terminateCount, 0)
    mock.timers.tick(1)
    assert.equal(audit.terminateCount, 1, 'the fallback bound is the plugin auditTimeoutMs')
    await pending
    assert.ok(
      host.state.warns.some(message => /keeping the plugin auditTimeoutMs bound of 240000 ms/.test(message)),
      `the fallback must be logged as a warning: ${host.state.warns.join(' | ')}`,
    )
    assert.equal(host.state.steers.length, 1, 'the audit still fails closed, never allows')
  } finally {
    mock.timers.reset()
  }
})

test('veriguard_status shows the effective audit timeout read from the real project config', async () => {
  const vault = join(project.vault, 'auditor').replaceAll('\\', '/')
  writeFileSync(join(project.root, 'auditor.toml'), [
    '[general]',
    'fail_closed = true',
    'desktop_alert = false',
    `vault_dir = "${vault}"`,
    '',
    '[cross_auditor]',
    'enabled = true',
    'contract_file = "RESEARCH_CONTRACT.md"',
    'provider = "google"',
    'model = "gemini-2.5-flash"',
    'timeout_secs = 360',
    '',
  ].join('\n'))
  const host = await mount(createSubprocessDouble(), project.root, {
    binary: VERIGUARD_BIN,
    projectConfigFile: 'auditor.toml',
    sessionInit: false,
    intentAudit: false,
    auditTimeoutMs: 240_000,
  })
  const status = host.state.tools.find(tool => tool.name === 'veriguard_status')
  const value = await status.execute({ limit: 2 }, { agent: host.agent, signal: new AbortController().signal })
  assert.equal(value.active, true, `expected a healthy project: ${value.reason ?? ''}`)
  assert.equal(value.healthy, true, value.reason)
  assert.equal(value.auditTimeoutMs, 390_000)
  assert.match(value.auditTimeoutSource, /cross_auditor\.timeout_secs=360/)

  // The value is stable across calls; probe counts are covered by the cache test.
  const again = await status.execute({ limit: 2 }, { agent: host.agent, signal: new AbortController().signal })
  assert.equal(again.auditTimeoutMs, 390_000)
})

test('the judge-timeout probe runs once per config file, refreshes on mtime change, and is isolated per project', async () => {
  const second = createProject()
  const declared = new Map([[project.root, 360], [second.root, 600]])
  /**
   * The judge timeout the fake binary reports for the project being probed.
   * @param {readonly string[]} argv - spawned argv.
   * @returns {number} timeout_secs.
   */
  const declaredFor = (argv) => {
    const text = argv.join(' ')
    for (const [root, secs] of declared) {
      if (text.includes(projectKey(root))) return secs
    }
    throw new Error(`probe for an unexpected project: ${text}`)
  }
  const fake = createFakeSubprocess((spec) => (
    spec.argv.includes('status')
      ? { stdout: statusJson({ enabled: true, timeout_secs: declaredFor(spec.argv) }), exitCode: 0 }
      : {}
  ))
  let cwd = project.root
  const host = createFakeHost(fake, () => cwd, 'cache-session')
  try {
    await apply(host.ctx, { binary: 'veriguard', sessionInit: false, auditTimeoutMs: 240_000 })

    await stopTurn(host, fake, 1)
    assert.equal(probeCount(fake, project.root), 1, 'the first Stop turn must probe the judge timeout')
    assert.match(lastBound(host.state), /390000 ms/)

    await stopTurn(host, fake, 2)
    await stopTurn(host, fake, 3)
    assert.equal(probeCount(fake, project.root), 1, 'an unchanged config file must not be probed again')
    assert.match(lastBound(host.state), /390000 ms/)

    setJudgeTimeout(project.root, 60)
    declared.set(project.root, 60)
    await stopTurn(host, fake, 4)
    assert.equal(probeCount(fake, project.root), 2, 'an edited config file must be probed again')
    assert.match(lastBound(host.state), /240000 ms/)
    assert.match(lastBound(host.state), /cross_auditor\.timeout_secs=60/, 'the new judge timeout must win')

    cwd = second.root
    await stopTurn(host, fake, 5)
    assert.equal(probeCount(fake, second.root), 1, 'another project must be probed for its own config file')
    assert.equal(probeCount(fake, project.root), 2, 'another project must not reprobe this one')
    assert.match(lastBound(host.state), /630000 ms/)

    cwd = project.root
    await stopTurn(host, fake, 6)
    assert.equal(probeCount(fake, project.root), 2, 'the cached entry must survive another project')
    assert.match(lastBound(host.state), /240000 ms/)
  } finally {
    second.cleanup()
  }
})

test('a failed judge-timeout probe is retried only after the backoff window', async () => {
  const fake = createFakeSubprocess((spec) => (
    spec.argv.includes('status') ? { stderr: 'config error\n', exitCode: 1 } : {}
  ))
  mock.timers.enable({ apis: ['Date'] })
  try {
    const host = createFakeHost(fake, () => project.root, 'backoff-session')
    await apply(host.ctx, { binary: 'veriguard', sessionInit: false, auditTimeoutMs: 240_000 })
    await stopTurn(host, fake, 1)
    assert.equal(probeCount(fake), 1, 'the first Stop turn must probe')
    assert.match(lastBound(host.state), /could not read veriguard\.toml/, 'the failure must be attributed')

    await stopTurn(host, fake, 2)
    assert.equal(probeCount(fake), 1, 'a failed probe must stay cached inside the retry window')

    mock.timers.tick(30_000)
    await stopTurn(host, fake, 3)
    assert.equal(probeCount(fake), 2, 'a failed probe must be retried once the backoff expires')
  } finally {
    mock.timers.reset()
  }
})
