import assert from 'node:assert/strict'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { apply } from '../index.js'
import { runVeriguard } from '../lib/veriguard.js'
import { createFakeHost, createFakeSubprocess, createProject, statusJson } from './fixtures.mjs'

/**
 * Let every pending microtask and immediate run, so scripted children settle.
 * @param {number} [rounds] - how many immediate turns to yield.
 * @returns {Promise<void>}
 */
async function drain(rounds = 12) {
  for (let index = 0; index < rounds; index += 1) await new Promise(resolve => setImmediate(resolve))
}

/**
 * Real delay, used to let an internal hook timer fire before settling a child.
 * @param {number} ms - milliseconds to wait.
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

/**
 * Mount the plugin against a scripted subprocess service (no real binary).
 * @param {object} fake - subprocess double.
 * @param {string} cwd - session working directory.
 * @param {object} config - plugin config overrides.
 * @returns {Promise<{ listeners: Map<string, Function>, state: object, agent: object }>}
 */
async function mount(fake, cwd, config) {
  const host = createFakeHost(fake, () => cwd, 'cancel-session')
  await apply(host.ctx, config)
  return host
}

/**
 * A cancelled child must never be read as a policy decision. On Windows the Host
 * killing the child leaves exit code 1 behind, which is exactly the shape that
 * used to look like "VeriGuard failed with exit code 1".
 */
test('runVeriguard classifies a Host-killed child as cancelled, not as a failure', async () => {
  const fake = createFakeSubprocess((spec, record) => ({
    onAbort: () => record.finish({ exitCode: 1, signal: null }),
  }))
  const controller = new AbortController()
  const run = runVeriguard({
    subprocess: fake,
    binary: 'veriguard',
    args: ['audit-intent'],
    cwd: 'C:/project',
    timeoutMs: 15_000,
    signal: controller.signal,
  })
  await drain(4)
  controller.abort()
  const result = await run
  assert.equal(result.aborted, true)
  assert.equal(result.timedOut, false)
  assert.equal(result.error, 'the tool call was cancelled')
})

test('runVeriguard keeps the timeout failure when the child never exits', async () => {
  const fake = createFakeSubprocess(() => ({}))
  const result = await runVeriguard({
    subprocess: fake,
    binary: 'veriguard',
    args: ['pre-tool'],
    cwd: 'C:/project',
    timeoutMs: 120,
    graceMs: 10,
  })
  assert.equal(result.timedOut, true)
  assert.equal(result.aborted, false)
  assert.match(result.error, /did not finish within 120 ms/)
  assert.equal(fake.spawns[0].terminateCount, 1)
})

/**
 * A turn can be cancelled after the hook timer already fired. The timeout came
 * first and is a guard failure, so it must win over the cancellation.
 */
test('runVeriguard keeps the timeout verdict when cancellation lands after the timer', async () => {
  /** @type {object | undefined} */
  let stuck
  const fake = createFakeSubprocess((spec, record) => {
    stuck = record
    // A child that ignores the terminate request; only the test settles it.
    return { onTerminate: () => {} }
  })
  const controller = new AbortController()
  const run = runVeriguard({
    subprocess: fake,
    binary: 'veriguard',
    args: ['pre-tool'],
    cwd: 'C:/project',
    timeoutMs: 60,
    signal: controller.signal,
  })
  await sleep(150)
  controller.abort()
  stuck.finish({ exitCode: 1, signal: null })
  const result = await run
  assert.equal(result.timedOut, true)
  assert.equal(result.aborted, false, 'a timeout that fired first is not a cancellation')
  assert.match(result.error, /did not finish within 60 ms/)
})

/**
 * A Host-killed child can also settle with exit code 0. Zero is not a verdict
 * when the caller was cancelled: it must stay a cancellation.
 */
test('runVeriguard classifies a cancelled child that exits 0 as cancelled, not as a verdict', async () => {
  const fake = createFakeSubprocess((spec, record) => ({
    onAbort: () => record.finish({ exitCode: 0, signal: null }),
  }))
  const controller = new AbortController()
  const run = runVeriguard({
    subprocess: fake,
    binary: 'veriguard',
    args: ['pre-tool'],
    cwd: 'C:/project',
    timeoutMs: 15_000,
    signal: controller.signal,
  })
  await drain(4)
  controller.abort()
  const result = await run
  assert.equal(result.exitCode, 0)
  assert.equal(result.aborted, true)
  assert.equal(result.timedOut, false)
  assert.equal(result.error, 'the tool call was cancelled')
})

/** @type {{ root: string, vault: string, cleanup(): void }} */
let project

before(() => {
  project = createProject()
})

after(() => {
  project.cleanup()
})

test('a cancelled turn cancels the pre-tool guard instead of denying the tool', async () => {
  const fake = createFakeSubprocess((spec, record) => {
    if (spec.argv.includes('pre-tool')) {
      return { onAbort: () => record.finish({ exitCode: 1, signal: null }) }
    }
    return { stdout: statusJson({ enabled: false, timeout_secs: 30 }), exitCode: 0 }
  })
  const host = await mount(fake, project.root, { binary: 'veriguard', sessionInit: false, intentAudit: false })
  const pre = host.listeners.get('tools/pre-execute')
  const controller = new AbortController()
  const pending = pre({
    name: 'write',
    arguments: { file_path: join(project.root, 'eval', 'metrics.py'), content: 'x' },
    agent: host.agent,
    signal: controller.signal,
  }, async () => ({ kind: 'allow' }))
  await drain()
  assert.ok(fake.spawns.some(entry => entry.argv.includes('pre-tool')), 'pre-tool must have started')
  controller.abort()
  const decision = await pending
  assert.equal(decision.kind, 'cancel')
  assert.deepEqual(host.state.warns, [], 'a cancellation is not a guard failure')
  assert.equal(fake.spawns.find(entry => entry.argv.includes('pre-tool')).abortCount, 1)
})

test('a cancelled audit-intent run does not steer and is not recorded as an audit error', async () => {
  const fake = createFakeSubprocess((spec, record) => {
    if (spec.argv.includes('audit-intent')) {
      return { onAbort: () => record.finish({ exitCode: 1, signal: null }) }
    }
    if (spec.argv.includes('--version')) return { stdout: 'veriguard 0.0.3\n', exitCode: 0 }
    if (spec.argv.includes('vault')) return { stdout: '', exitCode: 0 }
    return { stdout: statusJson({ enabled: true, timeout_secs: 5 }), exitCode: 0 }
  })
  const host = await mount(fake, project.root, { binary: 'veriguard', sessionInit: false })
  const turnStopping = host.listeners.get('agent/turn-stopping')
  const controller = new AbortController()
  const pending = turnStopping({ agent: host.agent, turn: 1, signal: controller.signal })
  await drain()
  assert.ok(fake.spawns.some(entry => entry.argv.includes('audit-intent')), 'audit-intent must have started')
  controller.abort()
  await pending
  assert.deepEqual(host.state.steers, [], 'a cancelled audit must not steer the turn')

  const status = host.state.tools.find(tool => tool.name === 'veriguard_status')
  const value = await status.execute({ limit: 2 }, { agent: host.agent, signal: new AbortController().signal })
  assert.equal(value.active, true)
  assert.equal(value.lastAudit, undefined, 'a cancelled audit leaves no verdict')
})

test('a genuine audit-intent timeout still steers the turn (fail-closed)', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('audit-intent')) return {}
    return { stdout: statusJson({ enabled: false, timeout_secs: 30 }), exitCode: 0 }
  })
  const host = await mount(fake, project.root, { binary: 'veriguard', sessionInit: false, auditTimeoutMs: 120 })
  await host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn: 1,
    signal: new AbortController().signal,
  })
  assert.equal(host.state.steers.length, 1)
  assert.match(host.state.steers[0].content[0].text, /could not run/)
  assert.match(host.state.steers[0].content[0].text, /did not finish within 120 ms/)
})

test('a pre-tool timeout still denies while failClosed is enabled', async () => {
  const fake = createFakeSubprocess((spec) => (spec.argv.includes('pre-tool') ? {} : { exitCode: 0 }))
  const host = await mount(fake, project.root, {
    binary: 'veriguard',
    sessionInit: false,
    intentAudit: false,
    preToolTimeoutMs: 120,
  })
  const decision = await host.listeners.get('tools/pre-execute')({
    name: 'write',
    arguments: { file_path: join(project.root, 'eval', 'metrics.py'), content: 'x' },
    agent: host.agent,
    signal: new AbortController().signal,
  }, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /did not finish within 120 ms/)
  assert.match(decision.reason, /failClosed is enabled/)
})

/**
 * Timeout plus cancellation, decided at the guard layer: the tool must stay
 * denied because the guard never reported in time, even though the turn was
 * cancelled on top of it.
 */
test('a pre-tool timeout denies even when the turn is cancelled before the child settles', async () => {
  /** @type {object | undefined} */
  let stuck
  const fake = createFakeSubprocess((spec, record) => {
    if (spec.argv.includes('pre-tool')) {
      stuck = record
      return { onTerminate: () => {} }
    }
    return { exitCode: 0 }
  })
  const host = await mount(fake, project.root, {
    binary: 'veriguard',
    sessionInit: false,
    intentAudit: false,
    preToolTimeoutMs: 120,
  })
  const controller = new AbortController()
  const pending = host.listeners.get('tools/pre-execute')({
    name: 'write',
    arguments: { file_path: join(project.root, 'eval', 'metrics.py'), content: 'x' },
    agent: host.agent,
    signal: controller.signal,
  }, async () => ({ kind: 'allow' }))
  await drain()
  await sleep(150)
  controller.abort()
  stuck.finish({ exitCode: 1, signal: null })
  const decision = await pending
  assert.equal(decision.kind, 'deny', 'a timed-out guard stays denied even if the turn was cancelled too')
  assert.match(decision.reason, /did not finish within 120 ms/)
})

/**
 * A cancelled write must cancel even when the killed child reports exit code 0,
 * which on its own would read as an allow.
 */
test('a pre-tool run cancelled with exit code 0 still cancels, never allows', async () => {
  const fake = createFakeSubprocess((spec, record) => {
    if (spec.argv.includes('pre-tool')) {
      return { onAbort: () => record.finish({ exitCode: 0, signal: null }) }
    }
    return { exitCode: 0 }
  })
  const host = await mount(fake, project.root, {
    binary: 'veriguard',
    sessionInit: false,
    intentAudit: false,
  })
  const controller = new AbortController()
  const pending = host.listeners.get('tools/pre-execute')({
    name: 'write',
    arguments: { file_path: join(project.root, 'eval', 'metrics.py'), content: 'x' },
    agent: host.agent,
    signal: controller.signal,
  }, async () => ({ kind: 'allow' }))
  await drain()
  assert.ok(fake.spawns.some(entry => entry.argv.includes('pre-tool')))
  controller.abort()
  const decision = await pending
  assert.equal(decision.kind, 'cancel')
  assert.deepEqual(host.state.warns, [], 'a cancellation is not a guard failure')
})

/**
 * Same contract on the Stop audit: a cancelled audit that exits 0 must leave no
 * verdict behind, so it cannot be mistaken for a passing audit.
 */
test('a cancelled audit-intent run that exits 0 leaves no pass verdict and does not steer', async () => {
  const fake = createFakeSubprocess((spec, record) => {
    if (spec.argv.includes('audit-intent')) {
      return { onAbort: () => record.finish({ exitCode: 0, signal: null }) }
    }
    return { stdout: statusJson({ enabled: false, timeout_secs: 30 }), exitCode: 0 }
  })
  const host = await mount(fake, project.root, { binary: 'veriguard', sessionInit: false })
  const controller = new AbortController()
  const pending = host.listeners.get('agent/turn-stopping')({ agent: host.agent, turn: 1, signal: controller.signal })
  await drain()
  assert.ok(fake.spawns.some(entry => entry.argv.includes('audit-intent')), 'audit-intent must have started')
  controller.abort()
  await pending
  assert.deepEqual(host.state.steers, [], 'a cancelled audit must not steer the turn')
  const status = host.state.tools.find(tool => tool.name === 'veriguard_status')
  const value = await status.execute({ limit: 2 }, { agent: host.agent, signal: new AbortController().signal })
  assert.equal(value.lastAudit, undefined, 'a cancelled audit leaves no verdict, not even a pass')
})
