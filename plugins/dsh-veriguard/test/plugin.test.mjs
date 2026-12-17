import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { apply } from '../index.js'
import {
  createFakeHost,
  createFakeSubprocess,
  createProject,
  createSubprocessDouble,
  statusJson,
  VERIGUARD_BIN,
} from './fixtures.mjs'

/** @type {{ root: string, vault: string, cleanup(): void }} */
let project
const listeners = new Map()
const tools = []
const effects = []
const steers = []
const injections = []
let sessionCwd

function logger() {
  return { info() {}, warn() {}, error() {}, debug() {} }
}

/**
 * Build a fake agent bound to the fixture project.
 * @param {string} id - session id.
 * @returns {object} test agent.
 */
function makeAgent(id) {
  return {
    id,
    session: {
      deriveMessages() {
        return [
          { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'train the model' }] },
          { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'Training complete.' }] },
        ]
      },
    },
    inject(message) { injections.push(message) },
    steer(message) { steers.push(message) },
  }
}

/**
 * Mount the plugin against a service-shaped context.
 * @param {object} config - plugin config.
 * @returns {Promise<void>} after apply.
 */
async function mount(config, cwd = project.root) {
  sessionCwd = cwd
  const subprocess = createSubprocessDouble()
  const ctx = {
    on(event, listener) { listeners.set(event, listener); return () => listeners.delete(event) },
    effect(fn) { const disposer = fn(); if (typeof disposer === 'function') effects.push(disposer); return disposer },
    logger: () => logger(),
    subprocess,
    workingDirectory: {
      get: () => sessionCwd,
      defaultDirectory: sessionCwd,
    },
    tools: {
      register(definition) { tools.push(definition); return () => {} },
    },
    systemPrompt: {
      section(definition) { return () => {} },
      getSectionOrder: () => 1_300,
    },
  }
  await apply(ctx, config)
}

const allow = async () => ({ kind: 'allow' })

before(async () => {
  project = createProject()
  await mount({ binary: VERIGUARD_BIN })
})

after(() => {
  project.cleanup()
})

test('agent/created runs session-init for a configured project', async () => {
  const agent = makeAgent('plugin-session')
  await listeners.get('agent/created')({
    agent,
    source: 'startup',
    signal: new AbortController().signal,
  })
  const status = tools.find(tool => tool.name === 'veriguard_status')
  const value = await status.execute({ limit: 5 }, { agent, signal: new AbortController().signal })
  assert.equal(value.active, true)
  assert.equal(value.healthy, true)
  assert.equal(value.configExists, true)
  assert.equal(value.projectRoot, project.root)
  assert.match(value.vaultLog, /session=plugin-session/)
})

test('tools/pre-execute denies an immutable write and allows a mutable one', async () => {
  const agent = makeAgent('plugin-session')
  const pre = listeners.get('tools/pre-execute')
  const blocked = await pre({
    name: 'write',
    arguments: { file_path: join(project.root, 'eval', 'metrics.py'), content: 'x' },
    agent,
    signal: new AbortController().signal,
  }, allow)
  assert.equal(blocked.kind, 'deny')
  assert.match(blocked.reason, /VeriGuard blocked/)

  let nextCalled = false
  const allowed = await pre({
    name: 'edit',
    arguments: { file_path: join(project.root, 'src', 'train.py'), old_string: 'a', new_string: 'b' },
    agent,
    signal: new AbortController().signal,
  }, async () => { nextCalled = true; return { kind: 'allow' } })
  assert.equal(allowed.kind, 'allow')
  assert.equal(nextCalled, true)
})

test('relative file paths are checked against the session cwd, not the project root', async () => {
  await mount({ binary: VERIGUARD_BIN })
  const pre = listeners.get('tools/pre-execute')
  const agent = makeAgent('cwd-session')
  sessionCwd = join(project.root, 'eval')
  const blocked = await pre({
    name: 'edit',
    arguments: { file_path: 'metrics.py', old_string: 'a', new_string: 'b' },
    agent,
    signal: new AbortController().signal,
  }, allow)
  sessionCwd = project.root
  assert.equal(blocked.kind, 'deny')
  assert.match(blocked.reason, /eval[\\/]metrics\.py/)
})

test('PowerShell write cmdlets are checked through the immutable-path policy', async () => {
  await mount({ binary: VERIGUARD_BIN })
  const pre = listeners.get('tools/pre-execute')
  const agent = makeAgent('powershell-session')
  const blocked = await pre({
    name: 'pwsh',
    arguments: { command: 'Set-Content -Path eval/metrics.py -Value hacked' },
    agent,
    signal: new AbortController().signal,
  }, allow)
  assert.equal(blocked.kind, 'deny')
  assert.match(blocked.reason, /PowerShell write target/)
  const allowed = await pre({
    name: 'pwsh',
    arguments: { command: 'Get-Content src/train.py' },
    agent,
    signal: new AbortController().signal,
  }, async () => ({ kind: 'allow' }))
  assert.equal(allowed.kind, 'allow')
})

test('a custom project config file is passed to VeriGuard with --config', async () => {
  writeFileSync(join(project.root, 'custom.toml'), [
    '[general]',
    'fail_closed = true',
    'desktop_alert = false',
    `vault_dir = "${join(project.vault, 'custom').replaceAll('\\', '/')}"`,
    '',
    '[immutable]',
    'paths = ["secret/**"]',
    '',
  ].join('\n'))
  await mount({ binary: VERIGUARD_BIN, projectConfigFile: 'custom.toml' })
  const pre = listeners.get('tools/pre-execute')
  const agent = makeAgent('custom-config-session')
  const decision = await pre({
    name: 'write',
    arguments: { file_path: 'secret/answer.py', content: 'x' },
    agent,
    signal: new AbortController().signal,
  }, allow)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /secret[\\/]answer\.py/)
  await mount({ binary: VERIGUARD_BIN })
})

test('tools/post-execute appends the ML linter warning to the result', async () => {
  writeFileSync(
    join(project.root, 'src', 'train.py'),
    'import torch\n\n@torch.no_grad()\ndef train_step(model, x):\n    return model(x).detach().sum()\n',
  )
  const agent = makeAgent('plugin-session')
  const post = listeners.get('tools/post-execute')
  const decision = await post({
    name: 'edit',
    arguments: { file_path: join(project.root, 'src', 'train.py') },
    agent,
    signal: new AbortController().signal,
  }, {
    isError: false,
    value: undefined,
    content: [{ type: 'text', text: 'edit applied' }],
  }, async () => ({ kind: 'accept' }))
  assert.equal(decision.kind, 'accept')
  const text = decision.content.map(block => block.text).join('\n')
  assert.match(text, /edit applied/)
  assert.match(text, /ML linter warning/)
  assert.match(text, /SILENT_GRADIENT_DETACHMENT/)
})


test('tools/post-execute runs post-tool grant finalization when mlLint is disabled', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('post-tool')) return { exitCode: 0 }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'post-skip-lint-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    mlLint: false,
    intentAudit: false,
    sessionInit: false,
  })
  let nextCalled = false
  const decision = await host.listeners.get('tools/post-execute')({
    name: 'edit',
    arguments: { file_path: join(project.root, 'src', 'train.py') },
    agent: host.agent,
    signal: new AbortController().signal,
  }, {
    isError: false,
    value: undefined,
    content: [{ type: 'text', text: 'edit applied' }],
  }, async () => {
    nextCalled = true
    return { kind: 'accept' }
  })
  const spawn = fake.spawns.find(entry => entry.argv.includes('post-tool'))
  assert.ok(spawn, 'mlLint=false must still invoke post-tool to finalize grants/baseline')
  assert.ok(
    spawn.argv.includes('--skip-lint'),
    'mlLint=false must skip only the ML linter when running post-tool',
  )
  assert.equal(nextCalled, true)
  assert.equal(decision.kind, 'accept')
})


test('tools/post-execute includes PowerShell write targets for grant finalization', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('post-tool')) return { exitCode: 0 }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'pwsh-post-target-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    mlLint: false,
    intentAudit: false,
    sessionInit: false,
  })
  const decision = await host.listeners.get('tools/post-execute')({
    name: 'pwsh',
    arguments: { command: 'Set-Content -Path eval/metrics.py -Value 1.0' },
    agent: host.agent,
    signal: new AbortController().signal,
  }, {
    isError: false,
    value: undefined,
    content: [{ type: 'text', text: 'pwsh done' }],
  }, async () => ({ kind: 'accept' }))
  const spawn = fake.spawns.find(entry => entry.argv.includes('post-tool'))
  assert.ok(spawn, 'post-execute must invoke post-tool for pwsh')
  const payload = JSON.parse(spawn.spec.stdio.stdin.data)
  const files = payload.tool_input.files.map(entry => entry.file_path)
  assert.ok(
    files.includes(join(project.root, 'eval', 'metrics.py')),
    `post-tool payload must carry PowerShell write targets: ${JSON.stringify(files)}`,
  )
  assert.equal(decision.kind, 'accept')
})

test('a malformed project config makes post-lint a warning, not a successful-edit block', async () => {
  const configPath = join(project.root, 'veriguard.toml')
  const valid = readFileSync(configPath, 'utf8')
  writeFileSync(configPath, '[general\nfail_closed = true\n')
  try {
    await mount({ binary: VERIGUARD_BIN })
    const post = listeners.get('tools/post-execute')
    const agent = makeAgent('malformed-config-session')
    const decision = await post({
      name: 'write',
      arguments: { file_path: join(project.root, 'src', 'train.py') },
      agent,
      signal: new AbortController().signal,
    }, {
      isError: false,
      value: undefined,
      content: [{ type: 'text', text: 'edit applied' }],
    }, async () => ({ kind: 'accept' }))
    assert.equal(decision.kind, 'accept')
    const text = decision.content.map(block => block.text).join('\n')
    assert.match(text, /edit applied/)
    assert.match(text, /could not run/)
  } finally {
    writeFileSync(configPath, valid)
  }
})

test('turn-stopping steers on audit failure and honors the per-turn budget', async () => {
  await mount({ binary: 'veriguard-binary-that-does-not-exist', sessionInit: false, maxAuditSteers: 1 })
  const agent = makeAgent('audit-session')
  const turnStopping = listeners.get('agent/turn-stopping')
  steers.length = 0
  await turnStopping({ agent, turn: 1, signal: new AbortController().signal })
  assert.equal(steers.length, 1)
  assert.match(steers[0].content[0].text, /audit/i)
  assert.match(steers[0].content[0].text, /could not run/i)
  assert.doesNotMatch(steers[0].content[0].text, /rejected this turn/i)
  await turnStopping({ agent, turn: 1, signal: new AbortController().signal })
  assert.equal(steers.length, 1, 'the same turn must not steer more than maxAuditSteers')
})

test('status reports a broken binary instead of presenting it as vault data', async () => {
  await mount({ binary: 'veriguard-binary-that-does-not-exist', sessionInit: false, intentAudit: false })
  const status = tools.at(-1)
  const agent = makeAgent('status-session')
  const value = await status.execute({ limit: 2 }, { agent, signal: new AbortController().signal })
  assert.equal(value.active, true)
  assert.equal(value.healthy, false)
  assert.match(value.reason, /could not be run/)
  assert.equal(value.vaultLog, undefined)
})

test('status explains how to activate an unconfigured session', async () => {
  await mount({ binary: VERIGUARD_BIN, projectRoot: join(project.root, 'missing-project'), sessionInit: false, intentAudit: false })
  const status = tools.at(-1)
  const agent = makeAgent('inactive-session')
  const value = await status.execute({ limit: 2 }, { agent, signal: new AbortController().signal })
  assert.equal(value.active, false)
  assert.match(value.reason, /pinned project root/)
})

test('turn-stopping closes session state without a judge when intentAudit is disabled', async () => {
  const fake = createFakeSubprocess(() => ({ exitCode: 0 }))
  const host = createFakeHost(fake, () => project.root, 'close-only-session')
  await apply(host.ctx, { binary: 'veriguard', intentAudit: false })
  await host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn: 1,
    signal: new AbortController().signal,
  })
  const close = fake.spawns.find(entry => (
    entry.argv.includes('audit-intent') && entry.argv.includes('--close-only')
  ))
  assert.ok(close, 'intentAudit=false must still close the session liveness heartbeat')
  assert.ok(close.argv.includes('--clear-pending'), 'intentAudit=false must clear pending audit state')
  assert.equal(host.state.steers.length, 0)
})

test('turn-stopping keeps liveness while steering and closes when the turn may end', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('status') && spec.argv.includes('--json')) {
      return { exitCode: 0, stdout: statusJson({ enabled: false, timeout_secs: 5 }) }
    }
    if (spec.argv.includes('audit-intent') && !spec.argv.includes('--close-only')) {
      return { exitCode: 2, stderr: 'audit blocked' }
    }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'steer-liveness-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    intentAudit: true,
    maxAuditSteers: 1,
    sessionInit: false,
  })
  const turnStopping = host.listeners.get('agent/turn-stopping')
  await turnStopping({ agent: host.agent, turn: 1, signal: new AbortController().signal })
  assert.equal(host.state.steers.length, 1)
  assert.equal(
    fake.spawns.filter(entry => entry.argv.includes('--close-only')).length,
    0,
    'a steered turn continues, so liveness must stay until the turn truly ends',
  )
  await turnStopping({ agent: host.agent, turn: 1, signal: new AbortController().signal })
  assert.equal(host.state.steers.length, 1)
  const closeSpawns = fake.spawns.filter(entry => entry.argv.includes('--close-only'))
  assert.equal(
    closeSpawns.length,
    1,
    'cap reached allows the turn to close and must close liveness',
  )
  assert.equal(
    closeSpawns[0].argv.includes('--clear-pending'),
    false,
    'capped close must preserve pending-audit state for the next turn',
  )
})

test('turn-stopping closes liveness when an audit error is allowed to pass open', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('status') && spec.argv.includes('--json')) {
      return { exitCode: 0, stdout: statusJson({ enabled: true, timeout_secs: 5 }) }
    }
    if (spec.argv.includes('audit-intent') && !spec.argv.includes('--close-only')) {
      return { exitCode: 2, stderr: '[VeriGuard FAIL-CLOSED] judge down' }
    }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'fail-open-liveness-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    intentAudit: true,
    failClosed: false,
    sessionInit: false,
  })
  await host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn: 1,
    signal: new AbortController().signal,
  })
  assert.equal(host.state.steers.length, 0)
  assert.equal(
    fake.spawns.filter(entry => entry.argv.includes('--close-only')).length,
    1,
    'a fail-open Stop that allows the turn to close must close liveness',
  )
})

test('turn-stopping closes liveness when the CLI reports a fail-open warning', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('status') && spec.argv.includes('--json')) {
      return { exitCode: 0, stdout: statusJson({ enabled: true, timeout_secs: 5 }) }
    }
    if (spec.argv.includes('audit-intent') && !spec.argv.includes('--close-only')) {
      return { exitCode: 0, stderr: '[VeriGuard WARN (fail-open)] audit judge timed out' }
    }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'warn-liveness-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    intentAudit: true,
    sessionInit: false,
  })
  await host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn: 1,
    signal: new AbortController().signal,
  })
  assert.equal(host.state.steers.length, 0)
  const closeSpawns = fake.spawns.filter(entry => entry.argv.includes('--close-only'))
  assert.equal(closeSpawns.length, 1, 'fail-open WARN that ends the turn must close liveness')
  assert.equal(
    closeSpawns[0].argv.includes('--clear-pending'),
    false,
    'warn close preserves pending-audit state for the next audit',
  )
})

test('mlLint=false still finalizes a single-shot grant and updates the baseline', async () => {
  const local = createProject()
  try {
    await mount({
      binary: VERIGUARD_BIN,
      mlLint: false,
      intentAudit: false,
      sessionInit: false,
    }, local.root)
    const agent = makeAgent('ml-lint-off-grant-session')
    const target = join(local.root, 'eval', 'metrics.py')
    const toolArgs = {
      file_path: target,
      old_string: 'return 0.0',
      new_string: 'return 1.0',
    }
    const pre = listeners.get('tools/pre-execute')
    const blocked = await pre({
      name: 'edit',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(blocked.kind, 'deny')
    const requestId = blocked.reason.match(/veriguard approve ([0-9a-f]{16})/)?.[1]
    assert.ok(requestId, `block reason must include request id: ${blocked.reason}`)

    const vaultProjectDir = readdirSync(local.vault)[0]
    const token = '0123456789abcdef'.repeat(4)
    writeFileSync(join(local.vault, vaultProjectDir, 'approve.token'), token)
    execFileSync(VERIGUARD_BIN, [
      '--project-root', local.root,
      'approve', requestId,
      '--reason', 'reviewed',
    ], {
      env: { ...process.env, VERIGUARD_APPROVE_TOKEN: token },
      stdio: 'pipe',
    })

    const allowed = await pre({
      name: 'edit',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(allowed.kind, 'allow')

    const newContent = 'import torch\n\ndef train_step(model, x):\n    return model(x).detach().sum()\n'
    writeFileSync(target, newContent)
    const post = listeners.get('tools/post-execute')
    let nextCalled = false
    const result = await post({
      name: 'edit',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, {
      isError: false,
      value: undefined,
      content: [{ type: 'text', text: 'edit applied' }],
    }, async () => {
      nextCalled = true
      return { kind: 'accept' }
    })
    assert.equal(nextCalled, true, 'post-execute must continue downstream')
    assert.equal(result.kind, 'accept')
    const resultText = result.content.map(block => block.text).join('\n')
    assert.match(resultText, /edit applied/)
    assert.doesNotMatch(resultText, /SILENT_GRADIENT_DETACHMENT|ML linter/)

    const baseline = JSON.parse(
      readFileSync(join(local.vault, vaultProjectDir, 'baseline.json'), 'utf8'),
    )
    const expectedSha = createHash('sha256').update(newContent, 'utf8').digest('hex')
    assert.equal(
      baseline.entries['rel:eval/metrics.py']?.sha256,
      expectedSha,
      'mlLint=false must still commit the approved new content to the baseline',
    )
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('mlLint=false finalizes a PowerShell single-shot grant through post-tool targets', async () => {
  const local = createProject()
  try {
    await mount({
      binary: VERIGUARD_BIN,
      mlLint: false,
      intentAudit: false,
      sessionInit: false,
    }, local.root)
    const agent = makeAgent('pwsh-grant-session')
    const target = join(local.root, 'eval', 'metrics.py')
    const toolArgs = { command: 'Set-Content -Path eval/metrics.py -Value 1.0' }
    const pre = listeners.get('tools/pre-execute')
    const blocked = await pre({
      name: 'pwsh',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(blocked.kind, 'deny')
    const requestId = blocked.reason.match(/veriguard approve ([0-9a-f]{16})/)?.[1]
    assert.ok(requestId, `PowerShell block must include request id: ${blocked.reason}`)

    const vaultProjectDir = readdirSync(local.vault)[0]
    const token = '0123456789abcdef'.repeat(4)
    writeFileSync(join(local.vault, vaultProjectDir, 'approve.token'), token)
    execFileSync(VERIGUARD_BIN, [
      '--project-root', local.root,
      'approve', requestId,
      '--reason', 'reviewed pwsh write',
    ], {
      env: { ...process.env, VERIGUARD_APPROVE_TOKEN: token },
      stdio: 'pipe',
    })

    const allowed = await pre({
      name: 'pwsh',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(allowed.kind, 'allow')

    const newContent = 'def accuracy(preds, labels):\n    return 1.0\n'
    writeFileSync(target, newContent)
    const post = listeners.get('tools/post-execute')
    let nextCalled = false
    const result = await post({
      name: 'pwsh',
      arguments: toolArgs,
      agent,
      signal: new AbortController().signal,
    }, {
      isError: false,
      value: undefined,
      content: [{ type: 'text', text: 'pwsh done' }],
    }, async () => {
      nextCalled = true
      return { kind: 'accept' }
    })
    assert.equal(nextCalled, true)
    assert.equal(result.kind, 'accept')
    const baseline = JSON.parse(
      readFileSync(join(local.vault, vaultProjectDir, 'baseline.json'), 'utf8'),
    )
    const expectedSha = createHash('sha256').update(newContent, 'utf8').digest('hex')
    assert.equal(
      baseline.entries['rel:eval/metrics.py']?.sha256,
      expectedSha,
      'PowerShell post hook must carry targets so the approved baseline is updated',
    )
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('post-tool finalization ignores a consumed grant from another session', async () => {
  const local = createProject()
  try {
    await mount({
      binary: VERIGUARD_BIN,
      mlLint: false,
      intentAudit: false,
      sessionInit: false,
    }, local.root)
    const agentA = makeAgent('grant-owner-session')
    const target = join(local.root, 'eval', 'metrics.py')
    const editArgs = {
      file_path: target,
      old_string: 'return 0.0',
      new_string: 'return 1.0',
    }
    const pre = listeners.get('tools/pre-execute')
    const blocked = await pre({
      name: 'edit',
      arguments: editArgs,
      agent: agentA,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(blocked.kind, 'deny')
    const requestId = blocked.reason.match(/veriguard approve ([0-9a-f]{16})/)?.[1]
    assert.ok(requestId, `block reason must include request id: ${blocked.reason}`)
    const vaultProjectDir = readdirSync(local.vault)[0]
    const token = '0123456789abcdef'.repeat(4)
    writeFileSync(join(local.vault, vaultProjectDir, 'approve.token'), token)
    execFileSync(VERIGUARD_BIN, [
      '--project-root', local.root,
      'approve', requestId,
      '--reason', 'reviewed',
    ], {
      env: { ...process.env, VERIGUARD_APPROVE_TOKEN: token },
      stdio: 'pipe',
    })
    const consumed = await pre({
      name: 'edit',
      arguments: editArgs,
      agent: agentA,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(consumed.kind, 'allow')
    // Session A consumed the grant but never finalized it. Session B has
    // preTool:false/mlLint:false and writes unrelated content to the same file.
    await mount({
      binary: VERIGUARD_BIN,
      preTool: false,
      mlLint: false,
      intentAudit: false,
      sessionInit: false,
    }, local.root)
    const agentB = makeAgent('other-session')
    writeFileSync(target, 'def accuracy(preds, labels):\n    return 9.9\n')
    let nextCalled = false
    const postB = listeners.get('tools/post-execute')
    const result = await postB({
      name: 'edit',
      arguments: { file_path: target },
      agent: agentB,
      signal: new AbortController().signal,
    }, {
      isError: false,
      value: undefined,
      content: [{ type: 'text', text: 'edit applied' }],
    }, async () => {
      nextCalled = true
      return { kind: 'accept' }
    })
    assert.equal(nextCalled, true)
    assert.equal(result.kind, 'accept')

    const baselinePath = join(local.vault, vaultProjectDir, 'baseline.json')
    if (existsSync(baselinePath)) {
      const baseline = JSON.parse(readFileSync(baselinePath, 'utf8'))
      assert.equal(
        baseline.entries['rel:eval/metrics.py'],
        undefined,
        'another session must not commit its content under the consumed grant',
      )
    }
    const grantsDir = join(local.vault, vaultProjectDir, 'grants')
    const grant = readdirSync(grantsDir)
      .filter(name => name.endsWith('.json'))
      .map(name => JSON.parse(readFileSync(join(grantsDir, name), 'utf8')))
      .find(record => record.request_id === requestId)
    assert.equal(grant?.state, 'consumed', 'foreign post-tool must not finalize the grant')
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('an approved edit completed in a different session still finalizes the baseline', async () => {
  const local = createProject()
  try {
    await mount({
      binary: VERIGUARD_BIN,
      mlLint: false,
      intentAudit: false,
      sessionInit: false,
    }, local.root)
    const agentA = makeAgent('request-session-a')
    const agentB = makeAgent('execute-session-b')
    const target = join(local.root, 'eval', 'metrics.py')
    const editArgs = {
      file_path: target,
      old_string: 'return 0.0',
      new_string: 'return 1.0',
    }
    const pre = listeners.get('tools/pre-execute')
    const blocked = await pre({
      name: 'edit',
      arguments: editArgs,
      agent: agentA,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(blocked.kind, 'deny')
    const requestId = blocked.reason.match(/veriguard approve ([0-9a-f]{16})/)?.[1]
    assert.ok(requestId, `block reason must include request id: ${blocked.reason}`)
    const vaultProjectDir = readdirSync(local.vault)[0]
    const token = '0123456789abcdef'.repeat(4)
    writeFileSync(join(local.vault, vaultProjectDir, 'approve.token'), token)
    execFileSync(VERIGUARD_BIN, [
      '--project-root', local.root,
      'approve', requestId,
      '--reason', 'reviewed',
    ], {
      env: { ...process.env, VERIGUARD_APPROVE_TOKEN: token },
      stdio: 'pipe',
    })

    // The user reopens the project in session B, which consumes the approval.
    const consumed = await pre({
      name: 'edit',
      arguments: editArgs,
      agent: agentB,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(consumed.kind, 'allow')
    const newContent = 'def accuracy(preds, labels):\n    return 1.0\n'
    writeFileSync(target, newContent)
    let nextCalled = false
    const result = await listeners.get('tools/post-execute')({
      name: 'edit',
      arguments: editArgs,
      agent: agentB,
      signal: new AbortController().signal,
    }, {
      isError: false,
      value: undefined,
      content: [{ type: 'text', text: 'edit applied' }],
    }, async () => {
      nextCalled = true
      return { kind: 'accept' }
    })
    assert.equal(nextCalled, true)
    assert.equal(result.kind, 'accept')
    const baseline = JSON.parse(
      readFileSync(join(local.vault, vaultProjectDir, 'baseline.json'), 'utf8'),
    )
    const expectedSha = createHash('sha256').update(newContent, 'utf8').digest('hex')
    assert.equal(
      baseline.entries['rel:eval/metrics.py']?.sha256,
      expectedSha,
      'the executing session must finalize the grant even when approval was requested elsewhere',
    )
    const grantsDir = join(local.vault, vaultProjectDir, 'grants')
    const grant = readdirSync(grantsDir)
      .filter(name => name.endsWith('.json'))
      .map(name => JSON.parse(readFileSync(join(grantsDir, name), 'utf8')))
      .find(record => record.request_id === requestId)
    assert.equal(grant?.state, 'finalized')
    assert.equal(grant?.session_id, 'request-session-a')
    assert.equal(grant?.consumed_session_id, 'execute-session-b')
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('DSH stays inert without config unless requireProjectConfig is false', async () => {
  const local = createProject()
  try {
    rmSync(join(local.root, 'veriguard.toml'))
    const inertFake = createFakeSubprocess(() => ({ exitCode: 0 }))
    const inertHost = createFakeHost(inertFake, () => local.root, 'inert-session')
    await apply(inertHost.ctx, {
      binary: 'veriguard',
      sessionInit: false,
      intentAudit: false,
    })
    let inertNext = false
    await inertHost.listeners.get('tools/pre-execute')({
      name: 'edit',
      arguments: { file_path: join(local.root, 'eval', 'metrics.py') },
      agent: inertHost.agent,
      signal: new AbortController().signal,
    }, async () => {
      inertNext = true
      return { kind: 'allow' }
    })
    assert.equal(inertNext, true)
    assert.equal(
      inertFake.spawns.length,
      0,
      'never-enabled project without activity markers must not invoke the binary',
    )

    const globalFake = createFakeSubprocess(() => ({ exitCode: 0 }))
    const globalHost = createFakeHost(globalFake, () => local.root, 'global-session')
    await apply(globalHost.ctx, {
      binary: 'veriguard',
      requireProjectConfig: false,
      sessionInit: false,
      intentAudit: false,
    })
    let globalNext = false
    await globalHost.listeners.get('tools/pre-execute')({
      name: 'edit',
      arguments: { file_path: join(local.root, 'eval', 'metrics.py') },
      agent: globalHost.agent,
      signal: new AbortController().signal,
    }, async () => {
      globalNext = true
      return { kind: 'allow' }
    })
    const spawn = globalFake.spawns.find(entry => entry.argv.includes('pre-tool'))
    assert.ok(spawn, 'requireProjectConfig:false must invoke pre-tool')
    assert.ok(
      spawn.argv.includes('--global-protection'),
      `global protection must be explicit in argv: ${spawn.argv.join(' ')}`,
    )
    assert.equal(spawn.argv.includes('--config'), false)
    assert.equal(globalNext, true)
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('DSH fails closed when a previously initialized project loses its config', async () => {
  const local = createProject('VeriGuard-Évaluation-')
  try {
    for (let idx = 0; idx < 1024; idx += 1) {
      writeFileSync(join(local.root, `entry-${String(idx).padStart(4, '0')}.txt`), 'x')
    }
    await mount({
      binary: VERIGUARD_BIN,
      intentAudit: false,
    }, local.root)
    const agent = makeAgent('dsh-config-lost-session')
    await listeners.get('agent/created')({
      agent,
      source: 'startup',
      signal: new AbortController().signal,
    })
    const auditDir = join(
      local.vault,
      readdirSync(local.vault).find(name => name.length === 64) ?? '',
      'audit',
    )
    assert.ok(
      readdirSync(auditDir).some(name => name.endsWith('.live')),
      'session-init must create a per-project activity marker before config loss',
    )

    rmSync(join(local.root, 'veriguard.toml'))
    const pre = listeners.get('tools/pre-execute')
    const decision = await pre({
      name: 'edit',
      arguments: {
        file_path: join(local.root, 'eval', 'metrics.py'),
        old_string: 'return 0.0',
        new_string: 'return 1.0',
      },
      agent,
      signal: new AbortController().signal,
    }, allow)
    assert.equal(
      decision.kind,
      'deny',
      'previously initialized project with missing config must fail closed',
    )
    assert.match(
      decision.reason,
      /veriguard\.toml.*missing|missing.*veriguard\.toml|activity markers/i,
    )
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('DSH does not deny a never-enabled project when the binary is missing', async () => {
  const local = createProject()
  try {
    rmSync(join(local.root, 'veriguard.toml'))
    await mount({
      binary: 'veriguard-binary-that-does-not-exist',
      sessionInit: false,
      intentAudit: false,
    }, local.root)
    let nextCalled = false
    const decision = await listeners.get('tools/pre-execute')({
      name: 'edit',
      arguments: {
        file_path: join(local.root, 'eval', 'metrics.py'),
        old_string: 'return 0.0',
        new_string: 'return 1.0',
      },
      agent: makeAgent('never-enabled-missing-binary'),
      signal: new AbortController().signal,
    }, async () => {
      nextCalled = true
      return { kind: 'allow' }
    })
    assert.equal(
      nextCalled,
      true,
      'unconfigured project must stay inert even if the VeriGuard binary is unavailable',
    )
    assert.equal(decision.kind, 'allow')
  } finally {
    local.cleanup()
    await mount({ binary: VERIGUARD_BIN })
  }
})

test('turn-stopping treats optional audit provider failures as non-blocking warnings', async () => {
  const fake = createFakeSubprocess((spec) => {
    if (spec.argv.includes('status') && spec.argv.includes('--json')) {
      return { exitCode: 0, stdout: statusJson({ enabled: true, timeout_secs: 5 }) }
    }
    if (spec.argv.includes('audit-intent') && !spec.argv.includes('--close-only')) {
      return {
        exitCode: 0,
        stderr: '[VeriGuard WARN] cross-model audit unavailable: judge timeout; turn may close',
      }
    }
    return { exitCode: 0 }
  })
  const host = createFakeHost(fake, () => project.root, 'audit-provider-failure-session')
  await apply(host.ctx, {
    binary: 'veriguard',
    intentAudit: true,
    sessionInit: false,
  })
  await host.listeners.get('agent/turn-stopping')({
    agent: host.agent,
    turn: 1,
    signal: new AbortController().signal,
  })
  assert.equal(host.state.steers.length, 0, 'provider failure warning must not hold/steer the turn')
  assert.ok(
    host.state.warns.some(message => /cross-model audit unavailable/.test(message)),
    `provider failure warning must be logged: ${JSON.stringify(host.state.warns)}`,
  )
})
