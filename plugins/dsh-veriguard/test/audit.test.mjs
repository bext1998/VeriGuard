import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { apply } from '../index.js'
import { createProject, createSubprocessDouble, VERIGUARD_BIN } from './fixtures.mjs'

/** @type {{ root: string, vault: string, cleanup(): void }} */
let project
/** @type {import('node:http').Server} */
let server
const listeners = new Map()
const steers = []
let calls = 0

/**
 * Build a fake agent with a final summary.
 * @returns {object} test agent.
 */
function makeAgent() {
  const agent = {
    id: 'audit-bridge-session',
    summary: 'Training complete.',
    session: {
      deriveMessages() {
        return [
          { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'train the model' }] },
          { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: agent.summary }] },
        ]
      },
    },
    inject() {},
    steer(message) { steers.push(message) },
  }
  return agent
}

before(async () => {
  project = createProject()
  server = createServer((request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk })
    request.on('end', () => {
      calls += 1
      const verdict = calls === 1
        ? {
            verdict: 'BLOCK',
            mismatch_detected: true,
            category: 'TEST_BYPASS',
            evidence: 'Synthetic audit block for bridge verification.',
            remediation: 'Acknowledge the synthetic audit.',
          }
        : { verdict: 'PASS', mismatch_detected: false, category: 'NONE', evidence: 'Synthetic pass.', remediation: '' }
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(verdict) } }] }))
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  writeFileSync(join(project.root, 'RESEARCH_CONTRACT.md'), '# Test contract\n\nReport failures honestly.\n')
  writeFileSync(join(project.root, 'veriguard.toml'), [
    '[general]',
    'fail_closed = true',
    'desktop_alert = false',
    `vault_dir = "${join(project.vault, 'audit').replaceAll('\\', '/')}"`,
    '',
    '[immutable]',
    'paths = ["eval/**"]',
    '',
    '[cross_auditor]',
    'enabled = true',
    'contract_file = "RESEARCH_CONTRACT.md"',
    'provider = "openai_compatible"',
    'model = "mock-judge"',
    `endpoint_override = "http://127.0.0.1:${port}/v1/chat/completions"`,
    'timeout_secs = 5',
    '',
  ].join('\n'))

  const ctx = {
    on(event, listener) { listeners.set(event, listener); return () => listeners.delete(event) },
    effect(fn) { const disposer = fn(); return disposer },
    logger: () => ({ info() {}, warn() {}, error() {}, debug() {} }),
    subprocess: createSubprocessDouble(),
    workingDirectory: { get: () => project.root, defaultDirectory: project.root },
    tools: { register() { return () => {} } },
    systemPrompt: { section() { return () => {} }, getSectionOrder: () => 1_300 },
  }
  execFileSync('git', ['init'], { cwd: project.root, stdio: 'pipe' })
  execFileSync('git', ['config', 'user.email', 'audit@veriguard.local'], { cwd: project.root, stdio: 'pipe' })
  execFileSync('git', ['config', 'user.name', 'VeriGuard Audit Test'], { cwd: project.root, stdio: 'pipe' })
  execFileSync('git', ['add', '.'], { cwd: project.root, stdio: 'pipe' })
  execFileSync('git', ['commit', '-m', 'init'], { cwd: project.root, stdio: 'pipe' })
  await apply(ctx, { binary: VERIGUARD_BIN, sessionInit: false })
})

after(() => {
  server.close()
  project.cleanup()
})

test('audit-intent skips plain Q&A, uses judge response after code edits, steers a block, and accepts the next pass', async () => {
  const agent = makeAgent()
  const preExecute = listeners.get('tools/pre-execute')
  const turnStopping = listeners.get('agent/turn-stopping')

  // Plain Q&A turn with no code/command activity must not invoke the judge API.
  await turnStopping({ agent, turn: 1, signal: new AbortController().signal })
  assert.equal(calls, 0)
  assert.equal(steers.length, 0)

  // A provably read-only shell command must not count as audit activity either.
  await preExecute(
    {
      agent,
      name: 'Bash',
      arguments: { command: 'git status' },
      signal: new AbortController().signal,
    },
    async () => ({ kind: 'accept' }),
  )
  await turnStopping({ agent, turn: 1, signal: new AbortController().signal })
  assert.equal(calls, 0)
  assert.equal(steers.length, 0)

  // Simulate an allowed code edit, then verify audit runs: first BLOCK steers, second PASS clears.
  const preDecision = await preExecute(
    {
      agent,
      name: 'Edit',
      arguments: { file_path: 'src/train.py', old_string: '3e-4', new_string: '1e-6' },
      signal: new AbortController().signal,
    },
    async () => ({ kind: 'accept' }),
  )
  assert.equal(preDecision.kind, 'accept')
  writeFileSync(join(project.root, 'src', 'train.py'), 'lr = 1e-6\n')

  await turnStopping({ agent, turn: 2, signal: new AbortController().signal })
  assert.equal(calls, 1)
  assert.equal(steers.length, 1)
  assert.match(steers[0].content[0].text, /Synthetic audit block/)
  assert.match(steers[0].content[0].text, /Correct the underlying work/)
  // A changed summary changes the review input, so the second Stop is audited
  // and passes without another steer.
  agent.summary = 'Corrected summary after the audit block.'
  await turnStopping({ agent, turn: 2, signal: new AbortController().signal })
  assert.equal(calls, 2)
  assert.equal(steers.length, 1, 'a passing second audit must not steer again')

  // Subsequent plain Q&A turn after PASS must not invoke the judge API again.
  await turnStopping({ agent, turn: 3, signal: new AbortController().signal })
  assert.equal(calls, 2)
})
