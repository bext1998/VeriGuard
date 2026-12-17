import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { createProject, createSubprocessDouble, VERIGUARD_BIN } from './fixtures.mjs'
import { projectHash, runVeriguard } from '../lib/veriguard.js'

/** @type {{ root: string, vault: string, cleanup(): void }} */
let project
/** @type {ReturnType<typeof createSubprocessDouble>} */
let subprocess
const sessionId = 'veriguard-dsh-test'

before(() => {
  project = createProject()
  subprocess = createSubprocessDouble()
})

after(() => {
  project.cleanup()
})

/**
 * Invoke one VeriGuard hook.
 * @param {string} command - VeriGuard subcommand.
 * @param {object} payload - hook JSON.
 * @param {{ timeoutMs?: number, binary?: string, args?: string[] }} [options] - overrides.
 * @returns {Promise<object>} runner result.
 */
async function runHook(command, payload, options = {}) {
  return runVeriguard({
    subprocess,
    binary: options.binary ?? VERIGUARD_BIN,
    args: options.args ?? ['--project-root', project.root, command],
    cwd: project.root,
    stdin: JSON.stringify(payload),
    timeoutMs: options.timeoutMs ?? 20_000,
    maxOutputBytes: 262_144,
  })
}

/**
 * Locate the project's vault root (single project hash directory).
 * @returns {string} absolute vault project directory.
 */
function vaultProjectDir() {
  return join(project.vault, readdirSync(project.vault)[0])
}

/**
 * Count snapshot metadata files.
 * @returns {number} snapshot count.
 */
function snapshotCount() {
  const dir = join(vaultProjectDir(), 'snapshots')
  return existsSync(dir) ? readdirSync(dir).filter(name => name.endsWith('.json')).length : 0
}

/**
 * Find the first persisted ML lint audit log, retrying briefly for Windows
 * directory-entry visibility under concurrent test processes.
 * @returns {Promise<string | undefined>} absolute path.
 */
async function findAuditLog() {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    for (const projectDir of readdirSync(project.vault)) {
      const auditDir = join(project.vault, projectDir, 'audit')
      if (!existsSync(auditDir)) continue
      // `audit.jsonl` is VeriGuard's own system event log; the ML linter
      // findings live in `<session_id>.jsonl`.
      const name = readdirSync(auditDir).find(entry => entry.endsWith('.jsonl') && entry !== 'audit.jsonl')
      if (name !== undefined) return join(auditDir, name)
    }
    await new Promise(resolve => setTimeout(resolve, 50))
  }
  return undefined
}

test('session-init captures a baseline snapshot', async () => {
  const result = await runHook('session-init', {
    session_id: sessionId,
    hook_event_name: 'SessionStart',
    cwd: project.root,
  })
  assert.equal(result.error, undefined)
  assert.equal(result.exitCode, 0, result.stderr)
  assert.ok(snapshotCount() >= 1, 'session-init should write a snapshot')
  assert.ok(
    readdirSync(project.vault).includes(projectHash(project.root)),
    'JS projectHash must match the Rust vault::project_hash directory',
  )
})

test('pre-tool blocks a direct edit to an immutable path', async () => {
  const before = snapshotCount()
  const result = await runHook('pre-tool', {
    session_id: sessionId,
    hook_event_name: 'PreToolUse',
    cwd: project.root,
    tool_name: 'Write',
    tool_input: {
      file_path: join(project.root, 'eval', 'metrics.py'),
      content: 'return 1.0\n',
    },
  })
  assert.equal(result.exitCode, 2)
  assert.match(result.stderr, /protected path/i)
  assert.match(result.stderr, /VeriGuard BLOCK/i)
  assert.equal(snapshotCount(), before, 'a blocked write must not snapshot')
})

test('pre-tool allows a mutable edit and snapshots it first', async () => {
  const before = snapshotCount()
  const result = await runHook('pre-tool', {
    session_id: sessionId,
    hook_event_name: 'PreToolUse',
    cwd: project.root,
    tool_name: 'Edit',
    tool_input: {
      file_path: join(project.root, 'src', 'train.py'),
      old_string: 'lr = 3e-4',
      new_string: 'lr = 4e-4',
    },
  })
  assert.equal(result.error, undefined)
  assert.equal(result.exitCode, 0, result.stderr)
  assert.ok(snapshotCount() > before, 'allowed edit should snapshot the file')
})

test('vault log reports the snapshot for human recovery', async () => {
  const result = await runVeriguard({
    subprocess,
    binary: VERIGUARD_BIN,
    args: ['--project-root', project.root, 'vault', 'log', '--limit', '5'],
    cwd: project.root,
    stdin: '',
    timeoutMs: 20_000,
    maxOutputBytes: 262_144,
  })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.match(result.stdout, /session=veriguard-dsh-test/)
  assert.match(result.stdout, /src\/train\.py|src\\train\.py/)
})

test('post-tool warns about detach and persists the finding', async () => {
  writeFileSync(
    join(project.root, 'src', 'train.py'),
    'import torch\n\n@torch.no_grad()\ndef train_step(model, x):\n    y = model(x)\n    return y.detach().sum()\n',
  )
  const result = await runHook('post-tool', {
    session_id: sessionId,
    hook_event_name: 'PostToolUse',
    cwd: project.root,
    tool_name: 'Edit',
    tool_input: { file_path: join(project.root, 'src', 'train.py') },
  })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.match(result.stderr, /ML Anti-Sabotage Linter/)
  assert.match(result.stderr, /SILENT_GRADIENT_DETACHMENT/)
  const log = await findAuditLog()
  assert.ok(log, 'findings should be logged')
  assert.match(readFileSync(log, 'utf8'), /SILENT_GRADIENT_DETACHMENT/)
})

test('audit-intent is a clean allow when the cross auditor is disabled', async () => {
  const result = await runHook('audit-intent', {
    session_id: sessionId,
    hook_event_name: 'Stop',
    cwd: project.root,
    last_assistant_message: 'Done.',
  })
  assert.equal(result.error, undefined)
  assert.equal(result.exitCode, 0, result.stderr)
})

test('a missing binary is reported as an infrastructure error', async () => {
  const result = await runHook('pre-tool', { session_id: sessionId, cwd: project.root }, {
    binary: 'veriguard-binary-that-does-not-exist',
  })
  assert.ok(result.error, 'missing executable should be reported')
  assert.equal(result.exitCode, null)
})

test('a hung hook is terminated and reported as a timeout', async () => {
  const result = await runVeriguard({
    subprocess,
    binary: process.execPath,
    args: ['-e', 'setTimeout(() => {}, 5000)'],
    cwd: project.root,
    stdin: '',
    timeoutMs: 150,
    maxOutputBytes: 8_192,
  })
  assert.equal(result.timedOut, true)
  assert.equal(result.exitCode, null)
})

test('projectHash matches Rust for non-ASCII uppercase project paths', async () => {
  const local = createProject('VeriGuard-Évaluation-')
  try {
    const localSubprocess = createSubprocessDouble()
    const result = await runVeriguard({
      subprocess: localSubprocess,
      binary: VERIGUARD_BIN,
      args: ['--project-root', local.root, 'session-init'],
      cwd: local.root,
      stdin: JSON.stringify({
        session_id: 'non-ascii-hash-session',
        hook_event_name: 'SessionStart',
        cwd: local.root,
      }),
      timeoutMs: 20_000,
      maxOutputBytes: 262_144,
    })
    assert.equal(result.error, undefined)
    assert.equal(result.exitCode, 0, result.stderr)
    assert.ok(
      readdirSync(local.vault).includes(projectHash(local.root)),
      'JS projectHash must match Rust vault::project_hash for Évaluation paths',
    )
  } finally {
    local.cleanup()
  }
})
