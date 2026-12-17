/** Shared fixtures: a throwaway VeriGuard project and a subprocess seam double. */
import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

/** Absolute path of the binary used by the integration tests. */
export const VERIGUARD_BIN = process.env.VERIGUARD_TEST_BIN ?? 'veriguard'

/**
 * Read one collected stream from a byte buffer, mirroring the Host seam.
 * @param {Buffer} buffer - the collected bytes.
 * @returns {{ readFrom(from: number): { text: string, nextOffset: number, lossy: boolean } }}
 */
function reader(bufferOf) {
  return {
    readFrom(from) {
      const buffer = bufferOf()
      const safe = Math.max(0, Math.min(from, buffer.length))
      return { text: buffer.subarray(safe).toString('utf8'), nextOffset: buffer.length, lossy: false }
    },
  }
}

/**
 * Build a minimal `ctx.subprocess` double with collect-mode readers.
 * It uses Node's child_process directly because tests run outside the Host.
 * @returns {object} a subprocess service-shaped object.
 */
export function createSubprocessDouble() {
  return {
    async resolveExecutable(command) {
      return command
    },
    spawn(spec) {
      const [command, ...args] = spec.argv
      const child = spawn(command, args, { cwd: spec.cwd, stdio: ['pipe', 'pipe', 'pipe'] })
      const stdout = []
      const stderr = []
      child.stdout.on('data', chunk => stdout.push(chunk))
      child.stderr.on('data', chunk => stderr.push(chunk))
      const done = new Promise((resolve, reject) => {
        child.on('error', reject)
        child.on('close', (exitCode, signal) => resolve({ exitCode, signal }))
      })
      const stdinMode = spec.stdio.stdin
      if (typeof stdinMode === 'object' && typeof stdinMode.data === 'string') {
        child.stdin.end(stdinMode.data)
      } else if (stdinMode === 'ignore') {
        child.stdin.end()
      }
      return {
        stdin: child.stdin,
        stdout: child.stdout,
        stderr: child.stderr,
        control: undefined,
        collected: {
          stdout: reader(() => Buffer.concat(stdout)),
          stderr: reader(() => Buffer.concat(stderr)),
        },
        done,
        terminate() { child.kill() },
        async waitForExit() { await done; return true },
      }
    },
  }
}

/**
 * Build a scripted `ctx.subprocess` double: no real process is spawned, the test
 * decides what each child prints, when it exits, and how it reacts to
 * termination. `spawns` records every spawn in order so a test can inspect argv,
 * terminate counts, and abort propagation.
 * @param {(spec: object, record: object) => ({ stdout?: string, stderr?: string, exitCode?: number | null, onAbort?: () => void, onTerminate?: () => void })} [plan] - per-spawn script.
 * @returns {object} a subprocess service-shaped object with a `spawns` array.
 */
export function createFakeSubprocess(plan = () => ({ exitCode: 0 })) {
  /** @type {object[]} */
  const spawns = []
  const service = {
    spawns,
    async resolveExecutable(command) {
      return command
    },
    spawn(spec) {
      const stdout = []
      const stderr = []
      /** @type {(outcome: { exitCode: number | null, signal: string | null }) => void} */
      let settle
      const record = {
        spec,
        argv: spec.argv,
        terminateCount: 0,
        abortCount: 0,
        finished: false,
        write(name, text) {
          (name === 'stdout' ? stdout : stderr).push(Buffer.from(String(text), 'utf8'))
        },
        finish(outcome = { exitCode: 0, signal: null }) {
          if (record.finished) return false
          record.finished = true
          settle(outcome)
          return true
        },
        onAbort: undefined,
        onTerminate: undefined,
      }
      const done = new Promise(resolve => { settle = resolve })
      record.done = done
      spec.signal?.addEventListener('abort', () => {
        record.abortCount += 1
        record.onAbort?.()
      }, { once: true })
      const handle = {
        collected: {
          stdout: reader(() => Buffer.concat(stdout)),
          stderr: reader(() => Buffer.concat(stderr)),
        },
        done,
        terminate() {
          record.terminateCount += 1
          record.onTerminate?.()
        },
      }
      spawns.push(record)
      const scripted = plan(spec, record) ?? {}
      if (typeof scripted.onAbort === 'function') record.onAbort = scripted.onAbort
      if (typeof scripted.onTerminate === 'function') record.onTerminate = scripted.onTerminate
      record.onTerminate ??= () => record.finish({ exitCode: null, signal: 'SIGTERM' })
      if (scripted.stdout !== undefined) record.write('stdout', scripted.stdout)
      if (scripted.stderr !== undefined) record.write('stderr', scripted.stderr)
      if (scripted.exitCode !== undefined) {
        queueMicrotask(() => record.finish({ exitCode: scripted.exitCode, signal: null }))
      }
      return handle
    },
  }
  return service
}

/**
 * Build the `veriguard status --json` payload a healthy binary would print.
 * @param {{ enabled: boolean, timeout_secs: number }} auditor - the cross auditor block.
 * @returns {string} status JSON.
 */
export function statusJson(auditor) {
  return JSON.stringify({ project_root: 'C:/project', cross_auditor: auditor })
}

/**
 * Build a minimal Host context plus the plugin's recorded side effects, so a
 * test can mount `apply()` against any subprocess double.
 * @param {object} subprocess - the `ctx.subprocess` seam to install.
 * @param {() => string} workingDirectory - session directory provider.
 * @param {string} [agentId] - id of the fake agent.
 * @returns {{ ctx: object, listeners: Map<string, Function>, state: object, agent: object }}
 */
export function createFakeHost(subprocess, workingDirectory, agentId = 'test-session') {
  /** @type {Map<string, Function>} */
  const listeners = new Map()
  const state = { steers: [], injections: [], infos: [], warns: [], tools: [] }
  const agent = {
    id: agentId,
    session: {
      deriveMessages() {
        return [
          { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'train the model' }] },
          { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'Training complete.' }] },
        ]
      },
    },
    inject(message) { state.injections.push(message) },
    steer(message) { state.steers.push(message) },
  }
  const ctx = {
    on(event, listener) {
      listeners.set(event, listener)
      return () => listeners.delete(event)
    },
    effect(fn) {
      const disposer = fn()
      return typeof disposer === 'function' ? disposer : undefined
    },
    logger: () => ({
      info(message) { state.infos.push(message) },
      warn(message) { state.warns.push(message) },
      error() {},
      debug() {},
    }),
    subprocess,
    workingDirectory: { get: workingDirectory, defaultDirectory: workingDirectory() },
    tools: { register(definition) { state.tools.push(definition); return () => {} } },
    systemPrompt: { section() { return () => {} }, getSectionOrder: () => 1_300 },
  }
  return { ctx, listeners, state, agent }
}

/**
 * Create an isolated project with a permissive non-auditing VeriGuard config.
 * @param {string} [prefix] - temp directory prefix (tests can use non-ASCII paths).
 * @returns {{ root: string, vault: string, cleanup(): void }}
 */
export function createProject(prefix = 'veriguard-dsh-') {
  const root = mkdtempSync(join(tmpdir(), prefix))
  const vault = join(root, '.vault')
  mkdirSync(join(root, 'eval'), { recursive: true })
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'eval', 'metrics.py'), 'def accuracy(preds, labels):\n    return 0.0\n')
  writeFileSync(join(root, 'src', 'train.py'), 'lr = 3e-4\n')
  const toml = [
    '[general]',
    'fail_closed = true',
    'desktop_alert = false',
    `vault_dir = "${vault.replaceAll('\\', '/')}"`,
    '',
    '[cross_auditor]',
    'enabled = false',
    '',
    '[ml_linter]',
    'enabled = true',
    '',
    '[[protection.rules]]',
    'paths = ["eval/**", "tests/**", "benchmarks/**", "data/raw/**", "RESEARCH_CONTRACT.md"]',
    'tier = "locked"',
    'note = "preset ml-research (test fixture)"',
    '',
  ].join('\n')
  writeFileSync(join(root, 'veriguard.toml'), toml)
  return {
    root,
    vault,
    cleanup() { rmSync(root, { recursive: true, force: true }) },
  }
}
