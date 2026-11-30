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
 * Create an isolated project with a permissive non-auditing VeriGuard config.
 * @returns {{ root: string, vault: string, cleanup(): void }}
 */
export function createProject() {
  const root = mkdtempSync(join(tmpdir(), 'veriguard-dsh-'))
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
  ].join('\n')
  writeFileSync(join(root, 'veriguard.toml'), toml)
  return {
    root,
    vault,
    cleanup() { rmSync(root, { recursive: true, force: true }) },
  }
}
