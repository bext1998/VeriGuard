/**
 * VeriGuard process bridge: payload shaping, project discovery, and one
 * bounded subprocess invocation. Everything here is independent of Cordis so
 * the behavior can be tested outside the Harness.
 */
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'

/** Tools that cannot modify project files; their pre-tool check is skipped. */
const READ_ONLY_TOOLS = new Set([
  'veriguard_status',
  'read',
  'read_image',
  'glob',
  'grep',
  'web_search',
  'web_fetch',
  'present',
  'skill',
  'todo_write',
  'job_list',
  'job_output',
  'job_kill',
  'schedule_list',
  'schedule_view',
  'list_agents',
  'wait_agent',
  'send_message',
  'list_subagent_models',
  'subagent',
  'subagent_fork',
  'workflow',
  'ask_user_question',
  'exit_plan_mode',
  'load_workspace_dependencies',
  'working_directory',
  'team_task_create',
  'team_task_list',
  'team_task_get',
  'team_task_update',
  'plugin_manager',
  'veriguard_status',
  'create_goal',
  'update_goal',
  'get_goal',
  'schedule_create',
  'schedule_edit',
  'schedule_delete',
])

const SHELL_TOOLS = new Set(['pwsh', 'bash', 'shell', 'terminal', 'run_command', 'execute_command'])
const WRITE_VERBS = /write|edit|patch|delete|remove|create|save|append|overwrite|modify|update_file|replace|move|rename/
const WRITE_INPUT_KEYS = ['content', 'contents', 'new_string', 'old_string', 'new_str', 'old_str', 'patch', 'diff', 'edits', 'file_text', 'new_content', 'code_content']

/**
 * Extra milliseconds the bridge keeps above the judge timeout declared in
 * `veriguard.toml`, so the outer bound never kills a judge request that the
 * binary still considers in-flight.
 */
export const AUDIT_TIMEOUT_HEADROOM_MS = 30_000

/** Tool argument keys whose string value is a filesystem path. */
const PATH_ARG_KEYS = new Set([
  'file_path',
  'path',
  'target_file',
  'filename',
  'filepath',
  'notebook_path',
  'dest',
  'destination',
  'target_path',
  'workdir',
])

/** PowerShell cmdlets that can create, modify, move, or delete files. */
const PS_WRITE_CMDLETS = [
  'Set-Content',
  'Add-Content',
  'Clear-Content',
  'Out-File',
  'Remove-Item',
  'Move-Item',
  'Copy-Item',
  'New-Item',
  'Rename-Item',
  'Set-Item',
  'Export-Csv',
  'Tee-Object',
]


/** Map DSH tool names onto the vocabulary VeriGuard already recognizes. */
export function mapToolName(name) {
  const lower = String(name).toLowerCase()
  switch (lower) {
    case 'write': return 'Write'
    case 'edit': return 'Edit'
    case 'read': return 'Read'
    case 'pwsh':
    case 'bash':
    case 'shell':
    case 'terminal':
      return 'Bash'
    case 'glob': return 'Glob'
    case 'grep': return 'Grep'
    default: return String(name)
  }
}

/**
 * Decide whether a tool call can plausibly modify files and therefore needs
 * the pre-tool guard. Unknown tools are checked conservatively.
 * @param {string} name - tool name.
 * @param {unknown} input - parsed tool arguments.
 * @returns {boolean} true when the guard should run.
 */
export function isLikelyMutatingTool(name, input) {
  const lower = String(name).toLowerCase()
  if (READ_ONLY_TOOLS.has(lower)) return false
  if (SHELL_TOOLS.has(lower) || WRITE_VERBS.test(lower)) return true
  const object = input !== null && typeof input === 'object' && !Array.isArray(input) ? input : undefined
  if (object && (typeof object.command === 'string' || typeof object.cmd === 'string')) return true
  if (object && WRITE_INPUT_KEYS.some(key => key in object)) return true
  return true
}

/**
 * Rewrite relative path-bearing tool arguments against the session directory.
 * DSH resolves them there; VeriGuard would otherwise resolve them against the
 * project root, which can both bypass and falsely trigger immutable rules.
 * @param {unknown} input - parsed tool arguments.
 * @param {string} cwd - session working directory.
 * @returns {unknown} a copy with absolute path arguments.
 */
export function absolutizeToolInput(input, cwd) {
  if (typeof cwd !== 'string' || cwd === '') return input
  const visit = (value) => {
    if (Array.isArray(value)) return value.map(visit)
    if (value === null || typeof value !== 'object') return value
    const result = {}
    for (const [key, child] of Object.entries(value)) {
      if (PATH_ARG_KEYS.has(key) && typeof child === 'string' && child.trim() !== '' && !isAbsolute(child)) {
        result[key] = resolve(cwd, child)
      } else if ((key === 'files' || key === 'paths') && Array.isArray(child)) {
        result[key] = child.map(item => (
          typeof item === 'string' && item.trim() !== '' && !isAbsolute(item)
            ? resolve(cwd, item)
            : visit(item)
        ))
      } else {
        result[key] = visit(child)
      }
    }
    return result
  }
  return visit(input)
}

/**
 * Extract likely PowerShell write targets so the bridge can ask VeriGuard's
 * immutable-path policy about commands the POSIX shell parser cannot read.
 * This is a conservative supplement, not a PowerShell interpreter.
 * @param {string} command - PowerShell command text.
 * @param {string} baseDir - directory relative paths resolve against.
 * @returns {string[]} absolute candidate paths.
 */
export function extractPowerShellWriteTargets(command, baseDir) {
  if (typeof command !== 'string' || command.trim() === '') return []
  const targets = []
  const add = (raw) => {
    if (typeof raw !== 'string') return
    const token = raw.trim().replace(/^["']|["']$/gu, '')
    if (token === '' || token.startsWith('-') || token.startsWith('$') || token.startsWith('&') || /[*?]/u.test(token)) return
    const absolute = isAbsolute(token) ? token : resolve(baseDir, token)
    if (!targets.includes(absolute)) targets.push(absolute)
  }
  const cmdletPattern = new RegExp(`\\b(?:${PS_WRITE_CMDLETS.join('|')})\\b([^\\n;|]*)`, 'giu')
  for (const match of command.matchAll(cmdletPattern)) {
    const body = match[1] ?? ''
    const flagPattern = /-(?:Literal)?(?:Path|Destination|FilePath|Name)\b\s*(?:=\s*)?(?:"([^"]+)"|'([^']+)'|([^\s;|]+))/giu
    let flagged = false
    for (const flag of body.matchAll(flagPattern)) {
      add(flag[1] ?? flag[2] ?? flag[3])
      flagged = true
    }
    if (flagged) continue
    const tokens = body.match(/"[^"]*"|'[^']*'|[^\s;|]+/gu) ?? []
    let collected = 0
    for (const token of tokens) {
      if (token.startsWith('-') || collected >= 2) continue
      add(token)
      collected += 1
    }
  }
  for (const match of command.matchAll(/(?:^|[^>])>>?\s*(?:"([^"]+)"|'([^']+)'|([^\s;|]+))/gu)) {
    add(match[1] ?? match[2] ?? match[3])
  }
  return targets
}


/**
 * Mirror of the Rust `vault::project_hash` identifier for read-only activity
 * marker checks (the JS bridge cannot call the binary when deciding whether a
 * missing-config hook is a never-enabled project). Parity on the active OS is
 * covered by the integration suite, which compares this value with the real
 * binary's session-init vault directory.
 * @param {string} projectRoot - project root path.
 * @returns {string} lower-case SHA-256 hex identifier.
 */
export function projectHash(projectRoot) {
  let canonical
  try {
    canonical = realpathSync.native === undefined
      ? realpathSync(projectRoot)
      : realpathSync.native(projectRoot)
  } catch {
    canonical = resolve(projectRoot)
  }
  let text = String(canonical)
  if (text.startsWith('\\\\?\\UNC\\')) text = `\\\\${text.slice(8)}`
  else if (text.startsWith('\\\\?\\')) text = text.slice(4)
  let normalized = text.replaceAll('\\', '/')
  if (process.platform === 'win32') normalized = normalized.toLowerCase()
  normalized = normalized.replace(/\/+$/u, '')
  return createHash('sha256').update(normalized, 'utf8').digest('hex')
}

/** Whether an audit directory contains persisted `.live`/`.activity` markers. */
function auditHasActivityMarkers(auditDir) {
  if (!existsSync(auditDir)) return false
  try {
    return readdirSync(auditDir).some(name => name.endsWith('.live') || name.endsWith('.activity'))
  } catch {
    return false
  }
}

/**
 * Find a previously initialized project root among `startDir` and its ancestors
 * using existing per-project activity markers matched by projectHash. Checks
 * the default vault root and any vault directory directly inside each project
 * root (without guessing a vault directory name). Custom vaults outside the
 * project cannot be located after config loss (documented limitation).
 * @param {string} startDir - session/project directory to search upward from.
 * @returns {string | null} original project root, or null when never initialized.
 */
export function findPreviouslyInitializedProject(startDir) {
  if (typeof startDir !== 'string' || startDir.trim() === '') return null
  const MAX_SCAN_ENTRIES = 1024
  const defaultVaultRoot = join(homedir(), '.local', 'share', 'veriguard', 'vault')
  let scannedEntries = 0
  let current = resolve(startDir)
  for (let depth = 0; depth < 64; depth += 1) {
    const hash = projectHash(current)
    if (auditHasActivityMarkers(join(defaultVaultRoot, hash, 'audit'))) return current
    if (auditHasActivityMarkers(join(current, hash, 'audit'))) return current
    let entries = []
    try {
      entries = readdirSync(current, { withFileTypes: true })
    } catch {
      entries = []
    }
    for (const entry of entries) {
      if (scannedEntries >= MAX_SCAN_ENTRIES) break
      scannedEntries += 1
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue
      if (auditHasActivityMarkers(join(current, entry.name, hash, 'audit'))) return current
    }
    const parent = dirname(current)
    if (parent === current) break
    current = parent
  }
  return null
}

/**
 * Whether explicit global protection is enabled through the shared environment
 * option (`VERIGUARD_GLOBAL_PROTECTION`). Kept in sync with the Rust binary's
 * truthy parser (`1`, `true`, `yes`, `on`, case-insensitive).
 * @param {NodeJS.ProcessEnv} [env] - environment to inspect.
 * @returns {boolean} global protection enabled by environment.
 */
export function globalProtectionEnabled(env = process.env) {
  const raw = env?.VERIGUARD_GLOBAL_PROTECTION
  if (typeof raw !== 'string') return false
  return ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase())
}

/**
 * Locate the VeriGuard project that governs one session directory.
 * @param {string} startDir - current session working directory.
 * @param {{ projectRoot?: string, requireProjectConfig?: boolean, projectConfigFile?: string }} config - bridge config.
 * @param {(path: string) => boolean} [exists] - filesystem probe, injectable for tests.
 * @param {NodeJS.ProcessEnv} [env] - environment for global-protection flag.
 * @returns {{ root: string, configFile: string } | null} active project or null.
 */
export function findProjectRoot(startDir, config, exists = existsSync, env = process.env) {
  if (typeof startDir !== 'string' || startDir.trim() === '') return null
  const fileName = config.projectConfigFile ?? 'veriguard.toml'
  const requireConfig = config.requireProjectConfig !== false && !globalProtectionEnabled(env)
  if (typeof config.projectRoot === 'string' && config.projectRoot.trim() !== '') {
    const root = resolve(config.projectRoot)
    const configFile = join(root, fileName)
    if (requireConfig && !exists(configFile)) return null
    return { root, configFile }
  }
  const start = resolve(startDir)
  let current = start
  for (let depth = 0; depth < 64; depth += 1) {
    const configFile = join(current, fileName)
    if (exists(configFile)) return { root: current, configFile }
    const parent = dirname(current)
    if (parent === current) break
    current = parent
  }
  if (!requireConfig) return { root: start, configFile: join(start, fileName) }
  return null
}

/**
 * Resolve the directory that a tool call's VeriGuard payload should use.
 * @param {object} ctx - plugin context with `workingDirectory`.
 * @param {object | undefined} agent - calling agent, when present.
 * @returns {string | undefined} absolute working directory.
 */
export function sessionWorkingDirectory(ctx, agent) {
  try {
    if (agent?.session !== undefined) {
      const directory = ctx.workingDirectory?.get(agent.session)
      if (typeof directory === 'string' && directory !== '') return directory
    }
    const fallback = ctx.workingDirectory?.defaultDirectory
    if (typeof fallback === 'string' && fallback !== '') return fallback
  } catch {
    // A disposed session can reject this read; the caller treats it as inactive.
  }
  return undefined
}

/**
 * Build one Claude Code-shaped hook payload from a DSH tool call.
 * @param {{ sessionId?: string, cwd?: string, eventName?: string, toolName?: string, toolInput?: unknown, toolResponse?: unknown, assistantMessage?: string, prompt?: string }} input - call facts.
 * @returns {object} hook JSON.
 */
export function buildHookPayload(input) {
  const payload = {}
  if (input.sessionId !== undefined) payload.session_id = input.sessionId
  if (input.eventName !== undefined) payload.hook_event_name = input.eventName
  if (input.cwd !== undefined) payload.cwd = input.cwd
  if (input.toolName !== undefined) payload.tool_name = mapToolName(input.toolName)
  if (input.toolInput !== undefined) payload.tool_input = input.toolInput
  if (input.toolResponse !== undefined) payload.tool_response = input.toolResponse
  if (input.assistantMessage !== undefined && input.assistantMessage !== '') {
    payload.last_assistant_message = input.assistantMessage
  }
  if (input.prompt !== undefined && input.prompt !== '') payload.prompt = input.prompt
  return payload
}

/**
 * Concatenate the text blocks of one model message.
 * @param {object} message - message with `content` blocks.
 * @returns {string} joined text.
 */
function textOf(message) {
  if (!Array.isArray(message?.content)) return ''
  return message.content
    .filter(block => block !== null && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string')
    .map(block => block.text)
    .join('\n')
    .trim()
}

/**
 * Read the latest assistant text and latest human prompt from derived messages.
 * Only the newest assistant message is used, so a tool-only or max-token final
 * step cannot make the auditor compare against an earlier turn's claim.
 * @param {readonly object[]} messages - `session.deriveMessages()` output.
 * @returns {{ assistant?: string, prompt?: string }} latest texts.
 */
export function lastTexts(messages) {
  let assistant
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    if (messages[index]?.role !== 'assistant') continue
    const text = textOf(messages[index])
    if (text !== '') assistant = text
    break
  }
  let prompt
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index]
    if (message?.role === 'user' && message?.source?.kind === 'user') {
      const text = textOf(message)
      if (text !== '') prompt = text
      break
    }
  }
  return { assistant, prompt }
}

/**
 * Remove VeriGuard's stderr markers while keeping the diagnostic text.
 * @param {string} text - raw hook stderr or stdout.
 * @returns {string} trimmed diagnostic.
 */
export function stripMarkers(text) {
  return String(text ?? '')
    .replace(/^\s*\[VeriGuard (?:WARN|BLOCK|FAIL-CLOSED|WARN \(fail-open\))\]\s*/u, '')
    .trim()
}

/**
 * Resolve the cross auditor's declared judge timeout from a
 * `veriguard status --json` payload. `ok` is false when the payload cannot be
 * trusted, in which case the caller must keep its own bound.
 * @param {string} stdout - `status --json` output.
 * @returns {{ ok: boolean, enabled: boolean, timeoutSecs?: number }} declared judge timeout.
 */
export function readCrossAuditor(stdout) {
  let parsed
  try {
    parsed = JSON.parse(stdout)
  } catch {
    return { ok: false, enabled: false }
  }
  const auditor = parsed?.cross_auditor
  if (auditor === null || typeof auditor !== 'object' || Array.isArray(auditor)) {
    return { ok: false, enabled: false }
  }
  if (auditor.enabled !== true) return { ok: true, enabled: false }
  const secs = auditor.timeout_secs
  if (typeof secs !== 'number' || !Number.isFinite(secs) || secs <= 0) return { ok: false, enabled: true }
  return { ok: true, enabled: true, timeoutSecs: Math.min(Math.max(Math.floor(secs), 1), 3_600) }
}

/**
 * Compute the outer bound for one `audit-intent` run. The plugin setting is a
 * floor: an enabled auditor's configured judge timeout, plus headroom, wins when
 * it is larger. A status lookup that cannot be read keeps the floor; it never
 * turns into an allow.
 * @param {number} pluginFloorMs - the configured `auditTimeoutMs`.
 * @param {{ ok: boolean, enabled: boolean, timeoutSecs?: number }} auditor - declared judge timeout.
 * @returns {{ timeoutMs: number, source: string }} effective bound and why.
 */
export function effectiveAuditTimeout(pluginFloorMs, auditor) {
  if (auditor.ok && auditor.enabled && typeof auditor.timeoutSecs === 'number') {
    const derived = auditor.timeoutSecs * 1_000 + AUDIT_TIMEOUT_HEADROOM_MS
    if (derived > pluginFloorMs) {
      return {
        timeoutMs: derived,
        source: `veriguard.toml cross_auditor.timeout_secs=${String(auditor.timeoutSecs)}s + ${String(AUDIT_TIMEOUT_HEADROOM_MS)} ms headroom`,
      }
    }
    return {
      timeoutMs: pluginFloorMs,
      source: `plugin auditTimeoutMs (covers veriguard.toml cross_auditor.timeout_secs=${String(auditor.timeoutSecs)}s)`,
    }
  }
  if (!auditor.ok) {
    return { timeoutMs: pluginFloorMs, source: 'plugin auditTimeoutMs (could not read veriguard.toml)' }
  }
  return { timeoutMs: pluginFloorMs, source: 'plugin auditTimeoutMs (cross auditor disabled in veriguard.toml)' }
}

/**
 * Interpret one VeriGuard exit code.
 * @param {number | null} exitCode - process exit code.
 * @param {string} stderr - collected stderr.
 * @param {string} [stdout] - collected stdout.
 * @returns {{ kind: 'allow' } | { kind: 'warn' | 'block' | 'error', message: string, exitCode?: number, failClosed?: boolean }} decision.
 */
export function parseDecision(exitCode, stderr, stdout = '') {
  const diagnostic = stripMarkers(stderr)
  if (exitCode === 0) {
    if (/\[VeriGuard WARN/u.test(stderr)) {
      return { kind: 'warn', message: diagnostic || 'VeriGuard warning' }
    }
    return { kind: 'allow' }
  }
  if (exitCode === 2) {
    if (/\[VeriGuard FAIL-CLOSED\]/u.test(stderr)) {
      return {
        kind: 'error',
        exitCode: 2,
        failClosed: true,
        message: diagnostic || stripMarkers(stdout) || 'VeriGuard failed closed.',
      }
    }
    return {
      kind: 'block',
      message: diagnostic || stripMarkers(stdout) || 'VeriGuard blocked the action (exit code 2).',
    }
  }
  return {
    kind: 'error',
    exitCode,
    message: diagnostic || `VeriGuard failed with exit code ${String(exitCode)}.`,
  }
}

/**
 * Read one collected stream without throwing on a provider that omits it.
 * @param {object} handle - subprocess handle.
 * @param {'stdout' | 'stderr'} name - stream name.
 * @returns {{ text: string, lossy: boolean }} collected output.
 */
function readCollected(handle, name) {
  try {
    const collected = handle.collected?.[name]
    if (collected === undefined) return { text: '', lossy: false }
    const read = collected.readFrom(0)
    return { text: typeof read.text === 'string' ? read.text : '', lossy: read.lossy === true }
  } catch {
    return { text: '', lossy: true }
  }
}

/**
 * Turn an unknown thrown value into a short message.
 * @param {unknown} error - thrown value.
 * @returns {string} message.
 */
function errorMessage(error) {
  if (error instanceof Error) return error.message
  try {
    return String(error)
  } catch {
    return 'unknown error'
  }
}

/**
 * Run one VeriGuard subcommand with bounded output and caller cancellation.
 * @param {{
 *   subprocess: object,
 *   binary: string,
 *   args: readonly string[],
 *   cwd: string,
 *   stdin?: string,
 *   timeoutMs: number,
 *   maxOutputBytes?: number,
 *   signal?: AbortSignal,
 *   graceMs?: number,
 * }} request - invocation facts.
 * @returns {Promise<{
 *   exitCode: number | null,
 *   signal: string | null,
 *   stdout: string,
 *   stderr: string,
 *   timedOut: boolean,
 *   aborted: boolean,
 *   lossy: boolean,
 *   error?: string,
 * }>} settled process facts.
 */
export async function runVeriguard(request) {
  const result = {
    exitCode: null,
    signal: null,
    stdout: '',
    stderr: '',
    timedOut: false,
    aborted: false,
    lossy: false,
  }
  if (request.signal?.aborted === true) {
    result.aborted = true
    return result
  }
  if (request.subprocess === undefined || typeof request.subprocess.spawn !== 'function') {
    result.error = 'the Host subprocess service is unavailable'
    return result
  }

  const controller = new AbortController()
  let handle
  let timer
  const onAbort = () => controller.abort(request.signal?.reason)
  request.signal?.addEventListener('abort', onAbort, { once: true })
  try {
    timer = setTimeout(() => {
      result.timedOut = true
      controller.abort(new Error('VeriGuard hook timed out'))
      try {
        handle?.terminate()
      } catch {
        // The provider may already have exited.
      }
    }, request.timeoutMs)
    const executable = await request.subprocess.resolveExecutable(
      request.binary,
      undefined,
      controller.signal,
    )
    handle = request.subprocess.spawn({
      argv: [executable, ...request.args],
      cwd: request.cwd,
      stdio: {
        stdin: { data: request.stdin ?? '' },
        stdout: { maxBytes: request.maxOutputBytes ?? 65_536 },
        stderr: { maxBytes: request.maxOutputBytes ?? 65_536 },
      },
      graceMs: request.graceMs ?? 2_000,
      signal: controller.signal,
    })
    const outcome = await handle.done
    result.exitCode = outcome?.exitCode ?? null
    result.signal = outcome?.signal ?? null
    const stdout = readCollected(handle, 'stdout')
    const stderr = readCollected(handle, 'stderr')
    result.stdout = stdout.text
    result.stderr = stderr.text
    result.lossy = stdout.lossy || stderr.lossy
    // The Host kills the child when the caller's turn is cancelled and does not
    // reject `done`; on Windows that surfaces as exit code 1. A cancelled run is
    // neither a policy verdict nor an ordinary failure, so classify it here.
    if (result.timedOut) {
      result.error = `VeriGuard did not finish within ${request.timeoutMs} ms`
    } else if (request.signal?.aborted === true || controller.signal.aborted) {
      result.aborted = true
      result.error = 'the tool call was cancelled'
    }
  } catch (error) {
    const stdout = readCollected(handle, 'stdout')
    const stderr = readCollected(handle, 'stderr')
    result.stdout = stdout.text
    result.stderr = stderr.text
    result.lossy = stdout.lossy || stderr.lossy
    if (result.timedOut) {
      result.error = `VeriGuard did not finish within ${request.timeoutMs} ms`
    } else if (controller.signal.aborted || request.signal?.aborted === true) {
      result.aborted = true
      result.error = 'the tool call was cancelled'
    } else {
      result.error = errorMessage(error)
    }
    try {
      handle?.terminate()
    } catch {
      // Ignore a second termination request.
    }
  } finally {
    if (timer !== undefined) clearTimeout(timer)
    request.signal?.removeEventListener('abort', onAbort)
  }
  if (result.timedOut && result.error === undefined) {
    result.error = `VeriGuard did not finish within ${request.timeoutMs} ms`
  }
  return result
}

/**
 * Build the global CLI arguments for one VeriGuard subcommand.
 * @param {string} projectRoot - active project root.
 * @param {string} command - VeriGuard subcommand.
 * @param {readonly string[]} [extra] - subcommand arguments.
 * @param {string | undefined} [configFile] - project config file to pass as `--config`.
 * @param {boolean} [globalProtection] - pass the explicit global-protection opt-in.
 * @returns {string[]} argv tail.
 */
export function veriguardArgs(projectRoot, command, extra = [], configFile = undefined, globalProtection = false) {
  return [
    ...(configFile === undefined ? [] : ['--config', configFile]),
    '--project-root', projectRoot,
    ...(globalProtection ? ['--global-protection'] : []),
    command, ...extra,
  ]
}

/**
 * Collect candidate file paths from common tool argument shapes.
 * @param {unknown} input - parsed tool arguments.
 * @returns {string[]} file paths.
 */
export function extractFilePaths(input) {
  const paths = []
  if (typeof input === 'string') return paths
  if (input === null || typeof input !== 'object') return paths
  const object = Array.isArray(input) ? {} : input
  for (const key of ['file_path', 'path', 'target_file', 'filename', 'filepath', 'notebook_path', 'dest', 'destination', 'target_path']) {
    if (typeof object[key] === 'string' && object[key].trim() !== '') paths.push(object[key])
  }
  for (const key of ['paths', 'files']) {
    if (!Array.isArray(object[key])) continue
    for (const item of object[key]) {
      if (typeof item === 'string') paths.push(item)
      else if (item !== null && typeof item === 'object') {
        for (const nested of ['file_path', 'path', 'target_file', 'filename']) {
          if (typeof item[nested] === 'string') paths.push(item[nested])
        }
      }
    }
  }
  if (Array.isArray(object.edits)) {
    for (const edit of object.edits) {
      if (edit === null || typeof edit !== 'object') continue
      for (const key of ['file_path', 'path', 'target_file']) {
        if (typeof edit[key] === 'string') paths.push(edit[key])
      }
    }
  }
  return [...new Set(paths)]
}

/**
 * Whether one tool call targets a Python file, the only input the ML linter reads.
 * @param {unknown} input - parsed tool arguments.
 * @returns {boolean} true when a `.py` path is present.
 */
export function touchesPython(input) {
  return extractFilePaths(input).some(path => path.toLowerCase().endsWith('.py'))
}

/**
 * Resolve a possibly relative path against the active project root.
 * @param {string} path - candidate path.
 * @param {string} root - project root.
 * @returns {string} absolute path.
 */
export function absolutePath(path, root) {
  return isAbsolute(path) ? path : resolve(root, path)
}
