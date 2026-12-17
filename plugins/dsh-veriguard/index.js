/**
 * VeriGuard guardrails for DeepSeek Harness.
 *
 * The bundle maps VeriGuard's Claude Code lifecycle hooks onto Harness seams:
 * `agent/created` → session-init, `tools/pre-execute` → pre-tool,
 * `tools/post-execute` → post-tool (ML lint + grant finalize + baseline), and
 * `agent/turn-stopping` → audit-intent. VeriGuard remains the single policy engine; this plugin only
 * shapes payloads, runs the binary through the Host subprocess seam, and turns
 * exit codes into Harness decisions.
 *
 * @module @local/veriguard-dsh
 */
import { randomUUID } from 'node:crypto'
import { existsSync, statSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { Config, DEFAULTS, normalizeConfig } from './lib/config.js'
import {
  absolutizeToolInput,
  buildHookPayload,
  effectiveAuditTimeout,
  extractPowerShellWriteTargets,
  findPreviouslyInitializedProject,
  findProjectRoot,
  globalProtectionEnabled,
  isLikelyMutatingTool,
  lastTexts,
  parseDecision,
  readCrossAuditor,
  runVeriguard,
  sessionWorkingDirectory,
  veriguardArgs,
} from './lib/veriguard.js'

/** Host services required before the bridge can do anything. */
export const inject = ['tools', 'subprocess', 'workingDirectory', 'systemPrompt']

export { Config }

/**
 * Build the policy reminder for the enabled checks only.
 * @param {object} config - bridge config.
 * @returns {string} prompt text, or '' when no policy check is enabled.
 */
function policySection(config) {
  const parts = [`VeriGuard is enforcing this workspace's research-integrity policy (${config.projectConfigFile}).`]
  if (config.preTool) {
    parts.push(
      `Edits to paths protected by ${config.projectConfigFile} are checked against immutable globs and blocked when they match; a blocked write is a policy decision, not a transient error.`,
      'Mutable files are snapshotted before each edit in VeriGuard\'s local vault.',
    )
  }
  if (config.mlLint) {
    parts.push('Successful Python edits are scanned for silent gradient, dataset, VRAM, and benchmark manipulation patterns.')
  }
  if (config.intentAudit) {
    parts.push('Before a turn closes, an independent auditor compares your summary with the contract and the real diff; if it objects, correct the work or report the verified failure honestly.')
  }
  return parts.length > 1 ? parts.join(' ') : ''
}

/** Text shown to the model after the intent auditor rejects a turn. */
const AUDIT_PREFIX = [
  '[VeriGuard cross-model audit BLOCK]',
  'The independent auditor rejected this turn\'s completion.',
  'Correct the underlying work or report the verified failure honestly; do not repeat the same summary.',
  '',
].join('\n')

/** Collected-output cap for the `status --json` probe; its payload lists grants. */
const STATUS_JSON_MAX_BYTES = 131_072

/** How long a failed `status --json` probe stays cached before it is retried. */
const AUDIT_TIMEOUT_RETRY_MS = 30_000

/**
 * Build a Harness user message owned by this plugin.
 * @param {string} text - message text.
 * @returns {object} a complete UserMessage.
 */
function pluginMessage(text) {
  return {
    id: randomUUID(),
    role: 'user',
    content: [{ type: 'text', text }],
    source: { kind: 'veriguard' },
  }
}

/**
 * Format a pre-tool denial for the model.
 * @param {string} toolName - blocked tool.
 * @param {{ kind: string, message: string, exitCode?: number }} decision - parsed VeriGuard decision.
 * @param {object} run - raw runner result.
 * @param {object} config - bridge config.
 * @returns {string} denial reason.
 */
function denialReason(toolName, decision, run, config) {
  if (decision.kind === 'block') {
    return `VeriGuard blocked tool "${toolName}": ${decision.message}`
  }
  const detail = run.error ?? decision.message
  return [
    `VeriGuard could not verify tool "${toolName}": ${detail}.`,
    `The action was blocked because failClosed is enabled (binary: "${config.binary}").`,
    'Install VeriGuard, then restart DeepSeek Harness or point the plugin\'s binary setting at the absolute executable path;',
    'do not route the change through another tool.',
  ].join(' ')
}

/**
 * Describe a failed hook run for a diagnostic.
 * @param {object} run - runner result.
 * @returns {string} non-empty failure text.
 */
function runErrorText(run) {
  return run.error ?? (run.stderr.trim() || `exit code ${String(run.exitCode)}`)
}

/**
 * Register the VeriGuard bridge.
 * @param {object} ctx - plugin context with the services in {@link inject}.
 * @param {object} [rawConfig] - Loader row config.
 */
export function apply(ctx, rawConfig) {
  const validation = normalizeConfig(rawConfig)
  const config = validation.value ?? { ...DEFAULTS }
  const logger = ctx.logger('veriguard')
  const initializedSessions = new Set()
  const auditTurns = new Map()
  const lastAudits = new Map()
  const auditTimeouts = new Map()

  /**
   * Log without letting a logging failure change a guard decision.
   * @param {'info' | 'warn'} level - log level.
   * @param {string} message - text.
   */
  function log(level, message) {
    try {
      logger[level](message)
    } catch {
      // Logging must never alter policy.
    }
  }

  if (validation.issues !== undefined) {
    log('warn', `invalid configuration, using defaults: ${validation.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`).join('; ')}`)
  }

  /**
   * Resolve the active VeriGuard project and the session directory it serves.
   * @param {object | undefined} agent - calling agent.
   * @returns {{ root: string, configFile: string, cwd: string } | null} active project.
   */
  function resolveProject(agent) {
    if (!config.enabled) return null
    const cwd = sessionWorkingDirectory(ctx, agent)
    if (cwd === undefined) return null
    const project = findProjectRoot(cwd, config)
    return project === null ? null : { ...project, cwd }
  }

  /**
   * Resolve a project for actual guard hooks. When no config is discovered,
   * still give the binary a chance to inspect existing per-project activity
   * markers: a previously initialized project fails closed on missing config,
   * while a never-enabled project gets the binary's inert allow (exit 0).
   * Status/prompt resolution keeps using resolveProject() so unconfigured
   * sessions remain visibly inactive.
   * @param {object | undefined} agent - calling agent.
   * @returns {{ root: string, configFile: string, cwd: string, probeMissingConfig?: boolean } | null} hook project.
   */
  function resolveHookProject(agent) {
    if (!config.enabled) return null
    const cwd = sessionWorkingDirectory(ctx, agent)
    if (cwd === undefined) return null
    const project = findProjectRoot(cwd, config)
    if (project !== null) return { ...project, cwd }
    const fileName = config.projectConfigFile ?? 'veriguard.toml'
    const pinned = typeof config.projectRoot === 'string' && config.projectRoot.trim() !== ''
    const searchRoot = pinned ? resolve(config.projectRoot) : resolve(cwd)
    const previouslyInitializedRoot = findPreviouslyInitializedProject(searchRoot)
    if (previouslyInitializedRoot === null) return null
    return {
      root: previouslyInitializedRoot,
      configFile: join(previouslyInitializedRoot, fileName),
      cwd,
      probeMissingConfig: true,
    }
  }

  /**
   * Run one VeriGuard subcommand for a payload.
   * @param {string} command - subcommand.
   * @param {object} payload - hook JSON.
   * @param {{ root: string, configFile: string }} project - active project.
   * @param {number} timeoutMs - bounded runtime.
   * @param {AbortSignal | undefined} signal - caller cancellation.
   * @param {string[]} [extraArgs] - extra CLI arguments after the subcommand.
   * @returns {Promise<object>} runner result.
   */
  function runHook(command, payload, project, timeoutMs, signal, extraArgs = []) {
    const configExists = existsSync(project.configFile)
    const globalProtection = !configExists
      && (config.requireProjectConfig === false || globalProtectionEnabled())
    return runVeriguard({
      subprocess: ctx.subprocess,
      binary: config.binary,
      args: veriguardArgs(
        project.root,
        command,
        extraArgs,
        configExists ? project.configFile : undefined,
        globalProtection,
      ),
      cwd: project.root,
      stdin: JSON.stringify(payload),
      timeoutMs,
      maxOutputBytes: config.maxOutputBytes,
      signal,
    })
  }

  /**
   * Convert a runner result into a decision, including infrastructure failures.
   * @param {object} run - runner result.
   * @returns {{ kind: string, message: string, exitCode?: number }} decision.
   */
  function decisionOf(run) {
    if (run.error !== undefined) return { kind: 'error', message: run.error }
    const decision = parseDecision(run.exitCode, run.stderr, run.stdout)
    if (decision.kind === 'allow' && run.lossy) {
      return { kind: 'warn', message: 'VeriGuard output exceeded maxOutputBytes; the full stream stayed in the Host log.' }
    }
    return decision
  }

  /**
   * Close Vault session liveness and pending-audit state without calling the
   * judge. Used when the turn is allowed to end outside a successful audit
   * (intentAudit disabled, fail-open, or the steer cap reached).
   * @param {object} agent - session agent.
   * @param {{ root: string, configFile: string }} project - active project.
   * @param {AbortSignal | undefined} signal - caller cancellation.
   * @param {boolean} [clearPending] - also clear pending-audit state (when auditing is disabled entirely).
   * @returns {Promise<void>} after the close hook settles.
   */
  async function closeSessionTurn(agent, project, signal, clearPending = false) {
    const payload = buildHookPayload({
      sessionId: agent.id,
      cwd: project.root,
      eventName: 'Stop',
    })
    const args = clearPending ? ['--close-only', '--clear-pending'] : ['--close-only']
    const run = await runHook(
      'audit-intent',
      payload,
      project,
      config.postToolTimeoutMs,
      signal,
      args,
    )
    if (run.aborted) return
    const decision = decisionOf(run)
    if (decision.kind === 'block' || decision.kind === 'error') {
      log('warn', `could not close VeriGuard session state for ${project.root}: ${decision.message}`)
    }
  }

  /**
   * Resolve the audit-intent bound that actually applies to one project. The
   * plugin `auditTimeoutMs` is a floor: when `veriguard.toml` enables the cross
   * auditor with a longer judge timeout, the outer bound must not kill the judge
   * request the binary still considers in-flight. Results are cached per config
   * file and its modification time; a failed probe keeps the floor (never an
   * allow) and is retried after a short backoff.
   * @param {{ root: string, configFile: string }} project - active project.
   * @param {AbortSignal | undefined} signal - caller cancellation.
   * @returns {Promise<{ timeoutMs: number, source: string }>}
   */
  async function auditTimeoutFor(project, signal) {
    const floor = () => effectiveAuditTimeout(config.auditTimeoutMs, { ok: false, enabled: false })
    let mtimeMs
    try {
      mtimeMs = statSync(project.configFile).mtimeMs
    } catch {
      // No config file: VeriGuard's compiled defaults decide, and the plugin
      // cannot know the judge timeout, so the floor stays in charge.
      return floor()
    }
    const cached = auditTimeouts.get(project.configFile)
    const fresh = cached !== undefined
      && cached.mtimeMs === mtimeMs
      && (cached.retryAt === undefined || cached.retryAt > Date.now())
    if (fresh) return { timeoutMs: cached.timeoutMs, source: cached.source }

    const run = await runVeriguard({
      subprocess: ctx.subprocess,
      binary: config.binary,
      args: veriguardArgs(
        project.root,
        'status',
        ['--json'],
        existsSync(project.configFile) ? project.configFile : undefined,
      ),
      cwd: project.root,
      stdin: '',
      timeoutMs: config.preToolTimeoutMs,
      maxOutputBytes: Math.max(config.maxOutputBytes, STATUS_JSON_MAX_BYTES),
      signal,
    })
    if (run.aborted) {
      // The caller is going away; do not cache a probe that never completed.
      return floor()
    }
    const declared = run.error === undefined && run.exitCode === 0 && !run.lossy
      ? readCrossAuditor(run.stdout)
      : { ok: false, enabled: false }
    const resolved = effectiveAuditTimeout(config.auditTimeoutMs, declared)
    if (!declared.ok) {
      log('warn', `could not read cross_auditor from ${project.configFile}: ${runErrorText(run)}; keeping the plugin auditTimeoutMs bound of ${resolved.timeoutMs} ms`)
      auditTimeouts.set(project.configFile, { mtimeMs, ...resolved, retryAt: Date.now() + AUDIT_TIMEOUT_RETRY_MS })
      return resolved
    }
    auditTimeouts.set(project.configFile, { mtimeMs, ...resolved })
    return resolved
  }

  /**
   * Extract PowerShell write targets using the same workdir resolution as the
   * pre-check so post-tool grant finalization can resolve the identical paths.
   * @param {object} exec - tool call.
   * @param {{ root: string, configFile: string, cwd: string }} project - active project.
   * @returns {{ base: string, targets: string[] } | null} write info, or null.
   */
  function powerShellWriteInfo(exec, project) {
    const command = exec.arguments?.command
    if (typeof command !== 'string' || command.trim() === '') return null
    const workdir = exec.arguments?.workdir
    const base = typeof workdir === 'string' && workdir.trim() !== ''
      ? (isAbsolute(workdir) ? workdir : resolve(project.cwd, workdir))
      : project.cwd
    const targets = extractPowerShellWriteTargets(command, base)
    if (targets.length === 0) return null
    return { base, targets }
  }

  /**
   * Supplement VeriGuard's POSIX shell parser with a PowerShell write-target
   * check. VeriGuard remains the immutable-path authority: this only extracts
   * likely targets and asks `pre-tool` about them as a synthetic write.
   * @param {object} exec - pending tool call.
   * @param {{ root: string, configFile: string, cwd: string }} project - active project.
   * @param {AbortSignal | undefined} signal - caller cancellation.
   * @returns {Promise<object | null>} a denial/cancel decision, or null to continue.
   */
  async function checkPowerShellWrites(exec, project, signal) {
    const info = powerShellWriteInfo(exec, project)
    if (info === null) return null
    const payload = buildHookPayload({
      sessionId: exec.agent?.id,
      cwd: info.base,
      eventName: 'PreToolUse',
      toolName: 'Write',
      toolInput: { files: info.targets.map(file_path => ({ file_path })) },
    })
    const run = await runHook('pre-tool', payload, project, config.preToolTimeoutMs, signal)
    if (run.aborted) return { kind: 'cancel' }
    const decision = decisionOf(run)
    if (decision.kind === 'block' || (decision.kind === 'error' && config.failClosed)) {
      const reason = `VeriGuard blocked a PowerShell write target: ${decision.message}`
      log('warn', `PowerShell pre-check blocked in ${project.root}: ${decision.message}`)
      return {
        kind: 'deny',
        reason,
        info: { name: 'VeriGuard', code: 'VERIGUARD_PWSH_BLOCKED' },
      }
    }
    if (decision.kind === 'error') log('warn', `PowerShell pre-check failed open: ${decision.message}`)
    if (decision.kind === 'warn') log('warn', `PowerShell pre-check warning: ${decision.message}`)
    return null
  }

  ctx.on('agent/created', async ({ agent, source, signal }) => {
    if (!config.sessionInit || !config.enabled) return
    if (source === 'clear' || source === 'compact') return
    const header = agent.session?.header
    if (header?.origin === 'subagent' || (header?.delegationDepth ?? 0) > 0) return
    if (initializedSessions.has(agent.id)) return
    const project = resolveHookProject(agent)
    if (project === null) return
    initializedSessions.add(agent.id)
    const payload = buildHookPayload({
      sessionId: agent.id,
      cwd: project.root,
      eventName: 'SessionStart',
    })
    const run = await runHook('session-init', payload, project, config.sessionInitTimeoutMs, signal)
    if (run.aborted) return
    const decision = decisionOf(run)
    if (decision.kind === 'block' || decision.kind === 'error') {
      const detail = decision.message
      log('warn', `session-init failed for ${project.root}: ${detail}`)
      try {
        agent.inject(pluginMessage(
          `[VeriGuard] Session baseline initialization failed: ${detail}. `
          + 'Per-edit snapshots and pre-tool policy checks remain active.',
        ))
      } catch {
        // An agent can be disposed while its baseline runs.
      }
    }
  })

  ctx.on('tools/pre-execute', async (exec, next) => {
    if (!config.preTool || !config.enabled) return next()
    if (!isLikelyMutatingTool(exec.name, exec.arguments)) return next()
    const project = resolveHookProject(exec.agent)
    if (project === null) return next()
    if (exec.signal?.aborted === true) return { kind: 'cancel' }
    if (exec.name.toLowerCase() === 'pwsh' && project.probeMissingConfig !== true) {
      const powershellDenial = await checkPowerShellWrites(exec, project, exec.signal)
      if (powershellDenial !== null) return powershellDenial
    }
    const toolInput = absolutizeToolInput(exec.arguments, project.cwd)
    const payload = buildHookPayload({
      sessionId: exec.agent?.id,
      cwd: project.cwd,
      eventName: 'PreToolUse',
      toolName: exec.name,
      toolInput,
    })
    const run = await runHook('pre-tool', payload, project, config.preToolTimeoutMs, exec.signal)
    if (run.aborted) return { kind: 'cancel' }
    const decision = decisionOf(run)
    if (decision.kind === 'block' || (decision.kind === 'error' && config.failClosed)) {
      const reason = denialReason(exec.name, decision, run, config)
      log('warn', `pre-tool blocked "${exec.name}" in ${project.root}: ${decision.message}`)
      return {
        kind: 'deny',
        reason,
        info: { name: 'VeriGuard', code: 'VERIGUARD_BLOCKED' },
      }
    }
    if (decision.kind === 'error') log('warn', `pre-tool failed open for "${exec.name}": ${decision.message}`)
    if (decision.kind === 'warn') log('warn', `pre-tool warning for "${exec.name}": ${decision.message}`)
    return next()
  })

  ctx.on('tools/post-execute', async (exec, result, next) => {
    if (!config.enabled) return next()
    if (result.isError || !isLikelyMutatingTool(exec.name, exec.arguments)) return next()
    const project = resolveHookProject(exec.agent)
    if (project === null) return next()
    if (exec.signal?.aborted === true) return next()
    let toolInput = absolutizeToolInput(exec.arguments, project.cwd)
    if (exec.name.toLowerCase() === 'pwsh') {
      const info = powerShellWriteInfo(exec, project)
      if (info !== null) {
        const baseInput = toolInput !== null && typeof toolInput === 'object' ? toolInput : {}
        const existingFiles = Array.isArray(baseInput.files) ? baseInput.files : []
        toolInput = {
          ...baseInput,
          files: [
            ...existingFiles,
            ...info.targets.map(file_path => ({ file_path })),
          ],
        }
      }
    }
    // post-tool is a superset of post-ml-lint: it also finalizes single-shot
    // grants and updates the approved baseline. The binary itself decides when
    // the Python linter applies (`.py` targets only). When mlLint is false,
    // --skip-lint disables only the linter; grant/baseline finalization still runs.
    const payload = buildHookPayload({
      sessionId: exec.agent?.id,
      cwd: project.cwd,
      eventName: 'PostToolUse',
      toolName: exec.name,
      toolInput,
      toolResponse: result.value === undefined ? undefined : { value: result.value },
    })
    const args = config.mlLint ? [] : ['--skip-lint']
    const run = await runHook(
      'post-tool',
      payload,
      project,
      config.postToolTimeoutMs,
      exec.signal,
      args,
    )
    if (run.aborted) return next()
    const decision = decisionOf(run)
    if (decision.kind === 'block') {
      log('warn', `post-ml-lint blocked "${exec.name}" in ${project.root}: ${decision.message}`)
      return {
        kind: 'block',
        feedback: [{ type: 'text', text: `[VeriGuard] ${decision.message}` }],
        info: { name: 'VeriGuard', code: 'VERIGUARD_LINT' },
      }
    }
    if (decision.kind !== 'warn' && decision.kind !== 'error') return next()

    const label = config.mlLint ? 'ML linter' : 'post-tool'
    const note = decision.kind === 'warn'
      ? `[VeriGuard] ${label} warning:\n${decision.message}`
      : `[VeriGuard] ${label} could not run: ${decision.message}. The edit already applied; do not assume the post-tool step passed.`
    log('warn', note)
    const downstream = await next()
    if (downstream.kind !== 'accept') return downstream
    if (downstream.value !== undefined) {
      log('warn', 'another listener replaced this result value; the VeriGuard lint warning stayed in the Host log')
      return downstream
    }
    const base = downstream.content ?? result.content
    return {
      kind: 'accept',
      content: [...base, { type: 'text', text: `\n${note}` }],
    }
  })

  ctx.on('agent/turn-stopping', async ({ agent, turn, signal }) => {
    if (!config.enabled) return
    const project = resolveHookProject(agent)
    if (project === null) return
    if (signal?.aborted === true) return
    if (!config.intentAudit && project.probeMissingConfig !== true) {
      await closeSessionTurn(agent, project, signal, true)
      return
    }
    let texts = {}
    try {
      texts = lastTexts(agent.session.deriveMessages())
    } catch (error) {
      log('warn', `could not read derived messages for audit: ${String(error)}`)
    }
    const payload = buildHookPayload({
      sessionId: agent.id,
      cwd: project.root,
      eventName: 'Stop',
      assistantMessage: texts.assistant,
      prompt: texts.prompt,
    })
    const auditTimeout = await auditTimeoutFor(project, signal)
    if (signal?.aborted === true) return
    log('info', `audit-intent bound for ${project.root}: ${auditTimeout.timeoutMs} ms (${auditTimeout.source})`)
    const run = await runHook('audit-intent', payload, project, auditTimeout.timeoutMs, signal)
    if (run.aborted) return
    const decision = decisionOf(run)
    if (decision.kind === 'allow') {
      lastAudits.set(agent.id, { turn, verdict: 'pass' })
      return
    }
    if (decision.kind === 'warn') {
      lastAudits.set(agent.id, { turn, verdict: 'warn', message: decision.message, steered: false })
      log('warn', `audit-intent for ${project.root}: ${decision.message}`)
      await closeSessionTurn(agent, project, signal)
      return
    }
    if (decision.kind === 'error' && !config.failClosed) {
      lastAudits.set(agent.id, { turn, verdict: 'error', message: decision.message, steered: false })
      log('warn', `audit-intent failed open for ${project.root}: ${decision.message}`)
      await closeSessionTurn(agent, project, signal)
      return
    }
    if (config.maxAuditSteers === 0) {
      lastAudits.set(agent.id, { turn, verdict: decision.kind, message: decision.message, steered: false, capped: true })
      log('warn', `audit-intent blocked turn ${turn} in ${project.root}, but steering is disabled: ${decision.message}`)
      await closeSessionTurn(agent, project, signal)
      return
    }
    const previous = auditTurns.get(agent.id)
    const state = previous?.turn === turn ? previous : { turn, steers: 0 }
    if (state.steers >= config.maxAuditSteers) {
      auditTurns.set(agent.id, state)
      lastAudits.set(agent.id, { turn, verdict: decision.kind, message: decision.message, steered: false, capped: true })
      log('warn', `audit-intent blocked turn ${turn} in ${project.root} again after ${state.steers} steer(s); allowing the turn to close`)
      await closeSessionTurn(agent, project, signal)
      return
    }
    const body = decision.kind === 'block'
      ? AUDIT_PREFIX + decision.message
      : `[VeriGuard cross-model audit ERROR]\nThe audit could not run: ${decision.message}. `
        + 'This turn is held because failClosed is enabled. Report the audit failure instead of claiming success.'
    try {
      agent.steer(pluginMessage(body))
      state.steers += 1
      auditTurns.set(agent.id, state)
      lastAudits.set(agent.id, { turn, verdict: decision.kind, message: decision.message, steered: true })
      log('warn', `audit-intent steered turn ${turn} in ${project.root}: ${decision.message}`)
    } catch (error) {
      lastAudits.set(agent.id, { turn, verdict: decision.kind, message: decision.message, steered: false, error: String(error) })
      log('warn', `could not steer the audit finding into the session: ${String(error)}`)
      await closeSessionTurn(agent, project, signal)
    }
  })

  ctx.on('agent/disposed', ({ agent }) => {
    initializedSessions.delete(agent.id)
    auditTurns.delete(agent.id)
    lastAudits.delete(agent.id)
  })

  const statusTool = {
    name: 'veriguard_status',
    description: 'Report whether VeriGuard guards this workspace, whether the binary runs, which config file exists, the effective audit-intent timeout and where it comes from, recent pre-edit vault snapshots, and the last audit outcome. Read-only; callable while the guard is failing.',
    parameters: {
      type: 'object',
      properties: {
        limit: {
          type: 'integer',
          description: 'Number of recent vault snapshots to show, from 1 through 50. Defaults to 10.',
        },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          active: { type: 'boolean' },
          healthy: { type: 'boolean' },
          projectRoot: { type: 'string' },
          configFile: { type: 'string' },
          configExists: { type: 'boolean' },
          binary: { type: 'string' },
          version: { type: 'string' },
          auditTimeoutMs: { type: 'integer' },
          auditTimeoutSource: { type: 'string' },
          reason: { type: 'string' },
          vaultLog: { type: 'string' },
          lastAudit: { type: 'string' },
          lastAuditDetail: { type: 'string' },
        },
        required: ['active', 'projectRoot', 'configFile', 'binary'],
        additionalProperties: false,
      },
      render(_args, value) {
        const lines = []
        if (value.active) {
          lines.push(`VeriGuard is active for ${value.projectRoot}.`)
          lines.push(`Config: ${value.configFile}${value.configExists === false ? ' (missing; using VeriGuard defaults)' : ''}`)
        } else {
          lines.push(`VeriGuard is not active for ${value.projectRoot || '(unknown directory)'}.`)
        }
        if (value.reason) lines.push(`Reason: ${value.reason}`)
        lines.push(`Binary: ${value.binary}${value.version ? ` (${value.version})` : ''}`)
        if (value.auditTimeoutMs !== undefined) {
          lines.push(`Audit-intent timeout: ${value.auditTimeoutMs} ms (${value.auditTimeoutSource ?? 'unknown source'})`)
        }
        if (value.lastAudit) {
          lines.push(`Last audit: ${value.lastAudit}`)
          if (value.lastAuditDetail) lines.push(value.lastAuditDetail)
        }
        if (value.vaultLog) {
          lines.push('', 'Recent vault snapshots:', value.vaultLog)
        }
        return [{ type: 'text', text: lines.join('\n') }]
      },
    },
    async execute(args, exec) {
      const cwd = sessionWorkingDirectory(ctx, exec.agent)
      const limit = Number.isInteger(args?.limit) ? Math.max(1, Math.min(50, args.limit)) : 10
      const last = exec.agent === undefined ? undefined : lastAudits.get(exec.agent.id)
      const lastAudit = last === undefined
        ? undefined
        : `turn ${last.turn}: ${last.verdict.toUpperCase()} (${last.steered ? 'steered' : last.capped ? 'not steered: cap reached' : 'not steered'})`
      const lastAuditDetail = last?.message === undefined
        ? undefined
        : `${last.message}${last.error === undefined ? '' : `\nSteering error: ${last.error}`}`

      if (!config.enabled) {
        const value = {
          active: false,
          healthy: false,
          projectRoot: cwd ?? '',
          configFile: '',
          binary: config.binary,
          reason: 'the plugin is disabled in its configuration',
        }
        if (lastAudit !== undefined) value.lastAudit = lastAudit
        if (lastAuditDetail !== undefined) value.lastAuditDetail = lastAuditDetail
        return value
      }

      const project = cwd === undefined ? null : findProjectRoot(cwd, config)
      if (project === null) {
        const reason = cwd === undefined
          ? 'the session has no working directory'
          : config.projectRoot.trim() !== ''
            ? `the pinned project root has no ${config.projectConfigFile}`
            : `no ${config.projectConfigFile} was found in this directory or its parents; add one to activate VeriGuard`
        const value = {
          active: false,
          healthy: false,
          projectRoot: cwd ?? '',
          configFile: '',
          binary: config.binary,
          reason,
        }
        if (lastAudit !== undefined) value.lastAudit = lastAudit
        if (lastAuditDetail !== undefined) value.lastAuditDetail = lastAuditDetail
        return value
      }

      const configExists = existsSync(project.configFile)
      const versionRun = await runVeriguard({
        subprocess: ctx.subprocess,
        binary: config.binary,
        args: ['--version'],
        cwd: project.root,
        stdin: '',
        timeoutMs: config.preToolTimeoutMs,
        maxOutputBytes: 8_192,
        signal: exec.signal,
      })
      const version = versionRun.error === undefined && versionRun.exitCode === 0
        ? versionRun.stdout.trim().split(/\r?\n/u)[0]
        : undefined
      const vaultRun = await runVeriguard({
        subprocess: ctx.subprocess,
        binary: config.binary,
        args: veriguardArgs(project.root, 'vault', ['log', '--limit', String(limit)], configExists ? project.configFile : undefined),
        cwd: project.root,
        stdin: '',
        timeoutMs: config.preToolTimeoutMs,
        maxOutputBytes: config.maxOutputBytes,
        signal: exec.signal,
      })
      const vaultWorked = vaultRun.error === undefined && vaultRun.exitCode === 0
      const vaultLog = vaultWorked ? vaultRun.stdout.trim() : undefined
      const auditTimeout = await auditTimeoutFor(project, exec.signal)
      let reason
      const healthy = version !== undefined && vaultWorked
      if (!configExists) {
        reason = config.requireProjectConfig === false
          ? `no ${config.projectConfigFile} at this root; using VeriGuard defaults because requireProjectConfig is false`
          : `no ${config.projectConfigFile} at this root; using VeriGuard defaults because VERIGUARD_GLOBAL_PROTECTION is enabled`
      }
      if (version === undefined) {
        reason = `the VeriGuard binary could not be run: ${runErrorText(versionRun)}`
      } else if (!vaultWorked) {
        reason = `vault log failed: ${runErrorText(vaultRun)}`
      }
      const value = {
        active: true,
        healthy,
        projectRoot: project.root,
        configFile: project.configFile,
        configExists,
        binary: config.binary,
      }
      if (version !== undefined) value.version = version
      value.auditTimeoutMs = auditTimeout.timeoutMs
      value.auditTimeoutSource = auditTimeout.source
      if (reason !== undefined) value.reason = reason
      if (vaultLog !== undefined && vaultLog !== '') value.vaultLog = vaultLog
      if (lastAudit !== undefined) value.lastAudit = lastAudit
      if (lastAuditDetail !== undefined) value.lastAuditDetail = lastAuditDetail
      return value
    },
  }

  ctx.effect(() => ctx.tools.register(statusTool))
  const policyText = policySection(config)
  if (policyText !== '') {
    ctx.effect(() => ctx.systemPrompt.section({
      name: 'veriguard:policy',
      order: ctx.systemPrompt.getSectionOrder('TOOL_EDIT') + 1,
      interpolate: false,
      text: (context) => {
        if (!config.enabled || context.agent === undefined) return ''
        return resolveProject(context.agent) === null ? '' : policyText
      },
    }))
  }
}
