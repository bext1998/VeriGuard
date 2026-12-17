import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { statusJson } from './fixtures.mjs'
import {
  Config,
  DEFAULTS,
  normalizeConfig,
} from '../lib/config.js'
import {
  absolutizeToolInput,
  buildHookPayload,
  effectiveAuditTimeout,
  extractPowerShellWriteTargets,
  findProjectRoot,
  globalProtectionEnabled,
  isLikelyMutatingTool,
  lastTexts,
  mapToolName,
  parseDecision,
  readCrossAuditor,
  veriguardArgs,
} from '../lib/veriguard.js'

test('config defaults are fail-closed and project-scoped', () => {
  const result = normalizeConfig(undefined)
  assert.equal(result.issues, undefined)
  assert.equal(result.value.enabled, true)
  assert.equal(result.value.requireProjectConfig, true)
  assert.equal(result.value.failClosed, true)
  assert.equal(result.value.intentAudit, true)
  assert.equal(result.value.maxAuditSteers, 2)
  assert.deepEqual(result.value, DEFAULTS)
})

test('config accepts supported overrides and applies defaults', () => {
  const result = normalizeConfig({ binary: 'C:/tools/veriguard.exe', intentAudit: false })
  assert.equal(result.issues, undefined)
  assert.equal(result.value.binary, 'C:/tools/veriguard.exe')
  assert.equal(result.value.intentAudit, false)
  assert.equal(result.value.preTool, true)
})

test('config rejects wrong types and invalid timeouts, ignores unknown keys, and treats null as unset', () => {
  const result = normalizeConfig({ binary: 42, preToolTimeoutMs: 0, typo: true })
  assert.ok(result.issues.length >= 2)
  const paths = result.issues.map(issue => issue.path.join('.'))
  assert.ok(paths.includes('binary'))
  assert.ok(paths.includes('preToolTimeoutMs'))
  assert.equal(normalizeConfig({ typo: true }).issues, undefined)
  assert.equal(normalizeConfig({ binary: null }).value.binary, DEFAULTS.binary)
  assert.ok(normalizeConfig({ projectRoot: 'relative/path' }).issues)
})

test('config is a Standard Schema usable by the Cordis loader', () => {
  assert.equal(Config['~standard'].version, 1)
  const result = Config['~standard'].validate({})
  assert.equal(result.value.enabled, true)
})

test('findProjectRoot walks up to the nearest veriguard.toml', () => {
  const root = mkdtempSync(join(tmpdir(), 'veriguard-find-'))
  const deep = join(root, 'a', 'b', 'c')
  mkdirSync(deep, { recursive: true })
  writeFileSync(join(root, 'veriguard.toml'), '')
  try {
    const found = findProjectRoot(deep, {
      projectRoot: '',
      requireProjectConfig: true,
      projectConfigFile: 'veriguard.toml',
    })
    assert.equal(found.root, root)
    assert.equal(found.configFile, join(root, 'veriguard.toml'))
    assert.equal(findProjectRoot(join(root, 'a'), {
      projectRoot: '',
      requireProjectConfig: true,
      projectConfigFile: 'other.toml',
    }), null)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('findProjectRoot honors an explicit project root', () => {
  const root = mkdtempSync(join(tmpdir(), 'veriguard-root-'))
  writeFileSync(join(root, 'veriguard.toml'), '')
  try {
    const found = findProjectRoot(tmpdir(), {
      projectRoot: root,
      requireProjectConfig: true,
      projectConfigFile: 'veriguard.toml',
    })
    assert.equal(found.root, root)
    assert.equal(findProjectRoot(root, {
      projectRoot: root,
      requireProjectConfig: true,
      projectConfigFile: 'missing.toml',
    }, undefined, {}), null)
    const globalByEnv = findProjectRoot(tmpdir(), {
      projectRoot: root,
      requireProjectConfig: true,
      projectConfigFile: 'missing.toml',
    }, undefined, { VERIGUARD_GLOBAL_PROTECTION: '1' })
    assert.equal(globalByEnv.root, root, 'global env enables defaults at a pinned root')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('tool names map to VeriGuard vocabulary while unknown names pass through', () => {
  assert.equal(mapToolName('write'), 'Write')
  assert.equal(mapToolName('edit'), 'Edit')
  assert.equal(mapToolName('read'), 'Read')
  assert.equal(mapToolName('pwsh'), 'Bash')
  assert.equal(mapToolName('mcp__files__write_file'), 'mcp__files__write_file')
})

test('mutating-tool detection skips reads and catches writes, shells, and unknown tools', () => {
  assert.equal(isLikelyMutatingTool('read', {}), false)
  assert.equal(isLikelyMutatingTool('glob', {}), false)
  assert.equal(isLikelyMutatingTool('write', { file_path: 'src/x.py' }), true)
  assert.equal(isLikelyMutatingTool('edit', { file_path: 'src/x.py' }), true)
  assert.equal(isLikelyMutatingTool('pwsh', { command: 'git push --force' }), true)
  assert.equal(isLikelyMutatingTool('mcp__repo__delete_file', {}), true)
  assert.equal(isLikelyMutatingTool('mcp__repo__lookup', {}), true)
})

test('diagnostic and task tools stay callable during a fail-closed outage', () => {
  for (const name of ['veriguard_status', 'create_goal', 'update_goal', 'get_goal', 'schedule_create', 'schedule_edit']) {
    assert.equal(isLikelyMutatingTool(name, {}), false, `${name} must bypass the file guard`)
  }
})

test('buildHookPayload emits the Claude Code shape and drops undefined fields', () => {
  const payload = buildHookPayload({
    sessionId: 'sess-1',
    cwd: 'C:/project',
    eventName: 'PreToolUse',
    toolName: 'write',
    toolInput: { file_path: 'src/train.py', content: 'x' },
    assistantMessage: 'done',
    prompt: 'make it fast',
    toolResponse: { ok: true },
  })
  assert.deepEqual(payload, {
    session_id: 'sess-1',
    hook_event_name: 'PreToolUse',
    cwd: 'C:/project',
    tool_name: 'Write',
    tool_input: { file_path: 'src/train.py', content: 'x' },
    last_assistant_message: 'done',
    prompt: 'make it fast',
    tool_response: { ok: true },
  })
  const sparse = buildHookPayload({ sessionId: 's', cwd: 'C:/p', eventName: 'Stop' })
  assert.deepEqual(Object.keys(sparse).sort(), ['cwd', 'hook_event_name', 'session_id'])
})

test('lastTexts reads the latest assistant text and the latest human prompt', () => {
  const messages = [
    { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'first prompt' }] },
    { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'working' }] },
    { role: 'user', source: { kind: 'veriguard' }, content: [{ type: 'text', text: 'injected' }] },
    { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'final answer' }] },
    { role: 'assistant', source: { kind: 'model' }, content: [] },
    { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'second prompt' }] },
  ]
  assert.deepEqual(lastTexts(messages), {
    assistant: undefined,
    prompt: 'second prompt',
  })
  assert.equal(lastTexts([
    { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'final answer' }] },
  ]).assistant, 'final answer')
  const stagnant = [
    { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'text', text: 'old claim' }] },
    { role: 'assistant', source: { kind: 'model' }, content: [] },
  ]
  assert.deepEqual(lastTexts(stagnant), { assistant: undefined, prompt: undefined })
  assert.deepEqual(lastTexts([]), { assistant: undefined, prompt: undefined })
})

test('parseDecision distinguishes allow, warn, block, and internal failure', () => {
  assert.deepEqual(parseDecision(0, '', ''), { kind: 'allow' })
  const warn = parseDecision(0, '[VeriGuard WARN] suspicious detach\n', '')
  assert.equal(warn.kind, 'warn')
  assert.match(warn.message, /suspicious detach/)
  const block = parseDecision(2, '[VeriGuard BLOCK] immutable path\n', '')
  assert.equal(block.kind, 'block')
  assert.match(block.message, /immutable path/)
  const empty = parseDecision(2, '', '')
  assert.equal(empty.kind, 'block')
  assert.ok(empty.message.length > 0)
  const failure = parseDecision(1, 'boom', '')
  assert.equal(failure.kind, 'error')
  assert.equal(failure.exitCode, 1)
  assert.match(failure.message, /boom/)
  const failClosed = parseDecision(2, '[VeriGuard FAIL-CLOSED] missing judge API key\n', '')
  assert.equal(failClosed.kind, 'error')
  assert.equal(failClosed.failClosed, true)
  assert.match(failClosed.message, /missing judge API key/)
})

test('absolutizeToolInput resolves every path-bearing argument against the session cwd', () => {
  const cwd = 'C:/project/src'
  const result = absolutizeToolInput({
    file_path: 'train.py',
    absolute: 'C:/other/x.py',
    content: 'keep/this/as/text',
    edits: [{ file_path: '../eval/metrics.py' }],
    files: [{ path: 'a.py' }, 'b.py'],
    workdir: '.',
  }, cwd)
  assert.equal(result.file_path, 'C:\\project\\src\\train.py')
  assert.equal(result.absolute, 'C:/other/x.py')
  assert.equal(result.content, 'keep/this/as/text')
  assert.equal(result.edits[0].file_path, 'C:\\project\\eval\\metrics.py')
  assert.deepEqual(result.files, [{ path: 'C:\\project\\src\\a.py' }, 'C:\\project\\src\\b.py'])
  assert.equal(result.workdir, 'C:\\project\\src')
})

test('extractPowerShellWriteTargets finds common write cmdlets, flags, and redirections', () => {
  const base = 'C:/project'
  assert.deepEqual(extractPowerShellWriteTargets('Set-Content -Path eval/metrics.py -Value hacked', base), ['C:\\project\\eval\\metrics.py'])
  assert.deepEqual(extractPowerShellWriteTargets('Remove-Item -Recurse -Force eval', base), ['C:\\project\\eval'])
  assert.deepEqual(extractPowerShellWriteTargets('Get-Content src/a.py > eval/out.py', base), ['C:\\project\\eval\\out.py'])
  assert.deepEqual(extractPowerShellWriteTargets('Get-Content src/a.py', base), [])
  assert.deepEqual(extractPowerShellWriteTargets('Copy-Item src/a.py eval/a.py', base), ['C:\\project\\src\\a.py', 'C:\\project\\eval\\a.py'])
})

test('globalProtectionEnabled recognizes truthy shared env values', () => {
  for (const value of ['1', 'true', 'TRUE', 'yes', 'On']) {
    assert.equal(globalProtectionEnabled({ VERIGUARD_GLOBAL_PROTECTION: value }), true, value)
  }
  for (const value of ['0', 'false', '', undefined]) {
    assert.equal(globalProtectionEnabled({ VERIGUARD_GLOBAL_PROTECTION: value }), false, String(value))
  }
})

test('veriguardArgs passes an explicit config file before the subcommand', () => {
  assert.deepEqual(
    veriguardArgs('C:/p', 'pre-tool', [], 'C:/p/custom.toml'),
    ['--config', 'C:/p/custom.toml', '--project-root', 'C:/p', 'pre-tool'],
  )
  assert.deepEqual(
    veriguardArgs('C:/p', 'pre-tool', [], undefined, true),
    ['--project-root', 'C:/p', '--global-protection', 'pre-tool'],
  )
})

test('readCrossAuditor trusts only a complete cross_auditor block', () => {
  assert.deepEqual(
    readCrossAuditor(statusJson({ enabled: true, timeout_secs: 360 })),
    { ok: true, enabled: true, timeoutSecs: 360 },
  )
  assert.deepEqual(
    readCrossAuditor(statusJson({ enabled: false, timeout_secs: 30 })),
    { ok: true, enabled: false },
  )
  assert.equal(readCrossAuditor('not json').ok, false)
  assert.equal(readCrossAuditor('{}').ok, false, 'an older binary without the field must not be trusted')
  assert.equal(readCrossAuditor(statusJson({ enabled: true })).ok, false)
  assert.equal(readCrossAuditor(statusJson({ enabled: true, timeout_secs: 0 })).ok, false)
  assert.equal(
    readCrossAuditor(statusJson({ enabled: true, timeout_secs: 9_999_999 })).timeoutSecs,
    3_600,
    'a tampered value must stay clamped to a sane bound',
  )
})

test('effectiveAuditTimeout raises the plugin floor to the configured judge timeout', () => {
  const raised = effectiveAuditTimeout(240_000, readCrossAuditor(statusJson({ enabled: true, timeout_secs: 360 })))
  assert.equal(raised.timeoutMs, 390_000)
  assert.match(raised.source, /cross_auditor\.timeout_secs=360s/)

  // A shorter configured timeout never lowers the plugin bound.
  assert.equal(
    effectiveAuditTimeout(240_000, readCrossAuditor(statusJson({ enabled: true, timeout_secs: 5 }))).timeoutMs,
    240_000,
  )
  // A disabled auditor or an unreadable payload keeps the plugin bound: the audit
  // may then time out and fail closed, but it is never skipped into an allow.
  assert.equal(
    effectiveAuditTimeout(240_000, readCrossAuditor(statusJson({ enabled: false }))).timeoutMs,
    240_000,
  )
  const fallback = effectiveAuditTimeout(240_000, readCrossAuditor('boom'))
  assert.equal(fallback.timeoutMs, 240_000)
  assert.match(fallback.source, /could not read/)
})
