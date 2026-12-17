/**
 * Validated plugin configuration for the VeriGuard DSH bridge.
 *
 * Cordis validates a plugin's exported `Config` through the Standard Schema
 * interface, so this module needs no runtime dependency. Every field is
 * optional in the Loader row and falls back to {@link DEFAULTS}.
 */
import { isAbsolute } from 'node:path'

/** @typedef {'enabled' | 'binary' | 'projectRoot' | 'requireProjectConfig' | 'projectConfigFile' | 'failClosed' | 'sessionInit' | 'preTool' | 'mlLint' | 'intentAudit' | 'maxAuditSteers' | 'sessionInitTimeoutMs' | 'preToolTimeoutMs' | 'postToolTimeoutMs' | 'auditTimeoutMs' | 'maxOutputBytes'} ConfigKey */

/** Default bridge configuration. */
export const DEFAULTS = Object.freeze({
  enabled: true,
  binary: 'veriguard',
  projectRoot: '',
  requireProjectConfig: true,
  projectConfigFile: 'veriguard.toml',
  failClosed: true,
  sessionInit: true,
  preTool: true,
  mlLint: true,
  intentAudit: true,
  maxAuditSteers: 2,
  sessionInitTimeoutMs: 15_000,
  preToolTimeoutMs: 15_000,
  postToolTimeoutMs: 15_000,
  auditTimeoutMs: 60_000,
  maxOutputBytes: 65_536,
})

const BOOLEAN_KEYS = [
  'enabled',
  'requireProjectConfig',
  'failClosed',
  'sessionInit',
  'preTool',
  'mlLint',
  'intentAudit',
]

const STRING_KEYS = ['binary', 'projectRoot', 'projectConfigFile']

const TIMEOUT_KEYS = [
  'sessionInitTimeoutMs',
  'preToolTimeoutMs',
  'postToolTimeoutMs',
  'auditTimeoutMs',
]

const ALL_KEYS = new Set(Object.keys(DEFAULTS))

/**
 * Build one Standard Schema issue.
 * @param {string} path - field path.
 * @param {string} message - human-readable problem.
 * @returns {{ path: string[], message: string }} the issue.
 */
function issue(path, message) {
  return { path: [path], message }
}

/**
 * Validate and normalize one raw Loader config value.
 * @param {unknown} raw - configuration supplied in `cordis.patch.yml`.
 * @returns {{ value: typeof DEFAULTS } | { issues: Array<{ path: string[], message: string }> }}
 */
export function normalizeConfig(raw) {
  if (raw === undefined || raw === null) return { value: { ...DEFAULTS } }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return { issues: [issue('', 'config must be an object')] }
  }

  const issues = []
  const value = { ...DEFAULTS }
  for (const [key, entry] of Object.entries(raw)) {
    // Unknown keys are ignored rather than fatal: a typo in the profile patch
    // must not unmount a security guard and leave the session unprotected.
    if (!ALL_KEYS.has(key)) continue
    if (entry === undefined || entry === null) continue
    if (BOOLEAN_KEYS.includes(key)) {
      if (typeof entry !== 'boolean') {
        issues.push(issue(key, `${key} must be a boolean`))
      } else {
        value[key] = entry
      }
      continue
    }
    if (STRING_KEYS.includes(key)) {
      if (typeof entry !== 'string') {
        issues.push(issue(key, `${key} must be a string`))
      } else if (key !== 'projectRoot' && entry.trim() === '') {
        issues.push(issue(key, `${key} must not be empty`))
      } else if (key === 'projectRoot' && entry.trim() !== '' && !isAbsolute(entry)) {
        issues.push(issue(key, 'projectRoot must be empty or an absolute path'))
      } else {
        value[key] = entry
      }
      continue
    }
    if (key === 'maxAuditSteers') {
      if (!Number.isInteger(entry) || entry < 0 || entry > 10) {
        issues.push(issue(key, 'maxAuditSteers must be an integer from 0 through 10'))
      } else {
        value[key] = entry
      }
      continue
    }
    if (TIMEOUT_KEYS.includes(key)) {
      if (!Number.isInteger(entry) || entry < 100 || entry > 600_000) {
        issues.push(issue(key, `${key} must be an integer from 100 through 600000`))
      } else {
        value[key] = entry
      }
      continue
    }
    if (key === 'maxOutputBytes') {
      if (!Number.isInteger(entry) || entry < 1_024 || entry > 1_048_576) {
        issues.push(issue(key, 'maxOutputBytes must be an integer from 1024 through 1048576'))
      } else {
        value[key] = entry
      }
    }
  }

  return issues.length > 0 ? { issues } : { value }
}

/** Standard Schema export consumed by the Cordis loader. */
export const Config = {
  '~standard': {
    version: 1,
    vendor: 'veriguard-dsh',
    validate: normalizeConfig,
  },
}

/**
 * Schemastery identity marker. The Loader validates through the Standard
 * Schema above; this marker and the graph below let the Plugin Manager project
 * editable fields instead of reporting an opaque schema.
 */
const SCHEMASTERY = Symbol.for('schemastery')

/**
 * Build one native-schema-shaped field.
 * @param {'boolean' | 'string' | 'number'} type - field type.
 * @param {object} meta - description, default, and range metadata.
 * @returns {object} a projection-compatible schema node.
 */
function field(type, meta) {
  return { [SCHEMASTERY]: true, type, meta }
}

Object.assign(Config, {
  [SCHEMASTERY]: true,
  type: 'object',
  meta: { description: 'VeriGuard bridge configuration. Omitted fields use their defaults.' },
  dict: {
    enabled: field('boolean', { default: true, description: 'Master switch for all guard checks.' }),
    binary: field('string', { default: 'veriguard', description: 'Executable name or absolute path.' }),
    projectRoot: field('string', { default: '', description: 'Absolute project root to pin; empty discovers the project config upward from each session. A non-empty value pins the root for every session and activates only when that config exists unless global protection (requireProjectConfig:false or VERIGUARD_GLOBAL_PROTECTION) is enabled.' }),
    requireProjectConfig: field('boolean', { default: true, description: 'When true, a missing project config disables enforcement (unless VERIGUARD_GLOBAL_PROTECTION is set); false is the explicit global-protection opt-in, passing --global-protection so VeriGuard defaults apply to every session.' }),
    projectConfigFile: field('string', { default: 'veriguard.toml', description: 'Project config file name to discover; also named in the policy prompt.' }),
    failClosed: field('boolean', { default: true, description: 'Block mutating calls when VeriGuard cannot run or the audit cannot verify completion.' }),
    sessionInit: field('boolean', { default: true, description: 'Capture a baseline vault snapshot for new and resumed root agents.' }),
    preTool: field('boolean', { default: true, description: 'Run the pre-tool policy and snapshot check before mutating tools.' }),
    mlLint: field('boolean', { default: true, description: 'Allow the Python ML linter after successful edits that name a .py path when project [ml_linter].enabled is true (generic default false; ml-research enables it); disabling skips only lint, while grant finalization and baseline updates still run.' }),
    intentAudit: field('boolean', { default: true, description: 'Run audit-intent when a turn is about to close (project cross_auditor.enabled is still required for automatic review). Relevant changes only; unchanged content is cached and re-entry is bounded; provider failures are non-blocking warnings. Project cross_auditor data-scope flags control task-prompt and untracked-content egress.' }),
    maxAuditSteers: field('number', { default: 2, min: 0, max: 10, step: 1, description: 'Maximum auditor objections injected per turn. WARN verdicts and block outcomes suppressed by this cap stay in the Host log and veriguard_status.' }),
    sessionInitTimeoutMs: field('number', { default: 15_000, min: 100, max: 600_000, step: 1, description: 'session-init timeout in milliseconds.' }),
    preToolTimeoutMs: field('number', { default: 15_000, min: 100, max: 600_000, step: 1, description: 'pre-tool and status timeout in milliseconds.' }),
    postToolTimeoutMs: field('number', { default: 15_000, min: 100, max: 600_000, step: 1, description: 'post-ml-lint timeout in milliseconds.' }),
    auditTimeoutMs: field('number', { default: 60_000, min: 100, max: 600_000, step: 1, description: 'audit-intent timeout floor in milliseconds. When veriguard.toml enables the cross auditor, the bound is raised to cross_auditor.timeout_secs plus 30000 ms headroom if that is longer.' }),
    maxOutputBytes: field('number', { default: 65_536, min: 1_024, max: 1_048_576, step: 1, description: 'Per-stream collected output cap in bytes.' }),
  },
})
