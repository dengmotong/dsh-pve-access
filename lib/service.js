/**
 * The PVE access broker.
 *
 * Nothing in this class hands the administrator credential to a model. The
 * administrator credential is used only to create and inspect short-lived,
 * per-conversation API tokens. Those tokens are privilege-separated and carry
 * ACLs for exactly the requested `/vms/<id>` paths. The associated service
 * account receives the same ACL for each active grant, so PVE's effective
 * permission intersection stays equal to the token ACL. Every issuance, use,
 * revocation and permission check is recorded in a durable audit log.
 */
import { randomBytes } from 'node:crypto'
import { promises as fs } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import {
  PveAccessError,
  buildGrantEnv,
  connectionCacheKey,
  normalizeReason,
  normalizeServiceUserId,
  normalizeUserId,
  normalizeVmids,
  parsePrivileges,
  parsePveTarget,
  pveRequest,
} from './api.js'

/** Permission levels a conversation can request. */
export const LEVELS = Object.freeze({
  read: Object.freeze({
    role: 'DSHPVE_Read',
    privileges: Object.freeze(['VM.Audit']),
  }),
  operate: Object.freeze({
    role: 'DSHPVE_Operate',
    privileges: Object.freeze(['VM.Audit', 'VM.PowerMgmt', 'VM.Snapshot', 'VM.Snapshot.Rollback']),
  }),
  manage: Object.freeze({
    role: 'PVEVMAdmin',
    privileges: null,
  }),
})

const DEFAULT_SETTINGS = Object.freeze({
  maxGrantMinutes: 120,
  approvalTimeoutSeconds: 600,
  verifyIntervalSeconds: 60,
})

const STATE_VERSION = 1
const CREDENTIAL_SCOPE = 'pve-access'
// DSH credential record keys are two lowercase-hyphenated segments joined by
// exactly one slash. Rejecting a malformed key here prevents a bad constant
// from reaching the credentials store and breaking its load on the next start.
const CREDENTIAL_SEGMENT_PATTERN = /^[a-z][a-z0-9-]*$/

export function credentialRecordKey(scope, id) {
  for (const segment of [scope, id]) {
    if (!CREDENTIAL_SEGMENT_PATTERN.test(segment)) {
      throw new TypeError(`credential key segment "${segment}" must match ${String(CREDENTIAL_SEGMENT_PATTERN)}`)
    }
  }
  return `${scope}/${id}`
}

const CONNECTION_KEY = credentialRecordKey(CREDENTIAL_SCOPE, 'connection')
const VERIFY_CACHE_MS = 30_000
const ROLE_CACHE_MS = 60_000
const AUDIT_RING_SIZE = 500
const GRANT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
const CLEANUP_AUDIT_INTERVAL_MS = 5 * 60 * 1000
const TICK_INTERVAL_MS = 10_000

function grantKey(id) {
  return credentialRecordKey(CREDENTIAL_SCOPE, `grant-${id}`)
}

function intBetween(value, min, max, fallback) {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return fallback
  const rounded = Math.round(parsed)
  if (rounded < min || rounded > max) return fallback
  return rounded
}

function normalizeSettings(input) {
  const source = input !== null && typeof input === 'object' ? input : {}
  return {
    maxGrantMinutes: intBetween(source.maxGrantMinutes, 1, 1440, DEFAULT_SETTINGS.maxGrantMinutes),
    approvalTimeoutSeconds: intBetween(source.approvalTimeoutSeconds, 30, 1800, DEFAULT_SETTINGS.approvalTimeoutSeconds),
    verifyIntervalSeconds: intBetween(source.verifyIntervalSeconds, 10, 600, DEFAULT_SETTINGS.verifyIntervalSeconds),
  }
}

function sameSet(left, right) {
  if (left.length !== right.length) return false
  const a = [...left].sort()
  const b = [...right].sort()
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return false
  }
  return true
}

function uniquePairs(pairs) {
  const seen = new Set()
  const result = []
  for (const pair of pairs) {
    const key = `${pair.path}|${pair.role}`
    if (seen.has(key)) continue
    seen.add(key)
    result.push(pair)
  }
  return result
}

function pairKey(pair) {
  return `${pair.path}|${pair.role}`
}

function asGrantStatus(value) {
  return ['active', 'revoking', 'revoked', 'expired'].includes(value) ? value : undefined
}

function sanitizeGrant(raw) {
  if (raw === null || typeof raw !== 'object') return undefined
  const status = asGrantStatus(raw.status)
  if (status === undefined) return undefined
  const level = Object.prototype.hasOwnProperty.call(LEVELS, raw.level) ? raw.level : undefined
  if (level === undefined) return undefined
  if (typeof raw.id !== 'string' || !/^[a-f0-9]{8,64}$/.test(raw.id)) return undefined
  if (typeof raw.sessionId !== 'string' || raw.sessionId === '' || raw.sessionId.length > 200) return undefined
  if (typeof raw.tokenId !== 'string' || !/^[A-Za-z0-9._-]{1,80}$/.test(raw.tokenId)) return undefined
  let vmids
  try {
    vmids = normalizeVmids(raw.vmids)
  } catch {
    return undefined
  }
  let tokenUser
  try {
    tokenUser = normalizeServiceUserId(raw.tokenUser, 'Service account')
  } catch {
    return undefined
  }
  const createdAt = Number(raw.createdAt)
  const expiresAt = Number(raw.expiresAt)
  const port = Number(raw.port)
  if (!Number.isFinite(createdAt) || !Number.isFinite(expiresAt) || createdAt <= 0 || expiresAt <= createdAt) return undefined
  if (typeof raw.host !== 'string' || raw.host === '' || raw.host.length > 255) return undefined
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined
  const role = LEVELS[level].role
  return {
    id: raw.id,
    sessionId: raw.sessionId,
    vmids,
    level,
    role,
    minutes: intBetween(raw.minutes, 1, 1440, Math.max(1, Math.round((expiresAt - createdAt) / 60000))),
    reason: typeof raw.reason === 'string' ? raw.reason.slice(0, 500) : '',
    createdAt,
    expiresAt,
    status,
    tokenUser,
    tokenId: raw.tokenId,
    host: raw.host,
    port,
    verifyTls: raw.verifyTls !== false,
    requestId: typeof raw.requestId === 'string' ? raw.requestId : null,
    actor: typeof raw.actor === 'string' ? raw.actor : 'unknown',
    // Verification is memory-only; every process start rechecks the grant.
    verifiedAt: 0,
    lastVerifyAttemptAt: 0,
    revokeReason: typeof raw.revokeReason === 'string' ? raw.revokeReason.slice(0, 60) : undefined,
    revokeRequestedAt: Number.isFinite(Number(raw.revokeRequestedAt)) ? Number(raw.revokeRequestedAt) : undefined,
    revokeActor: typeof raw.revokeActor === 'string' ? raw.revokeActor.slice(0, 60) : undefined,
    revokedAt: Number.isFinite(Number(raw.revokedAt)) ? Number(raw.revokedAt) : undefined,
    cleanupError: typeof raw.cleanupError === 'string' ? raw.cleanupError.slice(0, 500) : undefined,
    lastCleanupAuditAt: Number.isFinite(Number(raw.lastCleanupAuditAt)) ? Number(raw.lastCleanupAuditAt) : 0,
  }
}

function publicGrant(grant) {
  const result = {
    id: grant.id,
    sessionId: grant.sessionId,
    vmids: [...grant.vmids],
    level: grant.level,
    role: grant.role,
    minutes: grant.minutes,
    reason: grant.reason,
    createdAt: grant.createdAt,
    expiresAt: grant.expiresAt,
    status: grant.status,
    tokenUser: grant.tokenUser,
    tokenId: grant.tokenId,
    verifiedAt: grant.verifiedAt || 0,
  }
  if (grant.revokeReason !== undefined) result.revokeReason = grant.revokeReason
  if (grant.revokedAt !== undefined) result.revokedAt = grant.revokedAt
  if (grant.requestId !== null && grant.requestId !== undefined) result.requestId = grant.requestId
  return result
}

function publicPending(pending) {
  return {
    id: pending.id,
    sessionId: pending.sessionId,
    host: pending.host,
    port: pending.port,
    tokenUser: pending.tokenUser,
    vmids: [...pending.vmids],
    level: pending.level,
    minutes: pending.minutes,
    reason: pending.reason,
    createdAt: pending.createdAt,
    expiresAt: pending.expiresAt,
    state: pending.state,
  }
}

function publicConnection(profile) {
  return {
    configured: true,
    host: profile.host,
    port: profile.port,
    user: profile.user,
    tokenUser: profile.tokenUser,
    verifyTls: profile.verifyTls,
  }
}

function requireSessionId(value) {
  if (typeof value !== 'string' || value === '' || value.length > 200) {
    throw new PveAccessError('A valid conversation id is required.', { code: 'invalid-session' })
  }
  return value
}

function describeViolations(violations) {
  return violations.map((item) => item.message ?? item.code ?? 'unknown violation').join('; ').slice(0, 800)
}

export class PveAccessService {
  constructor(options = {}) {
    if (!options.credentials) throw new Error('pve-access: the credentials service is required')
    this.credentials = options.credentials
    this.logger = options.logger ?? console
    this.dataDir = options.dataDir ?? join(process.env.DSH_HOME || join(homedir(), '.dsh'), 'pve-access')
    this.statePath = join(this.dataDir, 'state.json')
    this.auditPath = join(this.dataDir, 'audit.jsonl')

    this.#state = { version: STATE_VERSION, settings: { ...DEFAULT_SETTINGS }, grants: [] }
    this.#auditRing = []
    this.#pending = new Map()
    this.#adminSessions = new Map()
    this.#loginPromises = new Map()
    this.#rolesCache = null
    this.#summaryCache = null
    this.#stateWrites = Promise.resolve()
    this.#auditWrites = Promise.resolve()
    this.#lock = Promise.resolve()
    this.#tickHandle = null
    this.#disposed = false
    this.#tickRunning = false
    this.ready = this.#load()
    void this.ready.catch(() => {
      // Callers await `ready` and receive the original error; this only keeps
      // an early rejection from becoming an unhandled rejection.
    })
  }

  #state
  #auditRing
  #pending
  #adminSessions
  #loginPromises
  #rolesCache
  #summaryCache
  #stateWrites
  #auditWrites
  #lock
  #tickHandle
  #disposed
  #tickRunning
  #auditWriteCount = 0

  // ------------------------------------------------------------------ lifecycle

  async #load() {
    try {
      await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 })
      await fs.chmod(this.dataDir, 0o700)
    } catch (error) {
      this.logger?.warn?.('pve-access: could not prepare the data directory', error)
    }
    await this.#loadState()
    await this.#loadAudit()
  }

  async #loadState() {
    let text
    try {
      text = await fs.readFile(this.statePath, 'utf8')
    } catch (error) {
      if (error?.code === 'ENOENT') {
        await this.#persistState()
        return
      }
      throw error
    }
    let parsed
    let corrupt
    try {
      parsed = JSON.parse(text)
      if (parsed === null || typeof parsed !== 'object' || parsed.version !== STATE_VERSION || !Array.isArray(parsed.grants)) {
        throw new Error('unsupported state format')
      }
    } catch (error) {
      corrupt = error
    }
    if (corrupt) {
      const backup = `${this.statePath}.corrupt-${Date.now()}`
      try {
        await fs.rename(this.statePath, backup)
      } catch {
        // Best effort; overwrite below.
      }
      this.#state = { version: STATE_VERSION, settings: { ...DEFAULT_SETTINGS }, grants: [] }
      await this.#persistState()
      await this.#audit({
        event: 'state.recovered',
        severity: 'critical',
        error: String(corrupt.message ?? corrupt).slice(0, 300),
        backupPath: backup,
      })
    } else {
      const grants = []
      let dropped = 0
      for (const raw of parsed.grants) {
        const grant = sanitizeGrant(raw)
        if (grant === undefined) dropped += 1
        else grants.push(grant)
      }
      this.#state = {
        version: STATE_VERSION,
        settings: normalizeSettings(parsed.settings),
        grants,
      }
      if (dropped > 0) {
        await this.#audit({
          event: 'state.grants-dropped',
          severity: 'critical',
          count: dropped,
          message: 'Some stored grant records were invalid and were dropped. Their PVE tokens may still exist; the service account will be treated as drifted.',
        })
      }
    }
    const now = Date.now()
    let changed = false
    for (const grant of this.#state.grants) {
      if (grant.status === 'active' && grant.expiresAt <= now) {
        grant.status = 'revoking'
        grant.revokeReason = 'expired'
        grant.revokeRequestedAt = now
        grant.revokeActor = 'system'
        changed = true
      }
    }
    const before = this.#state.grants.length
    this.#state.grants = this.#state.grants.filter((grant) =>
      grant.status === 'active' || grant.status === 'revoking' || now - (grant.revokedAt ?? grant.createdAt) < GRANT_RETENTION_MS)
    if (this.#state.grants.length !== before) changed = true
    if (changed) await this.#persistState()
  }

  async #loadAudit() {
    let text
    try {
      text = await fs.readFile(this.auditPath, 'utf8')
    } catch (error) {
      if (error?.code === 'ENOENT') return
      throw error
    }
    const ring = []
    for (const line of text.split('\n').filter(Boolean).slice(-AUDIT_RING_SIZE)) {
      try {
        const record = JSON.parse(line)
        if (record !== null && typeof record === 'object' && typeof record.event === 'string') ring.push(record)
      } catch {
        // Ignore a torn or unrelated line; the log remains append-only.
      }
    }
    this.#auditRing = ring
  }

  #persistState() {
    const snapshot = JSON.stringify(this.#state, null, 2)
    const run = this.#stateWrites.then(async () => {
      const temporary = `${this.statePath}.${process.pid}.tmp`
      await fs.writeFile(temporary, snapshot, { mode: 0o600 })
      await fs.rename(temporary, this.statePath)
    })
    this.#stateWrites = run.then(() => {}, () => {})
    return run
  }

  async #audit(entry) {
    const record = { time: Date.now(), ...entry }
    this.#auditRing.push(record)
    if (this.#auditRing.length > AUDIT_RING_SIZE) this.#auditRing.splice(0, this.#auditRing.length - AUDIT_RING_SIZE)
    const line = `${JSON.stringify(record)}\n`
    const run = this.#auditWrites.then(async () => {
      await fs.appendFile(this.auditPath, line, { mode: 0o600 })
      this.#auditWriteCount += 1
      if (this.#auditWriteCount % 100 === 0) {
        try {
          const stat = await fs.stat(this.auditPath)
          if (stat.size > 5 * 1024 * 1024) {
            try {
              await fs.unlink(`${this.auditPath}.1`)
            } catch {
              // There may be no previous rotation.
            }
            await fs.rename(this.auditPath, `${this.auditPath}.1`)
          }
        } catch {
          // Rotation is best effort.
        }
      }
    })
    this.#auditWrites = run.then(() => {}, () => {})
    try {
      await run
    } catch (error) {
      this.logger?.warn?.('pve-access: audit append failed', error)
    }
  }

  #exclusive(callback) {
    const run = this.#lock.then(callback)
    this.#lock = run.then(() => {}, () => {})
    return run
  }

  async #tick() {
    await this.ready
    if (this.#disposed || this.#tickRunning) return
    this.#tickRunning = true
    try {
      await this.#exclusive(async () => {
        if (this.#disposed) return
        const profile = await this.#tryReadConnectionProfile()
        await this.#retryRevocationsLocked(profile)
        await this.#expireGrantsLocked(profile)
        await this.#verifyDueGrantsLocked(profile)
      })
    } catch (error) {
      this.logger?.warn?.('pve-access: background check failed', error)
    } finally {
      this.#tickRunning = false
    }
  }

  start() {
    if (this.#tickHandle !== null || this.#disposed) return
    this.#tickHandle = setInterval(() => {
      void this.#tick()
    }, TICK_INTERVAL_MS)
    if (typeof this.#tickHandle.unref === 'function') this.#tickHandle.unref()
  }

  dispose() {
    this.#disposed = true
    if (this.#tickHandle !== null) {
      clearInterval(this.#tickHandle)
      this.#tickHandle = null
    }
    for (const pending of this.#pending.values()) {
      if (pending.timer !== null) clearTimeout(pending.timer)
      pending.resolve({
        approved: false,
        outcome: 'cancelled',
        message: 'The PVE access plugin is unloading; request access again after it returns.',
      })
    }
    this.#pending.clear()
  }

  tick() {
    return this.#tick()
  }

  // -------------------------------------------------------------- connection I/O

  async #readConnectionProfile() {
    let record
    try {
      record = await this.credentials.readRecord(CONNECTION_KEY)
    } catch (error) {
      throw new PveAccessError(`Could not read the saved PVE connection: ${error.message}`, {
        code: 'connection-unreadable',
        cause: error,
      })
    }
    if (record === undefined) {
      throw new PveAccessError(
        'The PVE connection is not configured. Open Settings → Proxmox VE access and connect a PVE host.',
        { code: 'not-configured' },
      )
    }
    if (record.kind !== 'api-key' || typeof record.key !== 'string' || record.key === '' || record.env === null || typeof record.env !== 'object') {
      throw new PveAccessError('The saved PVE connection is malformed. Save the connection again.', { code: 'invalid-connection' })
    }
    const env = record.env
    let target
    try {
      target = parsePveTarget({
        host: env.host,
        port: env.port,
        verifyTls: !(env.verifyTls === '0' || env.verifyTls === false || env.verifyTls === 'false'),
      })
    } catch (error) {
      throw new PveAccessError(`The saved PVE connection is invalid: ${error.message}`, {
        code: 'invalid-connection',
        cause: error,
      })
    }
    return {
      host: target.host,
      port: target.port,
      verifyTls: target.verifyTls,
      user: normalizeUserId(env.user, 'Admin user'),
      tokenUser: normalizeServiceUserId(env.tokenUser, 'Service account'),
      password: record.key,
    }
  }

  async #tryReadConnectionProfile() {
    try {
      return await this.#readConnectionProfile()
    } catch {
      return undefined
    }
  }

  async #requireConnectionProfile() {
    return this.#readConnectionProfile()
  }

  async #connectionFromInput(input, options = {}) {
    let stored
    if (options.allowStored) stored = await this.#tryReadConnectionProfile()
    const target = parsePveTarget({
      host: input.host ?? stored?.host,
      port: input.port ?? stored?.port,
      verifyTls: typeof input.verifyTls === 'boolean' ? input.verifyTls : stored?.verifyTls ?? true,
    })
    const user = normalizeUserId(input.user ?? stored?.user, 'Admin user')
    const tokenUser = normalizeServiceUserId(
      input.tokenUser === undefined || input.tokenUser === '' ? stored?.tokenUser ?? 'dsh-access@pve' : input.tokenUser,
      'Service account',
    )
    if (user === tokenUser) {
      throw new PveAccessError(
        'The service account must be a dedicated account, not the administrator account.',
        { code: 'service-user-is-admin' },
      )
    }
    let password = typeof input.password === 'string' ? input.password : ''
    if (password === '') {
      if (!options.allowStored || stored === undefined) {
        throw new PveAccessError('A PVE password is required.', { code: 'password-required' })
      }
      password = stored.password
    }
    if (password.length > 1024) {
      throw new PveAccessError('The PVE password is too long.', { code: 'invalid-password' })
    }
    return { host: target.host, port: target.port, verifyTls: target.verifyTls, user, tokenUser, password }
  }

  async #storeConnectionProfile(profile) {
    await this.credentials.modifyRecord(CONNECTION_KEY, async () => ({
      kind: 'api-key',
      key: profile.password,
      env: {
        host: profile.host,
        port: String(profile.port),
        user: profile.user,
        tokenUser: profile.tokenUser,
        verifyTls: profile.verifyTls ? '1' : '0',
      },
    }))
  }

  async #deleteConnectionProfile() {
    await this.credentials.deleteRecord(CONNECTION_KEY)
  }

  #clearCaches() {
    this.#adminSessions.clear()
    this.#loginPromises.clear()
    this.#rolesCache = null
    this.#summaryCache = null
  }

  /**
   * Sanitized connection information for the UI. Never returns the password.
   * @returns {Promise<object>}
   */
  async getConnectionInfo() {
    await this.ready
    try {
      const profile = await this.#readConnectionProfile()
      return publicConnection(profile)
    } catch (error) {
      if (error?.code === 'not-configured') return { configured: false }
      return { configured: false, error: String(error.message ?? error).slice(0, 300) }
    }
  }

  /**
   * Test an unsaved form without storing it.
   * @param {object} input host, port, user, password, tokenUser, verifyTls
   */
  async testConnection(input) {
    await this.ready
    const candidate = await this.#connectionFromInput(input ?? {}, { allowStored: true })
    const version = await this.#adminCall(candidate, '/version')
    return {
      connection: publicConnection(candidate),
      version: typeof version?.version === 'string' ? version.version : null,
      release: typeof version?.release === 'string' ? version.release : null,
    }
  }

  async saveConnection(input) {
    await this.ready
    return this.#exclusive(async () => {
      const candidate = await this.#connectionFromInput(input ?? {}, { allowStored: true })
      const version = await this.#adminCall(candidate, '/version')
      const existing = await this.#tryReadConnectionProfile()
      const sameTarget = existing !== undefined
        && existing.host === candidate.host
        && existing.port === candidate.port
        && existing.tokenUser === candidate.tokenUser
      const outstanding = this.#state.grants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
      const pendingCount = [...this.#pending.values()].filter((pending) =>
        pending.state === 'pending' || pending.state === 'deciding').length
      const targetChanged = existing === undefined || !sameTarget
      if (targetChanged && (outstanding.length > 0 || pendingCount > 0)) {
        let message
        let code
        if (outstanding.length > 0 && pendingCount > 0) {
          message = 'Revoke all active grants and answer or cancel all pending PVE access requests before changing the PVE host, port, or service account.'
          code = 'target-requests'
        } else if (outstanding.length > 0) {
          message = 'Revoke all active grants before changing the PVE host, port, or service account. Settings → Proxmox VE access has a "Revoke all grants" action.'
          code = 'active-grants'
        } else {
          message = 'Answer or cancel all pending PVE access requests before changing the PVE host, port, or service account.'
          code = 'pending-requests'
        }
        throw new PveAccessError(message, { code })
      }
      if (sameTarget && outstanding.length > 0) {
        const check = await this.#inspectManagedAccount(candidate, outstanding)
        if (!check.ok) {
          throw new PveAccessError(
            `The new administrator credentials cannot verify the existing service account: ${describeViolations(check.violations)}`,
            { code: 'account-drift' },
          )
        }
      }
      await this.#storeConnectionProfile(candidate)
      this.#clearCaches()
      let changed = false
      for (const grant of this.#state.grants) {
        if (grant.status === 'active') {
          grant.verifiedAt = 0
          grant.lastVerifyAttemptAt = 0
          changed = true
        }
      }
      if (changed) await this.#persistState()
      await this.#audit({
        event: 'connection.saved',
        host: candidate.host,
        port: candidate.port,
        user: candidate.user,
        tokenUser: candidate.tokenUser,
        verifyTls: candidate.verifyTls,
      })
      return {
        connection: publicConnection(candidate),
        version: typeof version?.version === 'string' ? version.version : null,
        release: typeof version?.release === 'string' ? version.release : null,
      }
    })
  }

  async removeConnection() {
    await this.ready
    return this.#exclusive(async () => {
      const profile = await this.#requireConnectionProfile()
      const outstanding = this.#state.grants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
      for (const grant of outstanding) {
        await this.#revokeGrantLocked(grant, { reason: 'connection-removed', actor: 'user', profile })
      }
      const pending = outstanding.filter((grant) => grant.status === 'revoking')
      if (pending.length > 0) {
        throw new PveAccessError(
          `Cannot remove the connection: ${pending.length} token(s) could not be revoked. Retry when the PVE is reachable.`,
          { code: 'cleanup-pending' },
        )
      }
      // The service account is dedicated to this plugin. On disconnect remove
      // any ACL/group drift as well, so tokens that were not created by this
      // plugin cannot keep access through leftover user permissions.
      await this.#neutralizeManagedAccountLocked(profile, profile.tokenUser)
      await this.#cancelAllPendingLocked(
        'The PVE connection was removed by the user; ask for access again after it is restored.',
      )
      await this.#deleteConnectionProfile()
      this.#clearCaches()
      await this.#audit({ event: 'connection.removed', host: profile.host, user: profile.user, tokenUser: profile.tokenUser })
      return { connection: { configured: false } }
    })
  }

  // ------------------------------------------------------------- PVE admin calls

  async #getAdminSession(profile) {
    const key = connectionCacheKey(profile)
    const cached = this.#adminSessions.get(key)
    if (cached !== undefined && Date.now() - cached.at < 30 * 60 * 1000) return cached
    const inflight = this.#loginPromises.get(key)
    if (inflight !== undefined) return inflight
    const promise = (async () => {
      let data
      try {
        data = await pveRequest(profile, '/access/ticket', {
          method: 'POST',
          form: { username: profile.user, password: profile.password },
        })
      } catch (error) {
        if (error instanceof PveAccessError && error.status === 401) {
          throw new PveAccessError(
            'PVE login failed. Check the user name, password, realm and whether the account requires two-factor authentication (TOTP/WebAuthn is not supported by this ticket login).',
            {
            code: 'login-failed',
            status: 401,
            cause: error,
            },
          )
        }
        throw error
      }
      if (typeof data?.ticket !== 'string' || typeof data?.CSRFPreventionToken !== 'string') {
        throw new PveAccessError('PVE login did not return a complete ticket.', { code: 'login-failed' })
      }
      const session = { ticket: data.ticket, csrf: data.CSRFPreventionToken, at: Date.now() }
      this.#adminSessions.set(key, session)
      return session
    })()
    this.#loginPromises.set(key, promise)
    try {
      return await promise
    } finally {
      this.#loginPromises.delete(key)
    }
  }

  #invalidateAdminSession(profile) {
    this.#adminSessions.delete(connectionCacheKey(profile))
  }

  async #adminCall(profile, path, options = {}) {
    const attempt = async (retried) => {
      const session = await this.#getAdminSession(profile)
      const method = (options.method ?? 'GET').toUpperCase()
      const headers = { ...(options.headers ?? {}), cookie: `PVEAuthCookie=${session.ticket}` }
      if (method !== 'GET' && method !== 'HEAD') headers.CSRFPreventionToken = session.csrf
      try {
        return await pveRequest(profile, path, { ...options, headers })
      } catch (error) {
        if (!retried && error instanceof PveAccessError && error.status === 401) {
          this.#invalidateAdminSession(profile)
          return attempt(true)
        }
        throw error
      }
    }
    return attempt(false)
  }

  async #tokenCall(profile, tokenFull, secret, path, options = {}) {
    return pveRequest(profile, path, {
      ...options,
      headers: {
        ...(options.headers ?? {}),
        authorization: `PVEAPIToken=${tokenFull}=${secret}`,
      },
    })
  }

  // ---------------------------------------------------------------- managed account

  async #roleMap(profile, fresh = false) {
    const key = connectionCacheKey(profile)
    const now = Date.now()
    if (!fresh && this.#rolesCache !== null && this.#rolesCache.key === key && now - this.#rolesCache.at < ROLE_CACHE_MS) {
      return this.#rolesCache.map
    }
    const data = await this.#adminCall(profile, '/access/roles')
    if (!Array.isArray(data)) {
      throw new PveAccessError('PVE returned an unexpected role list.', { code: 'role-list-invalid' })
    }
    const map = new Map()
    for (const role of data) {
      if (role !== null && typeof role === 'object' && typeof role.roleid === 'string') {
        map.set(role.roleid, parsePrivileges(role.privs))
      }
    }
    this.#rolesCache = { key, at: now, map }
    return map
  }

  async #rolePrivileges(profile, roleid, fresh = false) {
    const roles = await this.#roleMap(profile, fresh)
    const privileges = roles.get(roleid)
    if (privileges === undefined) {
      throw new PveAccessError(`The PVE role ${roleid} is missing.`, { code: 'role-missing' })
    }
    return privileges
  }

  async #ensureRole(profile, roleid, expectedPrivileges) {
    let roles = await this.#roleMap(profile)
    let actual = roles.get(roleid)
    if (actual === undefined) {
      await this.#adminCall(profile, '/access/roles', {
        method: 'POST',
        form: { roleid, privs: expectedPrivileges.join(',') },
      })
      roles = await this.#roleMap(profile, true)
      actual = roles.get(roleid)
      await this.#audit({ event: 'account.role-created', roleid, privileges: expectedPrivileges })
    }
    if (actual === undefined) {
      throw new PveAccessError(`PVE did not create the role ${roleid}.`, { code: 'role-missing' })
    }
    if (!sameSet(actual, expectedPrivileges)) {
      throw new PveAccessError(
        `The PVE role ${roleid} exists with different privileges than this plugin requires. `
          + `Expected [${expectedPrivileges.join(', ')}], found [${actual.join(', ')}]. Refusing to use it.`,
        { code: 'role-mismatch' },
      )
    }
  }

  async #listUsers(profile) {
    const data = await this.#adminCall(profile, '/access/users')
    if (!Array.isArray(data)) {
      throw new PveAccessError('PVE returned an unexpected user list.', { code: 'user-list-invalid' })
    }
    return data
  }

  async #listTokens(profile, tokenUser) {
    const data = await this.#adminCall(profile, `/access/users/${encodeURIComponent(tokenUser)}/token`)
    if (!Array.isArray(data)) {
      throw new PveAccessError('PVE returned an unexpected token list.', { code: 'token-list-invalid' })
    }
    return data
  }

  async #readAcl(profile) {
    const data = await this.#adminCall(profile, '/access/acl')
    if (!Array.isArray(data)) {
      throw new PveAccessError('PVE returned an unexpected ACL list.', { code: 'acl-list-invalid' })
    }
    return data
  }

  async #ensureManagedAccount(profile) {
    if (profile.user === profile.tokenUser) {
      throw new PveAccessError('The service account must be a dedicated account, not the administrator account.', {
        code: 'service-user-is-admin',
      })
    }
    await this.#ensureRole(profile, LEVELS.read.role, [...LEVELS.read.privileges])
    await this.#ensureRole(profile, LEVELS.operate.role, [...LEVELS.operate.privileges])
    const roles = await this.#roleMap(profile)
    if (!roles.has(LEVELS.manage.role)) {
      throw new PveAccessError(`The built-in PVE role ${LEVELS.manage.role} was not found.`, { code: 'role-missing' })
    }
    const users = await this.#listUsers(profile)
    if (users.some((user) => user?.userid === profile.tokenUser)) return
    const password = randomBytes(32).toString('hex')
    await this.#adminCall(profile, '/access/users', {
      method: 'POST',
      form: {
        userid: profile.tokenUser,
        password,
        enable: true,
        comment: 'Managed by DeepSeek Harness PVE access. Its password is random and unused; the plugin uses per-grant API tokens.',
      },
    })
    await this.#audit({ event: 'account.created', tokenUser: profile.tokenUser })
  }

  #managedGrantsForUser(tokenUser) {
    return this.#state.grants.filter((grant) =>
      grant.tokenUser === tokenUser && (grant.status === 'active' || grant.status === 'revoking'))
  }

  async #inspectManagedAccount(profile, grants) {
    const violations = []
    const tokenUser = profile.tokenUser
    const users = await this.#listUsers(profile)
    const user = users.find((candidate) => candidate?.userid === tokenUser)
    if (user === undefined) {
      return {
        ok: false,
        violations: [{ scope: 'account', code: 'account-missing', message: `The service account ${tokenUser} does not exist.` }],
      }
    }
    const userGroups = Array.isArray(user.groups)
      ? user.groups
      : typeof user.groups === 'string' && user.groups !== ''
        ? user.groups.split(',').map((group) => group.trim()).filter(Boolean)
        : []
    if (userGroups.length > 0) {
      violations.push({
        scope: 'account',
        code: 'account-groups',
        message: `The service account ${tokenUser} belongs to groups (${userGroups.join(', ')}); it must be a dedicated account with no group memberships.`,
      })
    }
    if (Object.prototype.hasOwnProperty.call(user, 'enable') && Number(user.enable) === 0) {
      violations.push({
        scope: 'account',
        code: 'account-disabled',
        message: `The service account ${tokenUser} is disabled.`,
      })
    }
    const userExpire = Number(user.expire ?? 0)
    if (userExpire > 0 && userExpire * 1000 <= Date.now()) {
      violations.push({
        scope: 'account',
        code: 'account-expired',
        message: `The service account ${tokenUser} is expired.`,
      })
    }

    const expectedTokenIds = new Set(grants.map((grant) => grant.tokenId))
    const requiredTokenIds = new Set(grants.filter((grant) => grant.status === 'active').map((grant) => grant.tokenId))
    const tokens = await this.#listTokens(profile, tokenUser)
    const actualTokenIds = new Set(tokens.map((token) => String(token?.tokenid ?? '')).filter(Boolean))
    const unknownTokens = [...actualTokenIds].filter((id) => !expectedTokenIds.has(id))
    if (unknownTokens.length > 0) {
      violations.push({
        scope: 'account',
        code: 'account-unknown-token',
        message: `The service account ${tokenUser} owns token(s) not created by this plugin: ${unknownTokens.join(', ')}.`,
        tokenIds: unknownTokens,
      })
    }
    const missingTokens = [...requiredTokenIds].filter((id) => !actualTokenIds.has(id))
    if (missingTokens.length > 0) {
      violations.push({
        scope: 'account',
        code: 'account-token-missing',
        message: `Token(s) issued for this plugin are missing from the service account: ${missingTokens.join(', ')}.`,
        tokenIds: missingTokens,
      })
    }

    const acl = await this.#readAcl(profile)
    const baseEntries = acl.filter((entry) => entry?.type === 'user' && entry?.ugid === tokenUser)
    const actualPairs = new Set(baseEntries.map((entry) => pairKey({ path: String(entry.path), role: String(entry.roleid) })))
    const expectedPairs = new Set(
      grants.flatMap((grant) => grant.vmids.map((vmid) => pairKey({ path: `/vms/${vmid}`, role: grant.role }))),
    )
    const requiredPairs = new Set(
      grants
        .filter((grant) => grant.status === 'active')
        .flatMap((grant) => grant.vmids.map((vmid) => pairKey({ path: `/vms/${vmid}`, role: grant.role }))),
    )
    const extraAcls = [...actualPairs].filter((pair) => !expectedPairs.has(pair))
    if (extraAcls.length > 0) {
      violations.push({
        scope: 'account',
        code: 'account-acl-escape',
        message: `The service account ${tokenUser} has unexpected ACL entries: ${extraAcls.join(', ')}.`,
        acls: extraAcls,
      })
    }
    const missingAcls = [...requiredPairs].filter((pair) => !actualPairs.has(pair))
    if (missingAcls.length > 0) {
      violations.push({
        scope: 'account',
        code: 'account-acl-missing',
        message: `The service account ${tokenUser} is missing ACL entries: ${missingAcls.join(', ')}.`,
        acls: missingAcls,
      })
    }
    return { ok: violations.length === 0, violations }
  }

  // ------------------------------------------------------------------ grant checks

  async #checkGrant(profile, grant, secret, managedGrants) {
    const violations = []
    const role = LEVELS[grant.level]?.role
    if (role === undefined) {
      return [{ scope: 'grant', code: 'grant-level-invalid', message: `Unknown grant level ${JSON.stringify(grant.level)}.` }]
    }
    const expectedRolePrivileges = LEVELS[grant.level].privileges
    let rolePrivileges
    try {
      rolePrivileges = await this.#rolePrivileges(profile, role, true)
    } catch (error) {
      if (error instanceof PveAccessError && error.code === 'role-missing') {
        violations.push({ scope: 'grant', code: 'role-missing', message: error.message })
        rolePrivileges = null
      } else {
        throw error
      }
    }
    if (rolePrivileges !== null && expectedRolePrivileges !== null && !sameSet(rolePrivileges, expectedRolePrivileges)) {
      violations.push({
        scope: 'grant',
        code: 'role-privilege-drift',
        message: `The PVE role ${role} no longer has the privileges required for level ${grant.level}. `
          + `Expected [${expectedRolePrivileges.join(', ')}], found [${rolePrivileges.join(', ')}].`,
      })
    }

    const tokenFull = `${grant.tokenUser}!${grant.tokenId}`
    let tokenInfo
    try {
      tokenInfo = await this.#adminCall(
        profile,
        `/access/users/${encodeURIComponent(grant.tokenUser)}/token/${encodeURIComponent(grant.tokenId)}`,
      )
    } catch (error) {
      if (error instanceof PveAccessError && error.status === 404) {
        violations.push({ scope: 'grant', code: 'token-missing', message: `Token ${grant.tokenId} no longer exists.` })
      } else {
        throw error
      }
    }
    if (tokenInfo !== undefined && tokenInfo !== null) {
      const privsep = tokenInfo.privsep === true || Number(tokenInfo.privsep) === 1
      if (!privsep) {
        violations.push({
          scope: 'grant',
          code: 'token-privsep-disabled',
          message: `Token ${grant.tokenId} does not have privilege separation enabled.`,
        })
      }
      const expire = Number(tokenInfo.expire ?? 0)
      const allowedExpire = Math.ceil(grant.expiresAt / 1000) + 5
      if (!Number.isFinite(expire) || expire <= 0 || expire > allowedExpire) {
        violations.push({
          scope: 'grant',
          code: 'token-expiry-invalid',
          message: `Token ${grant.tokenId} has an unexpected expiry (${expire}); expected at most ${allowedExpire}.`,
        })
      }
    }

    const acl = await this.#readAcl(profile)
    const tokenEntries = acl.filter((entry) => entry?.type === 'token' && entry?.ugid === tokenFull)
    const actualPairs = new Set(tokenEntries.map((entry) => pairKey({ path: String(entry.path), role: String(entry.roleid) })))
    const expectedPairs = new Set(grant.vmids.map((vmid) => pairKey({ path: `/vms/${vmid}`, role })))
    const extraTokenAcls = [...actualPairs].filter((pair) => !expectedPairs.has(pair))
    if (extraTokenAcls.length > 0) {
      violations.push({
        scope: 'grant',
        code: 'acl-escape',
        message: `Token ${grant.tokenId} has ACL entries outside its grant: ${extraTokenAcls.join(', ')}.`,
      })
    }
    const missingTokenAcls = [...expectedPairs].filter((pair) => !actualPairs.has(pair))
    if (missingTokenAcls.length > 0) {
      violations.push({
        scope: 'grant',
        code: 'acl-missing',
        message: `Token ${grant.tokenId} is missing ACL entries: ${missingTokenAcls.join(', ')}.`,
      })
    }

    if (rolePrivileges !== null) {
      let permissions
      try {
        permissions = await this.#tokenCall(profile, tokenFull, secret, '/access/permissions')
      } catch (error) {
        if (error instanceof PveAccessError && (error.status === 401 || error.status === 403)) {
          violations.push({
            scope: 'grant',
            code: 'token-auth-failed',
            message: `Token ${grant.tokenId} could not authenticate for permission verification (HTTP ${error.status}).`,
          })
        } else {
          throw error
        }
      }
      if (permissions !== undefined) {
        const actual = new Map()
        for (const [path, value] of Object.entries(permissions ?? {})) {
          if (value === null || typeof value !== 'object') continue
          const privileges = Object.keys(value).filter((key) => value[key])
          if (privileges.length > 0) actual.set(path, new Set(privileges))
        }
        const expectedPaths = grant.vmids.map((vmid) => `/vms/${vmid}`)
        const expectedPrivileges = new Set(expectedRolePrivileges ?? rolePrivileges)
        const allPaths = new Set([...actual.keys(), ...expectedPaths])
        for (const path of allPaths) {
          if (!expectedPaths.includes(path)) {
            violations.push({
              scope: 'grant',
              code: 'privilege-extra-path',
              message: `Token ${grant.tokenId} has effective privileges on unexpected path ${path}.`,
              path,
            })
            continue
          }
          const got = actual.get(path) ?? new Set()
          const extra = [...got].filter((privilege) => !expectedPrivileges.has(privilege))
          const missing = rolePrivileges.filter((privilege) => !got.has(privilege))
          if (extra.length > 0) {
            violations.push({
              scope: 'grant',
              code: 'privilege-extra',
              message: `Token ${grant.tokenId} has extra effective privileges at ${path}: ${extra.join(', ')}.`,
              path,
              privileges: extra,
            })
          }
          if (missing.length > 0) {
            violations.push({
              scope: 'grant',
              code: 'privilege-missing',
              message: `Token ${grant.tokenId} is missing expected privileges at ${path}: ${missing.join(', ')}.`,
              path,
              privileges: missing,
            })
          }
        }
      }
    }

    const account = await this.#inspectManagedAccount(profile, managedGrants)
    if (!account.ok) violations.push(...account.violations)
    return violations
  }

  async #handleViolationsLocked(profile, grant, violations) {
    const accountViolations = violations.filter((item) => item.scope === 'account')
    if (accountViolations.length > 0) {
      await this.#audit({
        event: 'account.violation',
        severity: 'critical',
        sessionId: grant.sessionId,
        grantId: grant.id,
        tokenUser: grant.tokenUser,
        violations: accountViolations.map((item) => item.code),
        message: describeViolations(accountViolations),
      })
      const targets = this.#managedGrantsForUser(grant.tokenUser)
      for (const target of targets) {
        if (target.status === 'active' || target.status === 'revoking') {
          await this.#revokeGrantLocked(target, { reason: 'security-violation', actor: 'system', profile })
        }
      }
      await this.#neutralizeManagedAccountLocked(profile, grant.tokenUser)
      return
    }
    await this.#audit({
      event: 'grant.violation',
      severity: 'critical',
      sessionId: grant.sessionId,
      grantId: grant.id,
      vmids: grant.vmids,
      level: grant.level,
      tokenId: grant.tokenId,
      tokenUser: grant.tokenUser,
      violations: violations.map((item) => item.code),
      message: describeViolations(violations),
      path: violations.find((item) => item.path)?.path,
    })
    await this.#revokeGrantLocked(grant, { reason: 'security-violation', actor: 'system', profile })
  }

  /**
   * Remove every direct ACL and group membership of the plugin-managed service
   * account. This neutralises tokens outside the plugin as well: with no user
   * permissions left, a privilege-separated token's effective permissions are
   * empty no matter which token ACLs exist. Unknown tokens are still reported
   * by the account check and block further issuance until an administrator
   * removes them.
   */
  async #neutralizeManagedAccountLocked(profile, tokenUser) {
    const errors = []
    try {
      const acl = await this.#readAcl(profile)
      const entries = uniquePairs(
        acl
          .filter((entry) => entry?.type === 'user' && entry?.ugid === tokenUser)
          .map((entry) => ({ path: String(entry.path), role: String(entry.roleid) })),
      )
      for (const entry of entries) {
        try {
          await this.#adminCall(profile, '/access/acl', {
            method: 'PUT',
            form: { path: entry.path, roles: entry.role, users: tokenUser, delete: true },
          })
        } catch (error) {
          errors.push(`ACL ${entry.path}: ${String(error.message ?? error)}`)
        }
      }
    } catch (error) {
      errors.push(`ACL list: ${String(error.message ?? error)}`)
    }
    try {
      const users = await this.#listUsers(profile)
      const user = users.find((candidate) => candidate?.userid === tokenUser)
      const groups = Array.isArray(user?.groups)
        ? user.groups
        : typeof user?.groups === 'string' && user.groups !== ''
          ? user.groups.split(',').map((group) => group.trim()).filter(Boolean)
          : []
      if (user !== undefined && groups.length > 0) {
        await this.#adminCall(profile, `/access/users/${encodeURIComponent(tokenUser)}`, {
          method: 'PUT',
          form: { groups: '' },
        })
      }
    } catch (error) {
      errors.push(`groups: ${String(error.message ?? error)}`)
    }
    await this.#audit({
      event: 'account.neutralized',
      severity: errors.length > 0 ? 'critical' : 'warn',
      tokenUser,
      errors: errors.length > 0 ? errors.slice(0, 8) : undefined,
      message: errors.length > 0 ? errors.join('; ').slice(0, 500) : undefined,
    })
  }

  async #verifyGrantLocked(profile, grant) {
    if (grant.status !== 'active') return { ok: true, skipped: true }
    if (profile.host !== grant.host || profile.port !== grant.port) {
      return {
        ok: false,
        transient: true,
        error: 'The saved PVE connection points at a different host than this grant.',
      }
    }
    grant.lastVerifyAttemptAt = Date.now()
    const managedGrants = this.#managedGrantsForUser(grant.tokenUser)
    let secret
    try {
      const record = await this.credentials.readRecord(grantKey(grant.id))
      if (record?.kind === 'api-key' && typeof record.key === 'string' && record.key !== '') secret = record.key
    } catch (error) {
      return { ok: false, transient: true, error: String(error.message ?? error) }
    }
    if (secret === undefined) {
      const violations = [{
        scope: 'grant',
        code: 'secret-missing',
        message: `The local secret for token ${grant.tokenId} is missing.`,
      }]
      await this.#handleViolationsLocked(profile, grant, violations)
      return { ok: false, violations }
    }
    let violations
    try {
      violations = await this.#checkGrant(profile, grant, secret, managedGrants)
    } catch (error) {
      return { ok: false, transient: true, error: String(error.message ?? error) }
    }
    if (violations.length > 0) {
      await this.#handleViolationsLocked(profile, grant, violations)
      return { ok: false, violations }
    }
    grant.verifiedAt = Date.now()
    delete grant.cleanupError
    return { ok: true }
  }

  async #retryRevocationsLocked(profile) {
    if (profile === undefined) return
    for (const grant of [...this.#state.grants]) {
      if (grant.status !== 'revoking') continue
      if (grant.host !== profile.host || grant.port !== profile.port) continue
      try {
        await this.#finishRevokeLocked(profile, grant)
      } catch (error) {
        this.logger?.warn?.('pve-access: revocation retry failed', error)
      }
    }
  }

  async #expireGrantsLocked(profile) {
    const now = Date.now()
    for (const grant of [...this.#state.grants]) {
      if (grant.status !== 'active' || grant.expiresAt > now) continue
      await this.#revokeGrantLocked(grant, { reason: 'expired', actor: 'system', profile })
    }
  }

  async #verifyDueGrantsLocked(profile) {
    if (profile === undefined) return
    const interval = this.#state.settings.verifyIntervalSeconds * 1000
    const now = Date.now()
    for (const grant of [...this.#state.grants]) {
      if (grant.status !== 'active') continue
      if (grant.host !== profile.host || grant.port !== profile.port) continue
      const last = Math.max(grant.verifiedAt || 0, grant.lastVerifyAttemptAt || 0)
      if (now - last < interval) continue
      const outcome = await this.#verifyGrantLocked(profile, grant)
      if (outcome.transient) {
        this.logger?.warn?.(`pve-access: permission verification unavailable for grant ${grant.id}: ${outcome.error}`)
      }
    }
  }

  // --------------------------------------------------------------------- grants

  async #issueGrantLocked(input) {
    const settings = this.#state.settings
    const vmids = normalizeVmids(input.vmids)
    const level = Object.prototype.hasOwnProperty.call(LEVELS, input.level) ? input.level : undefined
    if (level === undefined) {
      throw new PveAccessError(`Unknown access level: ${JSON.stringify(input.level)}`, { code: 'invalid-level' })
    }
    const minutes = Number(input.minutes)
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > settings.maxGrantMinutes) {
      throw new PveAccessError(
        `The grant duration must be an integer between 1 and ${settings.maxGrantMinutes} minutes.`,
        { code: 'invalid-minutes' },
      )
    }
    const reason = normalizeReason(input.reason)
    const sessionId = requireSessionId(input.sessionId)
    const profile = await this.#requireConnectionProfile()
    const now = Date.now()
    const grantId = randomBytes(8).toString('hex')
    const tokenId = `dsh-${grantId}`
    const role = LEVELS[level].role
    const tokenFull = `${profile.tokenUser}!${tokenId}`
    const expiresAt = now + minutes * 60_000
    const prospective = {
      id: grantId,
      sessionId,
      vmids,
      level,
      role,
      minutes,
      reason,
      createdAt: now,
      expiresAt,
      status: 'active',
      tokenUser: profile.tokenUser,
      tokenId,
      host: profile.host,
      port: profile.port,
      verifyTls: profile.verifyTls,
      requestId: typeof input.requestId === 'string' ? input.requestId : null,
      actor: typeof input.actor === 'string' ? input.actor : 'user',
      verifiedAt: now,
      lastVerifyAttemptAt: now,
    }
    const existing = this.#managedGrantsForUser(profile.tokenUser)
    try {
      await this.#ensureManagedAccount(profile)
      const preflight = await this.#inspectManagedAccount(profile, existing)
      if (!preflight.ok) {
        await this.#handleViolationsLocked(profile, prospective, preflight.violations)
        throw new PveAccessError(
          `The PVE service account is not in the state expected by this plugin: ${describeViolations(preflight.violations)}`,
          { code: 'account-drift' },
        )
      }
    } catch (error) {
      await this.#audit({
        event: 'grant.failed',
        severity: error instanceof PveAccessError && error.code === 'account-drift' ? 'critical' : 'warn',
        sessionId,
        grantId,
        vmids,
        level,
        tokenId,
        tokenUser: profile.tokenUser,
        requestId: prospective.requestId,
        actor: prospective.actor,
        error: String(error.message ?? error).slice(0, 500),
      })
      throw error
    }

    let tokenSecret
    let tokenCreated = false
    try {
      for (const vmid of vmids) {
        await this.#adminCall(profile, '/access/acl', {
          method: 'PUT',
          form: { path: `/vms/${vmid}`, roles: role, users: profile.tokenUser, propagate: true },
        })
      }
      const tokenInfo = await this.#adminCall(
        profile,
        `/access/users/${encodeURIComponent(profile.tokenUser)}/token/${encodeURIComponent(tokenId)}`,
        {
          method: 'POST',
          form: {
            privsep: true,
            expire: Math.floor(expiresAt / 1000),
            comment: `DeepSeek Harness grant ${grantId}`,
          },
        },
      )
      tokenCreated = true
      tokenSecret = tokenInfo?.value
      if (typeof tokenSecret !== 'string' || tokenSecret === '') {
        throw new PveAccessError('PVE did not return the new token secret.', { code: 'token-creation-failed' })
      }
      for (const vmid of vmids) {
        await this.#adminCall(profile, '/access/acl', {
          method: 'PUT',
          form: { path: `/vms/${vmid}`, roles: role, tokens: tokenFull, propagate: true },
        })
      }
      const violations = await this.#checkGrant(profile, prospective, tokenSecret, [...existing, prospective])
      if (violations.length > 0) {
        const error = new PveAccessError(
          `The issued token failed the permission verification: ${describeViolations(violations)}`,
          { code: 'verification-failed' },
        )
        error.violations = violations
        throw error
      }
      await this.credentials.modifyRecord(grantKey(grantId), async () => ({
        kind: 'api-key',
        key: tokenSecret,
        env: {
          host: profile.host,
          port: String(profile.port),
          user: tokenFull,
          verifyTls: profile.verifyTls ? '1' : '0',
        },
      }))
      this.#state.grants.push(prospective)
      try {
        await this.#persistState()
      } catch (error) {
        this.#state.grants = this.#state.grants.filter((grant) => grant.id !== grantId)
        throw error
      }
      await this.#audit({
        event: 'grant.created',
        sessionId,
        grantId,
        vmids,
        level,
        role,
        tokenId,
        tokenUser: profile.tokenUser,
        minutes,
        reason,
        requestId: prospective.requestId,
        actor: prospective.actor,
        expiresAt,
      })
      return prospective
    } catch (error) {
      if (tokenSecret !== undefined) {
        try {
          await this.credentials.deleteRecord(grantKey(grantId))
        } catch {
          // The grant was never exposed; the token cleanup below is the important part.
        }
      }
      try {
        await this.#cleanupPartialGrantLocked(profile, {
          grant: prospective,
          existing,
          tokenCreated,
        })
      } catch (cleanupError) {
        this.logger?.warn?.('pve-access: partial-issuance cleanup failed', cleanupError)
        // Keep a revoking record so the periodic cleanup can retry and so the
        // service-account drift check recognises the leftover token/ACLs.
        if (!this.#state.grants.some((grant) => grant.id === grantId)) {
          this.#state.grants.push({
            ...prospective,
            status: 'revoking',
            revokeReason: 'issuance-failed',
            revokeRequestedAt: Date.now(),
            revokeActor: 'system',
            verifiedAt: 0,
            cleanupError: String(cleanupError.message ?? cleanupError).slice(0, 500),
          })
          await this.#persistState().catch(() => {})
        }
        await this.#audit({
          event: 'grant.cleanup-failed',
          severity: 'critical',
          sessionId,
          grantId,
          vmids,
          level,
          tokenId,
          error: String(cleanupError.message ?? cleanupError).slice(0, 300),
        })
      }
      await this.#audit({
        event: 'grant.failed',
        severity: Array.isArray(error?.violations) && error.violations.length > 0 ? 'critical' : 'warn',
        sessionId,
        grantId,
        vmids,
        level,
        tokenId,
        tokenUser: profile.tokenUser,
        requestId: prospective.requestId,
        actor: prospective.actor,
        error: String(error.message ?? error).slice(0, 500),
        violations: Array.isArray(error?.violations) ? error.violations.map((item) => item.code) : undefined,
      })
      throw error
    }
  }

  async #cleanupPartialGrantLocked(profile, { grant, existing, tokenCreated }) {
    const errors = []
    const tokenFull = `${grant.tokenUser}!${grant.tokenId}`
    let acl
    try {
      acl = await this.#readAcl(profile)
    } catch (error) {
      errors.push(error.message)
    }
    if (tokenCreated) {
      if (acl !== undefined) {
        const entries = uniquePairs(
          acl
            .filter((entry) => entry?.type === 'token' && entry?.ugid === tokenFull)
            .map((entry) => ({ path: String(entry.path), role: String(entry.roleid) })),
        )
        for (const entry of entries) {
          try {
            await this.#adminCall(profile, '/access/acl', {
              method: 'PUT',
              form: { path: entry.path, roles: entry.role, tokens: tokenFull, delete: true },
            })
          } catch (error) {
            errors.push(error.message)
          }
        }
      }
      try {
        await this.#deleteTokenIfExists(profile, grant.tokenId)
      } catch (error) {
        errors.push(error.message)
      }
    }
    if (acl !== undefined) {
      const otherNeeds = (path, role) => existing.some((other) =>
        (other.status === 'active' || other.status === 'revoking')
        && other.role === role
        && other.vmids.some((vmid) => `/vms/${vmid}` === path))
      for (const vmid of grant.vmids) {
        const path = `/vms/${vmid}`
        if (otherNeeds(path, grant.role)) continue
        const present = acl.some((entry) =>
          entry?.type === 'user'
          && entry?.ugid === profile.tokenUser
          && entry?.path === path
          && entry?.roleid === grant.role)
        if (!present) continue
        try {
          await this.#adminCall(profile, '/access/acl', {
            method: 'PUT',
            form: { path, roles: grant.role, users: profile.tokenUser, delete: true },
          })
        } catch (error) {
          errors.push(error.message)
        }
      }
    }
    if (errors.length > 0) throw new Error(errors.join('; '))
  }

  async #deleteTokenIfExists(profile, tokenId) {
    let tokens
    try {
      tokens = await this.#listTokens(profile, profile.tokenUser)
    } catch {
      tokens = undefined
    }
    if (tokens !== undefined && !tokens.some((token) => String(token?.tokenid ?? '') === tokenId)) return
    try {
      await this.#adminCall(
        profile,
        `/access/users/${encodeURIComponent(profile.tokenUser)}/token/${encodeURIComponent(tokenId)}`,
        { method: 'DELETE' },
      )
    } catch (error) {
      if (error instanceof PveAccessError && error.status === 404) return
      throw error
    }
  }

  async #cleanupGrantLocked(profile, grant) {
    const errors = []
    const tokenFull = `${grant.tokenUser}!${grant.tokenId}`
    let acl
    try {
      acl = await this.#readAcl(profile)
    } catch (error) {
      errors.push(error.message)
    }
    const others = this.#managedGrantsForUser(grant.tokenUser).filter((other) => other.id !== grant.id)
    if (acl !== undefined) {
      const entries = uniquePairs(
        acl
          .filter((entry) => entry?.type === 'token' && entry?.ugid === tokenFull)
          .map((entry) => ({ path: String(entry.path), role: String(entry.roleid) })),
      )
      for (const entry of entries) {
        try {
          await this.#adminCall(profile, '/access/acl', {
            method: 'PUT',
            form: { path: entry.path, roles: entry.role, tokens: tokenFull, delete: true },
          })
        } catch (error) {
          errors.push(error.message)
        }
      }
      for (const vmid of grant.vmids) {
        const path = `/vms/${vmid}`
        if (others.some((other) => other.role === grant.role && other.vmids.includes(vmid))) continue
        const present = acl.some((entry) =>
          entry?.type === 'user'
          && entry?.ugid === grant.tokenUser
          && entry?.path === path
          && entry?.roleid === grant.role)
        if (!present) continue
        try {
          await this.#adminCall(profile, '/access/acl', {
            method: 'PUT',
            form: { path, roles: grant.role, users: grant.tokenUser, delete: true },
          })
        } catch (error) {
          errors.push(error.message)
        }
      }
    }
    try {
      await this.#deleteTokenIfExists(profile, grant.tokenId)
    } catch (error) {
      errors.push(error.message)
    }
    return { ok: errors.length === 0, errors }
  }

  async #finishRevokeLocked(profile, grant) {
    const result = await this.#cleanupGrantLocked(profile, grant)
    if (!result.ok) {
      grant.cleanupError = result.errors.join('; ').slice(0, 500)
      const now = Date.now()
      const shouldAudit = grant.lastCleanupAuditAt === 0 || now - grant.lastCleanupAuditAt >= CLEANUP_AUDIT_INTERVAL_MS
      grant.lastCleanupAuditAt = now
      await this.#persistState()
      if (shouldAudit) {
        await this.#audit({
          event: 'grant.revoke-failed',
          severity: 'warn',
          sessionId: grant.sessionId,
          grantId: grant.id,
          vmids: grant.vmids,
          level: grant.level,
          tokenId: grant.tokenId,
          error: grant.cleanupError,
        })
      }
      return false
    }
    grant.status = grant.revokeReason === 'expired' ? 'expired' : 'revoked'
    grant.revokedAt = Date.now()
    grant.verifiedAt = 0
    delete grant.cleanupError
    await this.#persistState()
    await this.#audit({
      event: grant.status === 'expired' ? 'grant.expired' : 'grant.revoked',
      sessionId: grant.sessionId,
      grantId: grant.id,
      vmids: grant.vmids,
      level: grant.level,
      tokenId: grant.tokenId,
      tokenUser: grant.tokenUser,
      reason: grant.revokeReason,
      actor: grant.revokeActor,
    })
    return true
  }

  async #revokeGrantLocked(grant, options = {}) {
    if (grant.status === 'revoked' || grant.status === 'expired') return grant
    if (grant.status === 'active') {
      grant.status = 'revoking'
      grant.revokeReason = options.reason ?? 'user'
      grant.revokeRequestedAt = Date.now()
      grant.revokeActor = options.actor ?? 'user'
      grant.verifiedAt = 0
      try {
        await this.credentials.deleteRecord(grantKey(grant.id))
      } catch (error) {
        this.logger?.warn?.('pve-access: could not delete a grant secret record', error)
      }
      await this.#persistState()
      await this.#audit({
        event: 'grant.revoking',
        sessionId: grant.sessionId,
        grantId: grant.id,
        vmids: grant.vmids,
        level: grant.level,
        reason: grant.revokeReason,
        actor: grant.revokeActor,
      })
    }
    if (grant.status !== 'revoking') return grant
    let profile = options.profile
    if (profile === undefined) profile = await this.#tryReadConnectionProfile()
    if (profile === undefined || profile.host !== grant.host || profile.port !== grant.port) return grant
    try {
      await this.#finishRevokeLocked(profile, grant)
    } catch (error) {
      grant.cleanupError = String(error.message ?? error).slice(0, 500)
      await this.#persistState().catch(() => {})
      this.logger?.warn?.('pve-access: revoke cleanup error', error)
    }
    return grant
  }

  // ------------------------------------------------------------------ public API

  async getState(options = {}) {
    await this.ready
    const connection = await this.getConnectionInfo()
    const settings = { ...this.#state.settings }
    let grants = []
    let pending = []
    if (options.all === true) {
      grants = [...this.#state.grants]
        .sort((left, right) => right.createdAt - left.createdAt)
        .slice(0, 200)
        .map(publicGrant)
    } else if (typeof options.sessionId === 'string') {
      const sessionId = requireSessionId(options.sessionId)
      grants = this.#state.grants
        .filter((grant) => grant.sessionId === sessionId)
        .sort((left, right) => right.createdAt - left.createdAt)
        .slice(0, 50)
        .map(publicGrant)
      pending = [...this.#pending.values()]
        .filter((item) => item.sessionId === sessionId && item.native !== true)
        .map(publicPending)
    }
    return {
      connection,
      settings,
      grants,
      pending,
      pendingCount: this.#pending.size,
      now: Date.now(),
    }
  }

  async getInventory() {
    await this.ready
    const profile = await this.#requireConnectionProfile()
    const key = connectionCacheKey(profile)
    if (this.#summaryCache !== null && this.#summaryCache.key === key && Date.now() - this.#summaryCache.at < 10_000) {
      return this.#summaryCache.value
    }
    const errors = []
    const capture = async (endpoint, path) => {
      try {
        return await this.#adminCall(profile, path)
      } catch (error) {
        errors.push({ endpoint, message: String(error.message ?? error).slice(0, 300) })
        return undefined
      }
    }
    const [version, nodes, resources, clusterStatus] = await Promise.all([
      capture('/version', '/version'),
      capture('/nodes', '/nodes'),
      capture('/cluster/resources', '/cluster/resources'),
      capture('/cluster/status', '/cluster/status'),
    ])
    const numberOrNull = (input) => {
      const parsed = Number(input)
      return Number.isFinite(parsed) ? parsed : null
    }
    const clusterEntry = Array.isArray(clusterStatus)
      ? clusterStatus.find((entry) => entry?.type === 'cluster')
      : undefined
    const value = {
      version: typeof version?.version === 'string' ? version.version : null,
      release: typeof version?.release === 'string' ? version.release : null,
      cluster: clusterEntry === undefined
        ? null
        : {
          name: typeof clusterEntry.name === 'string' ? clusterEntry.name : '',
          quorate: Boolean(clusterEntry.quorate),
          nodes: numberOrNull(clusterEntry.nodes),
          version: typeof clusterEntry.version === 'string' ? clusterEntry.version : null,
        },
      nodes: Array.isArray(nodes)
        ? nodes.slice(0, 200).map((node) => ({
          node: typeof node?.node === 'string' ? node.node : '',
          status: typeof node?.status === 'string' ? node.status : '',
          level: typeof node?.level === 'string' ? node.level : '',
          cpu: numberOrNull(node?.cpu),
          maxcpu: numberOrNull(node?.maxcpu),
          mem: numberOrNull(node?.mem),
          maxmem: numberOrNull(node?.maxmem),
          disk: numberOrNull(node?.disk),
          maxdisk: numberOrNull(node?.maxdisk),
          uptime: numberOrNull(node?.uptime),
        }))
        : [],
      guests: Array.isArray(resources)
        ? resources
          .filter((resource) => resource && (resource.type === 'qemu' || resource.type === 'lxc') && Number.isInteger(Number(resource.vmid)))
          .slice(0, 500)
          .map((resource) => ({
            vmid: Number(resource.vmid),
            name: typeof resource.name === 'string' ? resource.name : '',
            type: resource.type,
            node: typeof resource.node === 'string' ? resource.node : '',
            status: typeof resource.status === 'string' ? resource.status : '',
            cpu: numberOrNull(resource.cpu),
            maxcpu: numberOrNull(resource.maxcpu),
            mem: numberOrNull(resource.mem),
            maxmem: numberOrNull(resource.maxmem),
            disk: numberOrNull(resource.disk),
            maxdisk: numberOrNull(resource.maxdisk),
            uptime: numberOrNull(resource.uptime),
            template: resource.template === 1 || resource.template === true,
          }))
        : [],
      storage: Array.isArray(resources)
        ? resources
          .filter((resource) => resource && resource.type === 'storage')
          .slice(0, 500)
          .map((resource) => ({
            storage: typeof resource.storage === 'string' ? resource.storage : String(resource.id ?? ''),
            node: typeof resource.node === 'string' ? resource.node : '',
            status: typeof resource.status === 'string' ? resource.status : '',
            disk: numberOrNull(resource.disk),
            maxdisk: numberOrNull(resource.maxdisk),
            plugintype: typeof resource.plugintype === 'string' ? resource.plugintype : '',
            shared: Boolean(resource.shared),
          }))
        : [],
      errors,
      fetchedAt: Date.now(),
    }
    this.#summaryCache = { key, at: Date.now(), value }
    return value
  }

  async getAudit(options = {}) {
    await this.ready
    const limit = Math.min(Math.max(1, Number(options.limit) || 200), 500)
    const sessionId = typeof options.sessionId === 'string' && options.sessionId !== '' ? options.sessionId : undefined
    const entries = this.#auditRing
      .filter((entry) => sessionId === undefined || entry.sessionId === sessionId)
      .slice(-limit)
      .reverse()
    return { entries }
  }

  async updateSettings(input) {
    await this.ready
    return this.#exclusive(async () => {
      const next = this.#state.settings
      for (const [key, min, max] of [
        ['maxGrantMinutes', 1, 1440],
        ['approvalTimeoutSeconds', 30, 1800],
        ['verifyIntervalSeconds', 10, 600],
      ]) {
        if (input[key] === undefined) continue
        const value = Number(input[key])
        if (!Number.isInteger(value) || value < min || value > max) {
          throw new PveAccessError(`${key} must be an integer between ${min} and ${max}.`, { code: 'invalid-settings' })
        }
        next[key] = value
      }
      await this.#persistState()
      await this.#audit({ event: 'policy.updated', settings: { ...next }, actor: 'user' })
      return { settings: { ...next } }
    })
  }

  async issueManualGrant(input) {
    await this.ready
    return this.#exclusive(async () => {
      const grant = await this.#issueGrantLocked({
        sessionId: requireSessionId(input.sessionId),
        vmids: input.vmids,
        level: input.level,
        minutes: input.minutes,
        reason: input.reason ?? 'Granted by the user',
        requestId: null,
        actor: 'user',
      })
      return { grant: publicGrant(grant) }
    })
  }

  async createPendingRequest(input) {
    await this.ready
    return this.#exclusive(async () => {
      const sessionId = requireSessionId(input.sessionId)
      const sessionPending = [...this.#pending.values()].filter((pending) =>
        pending.sessionId === sessionId && (pending.state === 'pending' || pending.state === 'deciding')).length
      if (sessionPending >= 5) {
        throw new PveAccessError(
          'This conversation already has 5 pending PVE access requests. Wait for the user to answer them before requesting more.',
          { code: 'too-many-requests' },
        )
      }
      const settings = this.#state.settings
      const vmids = normalizeVmids(input.vmids)
      const level = Object.prototype.hasOwnProperty.call(LEVELS, input.level) ? input.level : undefined
      if (level === undefined) {
        throw new PveAccessError(`Unknown access level: ${JSON.stringify(input.level)}`, { code: 'invalid-level' })
      }
      const minutes = input.minutes === undefined || input.minutes === null
        ? Math.min(30, settings.maxGrantMinutes)
        : Number(input.minutes)
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > settings.maxGrantMinutes) {
        throw new PveAccessError(
          `The requested duration must be an integer between 1 and ${settings.maxGrantMinutes} minutes.`,
          { code: 'invalid-minutes' },
        )
      }
      const reason = normalizeReason(input.reason)
      const profile = await this.#requireConnectionProfile()
      const now = Date.now()
      const native = input.native === true
      const requestedId = typeof input.requestId === 'string' && input.requestId !== ''
        ? input.requestId
        : undefined
      const id = requestedId ?? randomBytes(12).toString('hex')
      if (this.#pending.has(id)) {
        throw new PveAccessError('A PVE access request with this id is already pending.', {
          code: 'duplicate-request',
        })
      }
      const expiresAt = now + settings.approvalTimeoutSeconds * 1000
      let resolveDecision
      const decision = new Promise((resolve) => { resolveDecision = resolve })
      const pending = {
        id,
        sessionId,
        host: profile.host,
        port: profile.port,
        tokenUser: profile.tokenUser,
        vmids,
        level,
        minutes,
        reason,
        createdAt: now,
        expiresAt,
        native,
        state: 'pending',
        resolve: resolveDecision,
        timer: null,
      }
      if (!native) {
        pending.timer = setTimeout(() => {
          void this.#expirePending(id)
        }, settings.approvalTimeoutSeconds * 1000)
        if (typeof pending.timer.unref === 'function') pending.timer.unref()
      }
      this.#pending.set(id, pending)
      await this.#audit({
        event: 'request.created',
        sessionId,
        requestId: id,
        vmids,
        level,
        minutes,
        reason,
        actor: typeof input.actor === 'string' ? input.actor : 'agent',
        native,
      })
      return { request: publicPending(pending), decision }
    })
  }

  #settlePending(pending, result) {
    if (pending.timer !== null) {
      clearTimeout(pending.timer)
      pending.timer = null
    }
    this.#pending.delete(pending.id)
    pending.resolve(result)
  }

  async #cancelAllPendingLocked(message) {
    for (const pending of [...this.#pending.values()]) {
      if (pending.timer !== null) {
        clearTimeout(pending.timer)
        pending.timer = null
      }
      pending.state = 'cancelled'
      this.#pending.delete(pending.id)
      pending.resolve({ approved: false, outcome: 'cancelled', message })
      await this.#audit({
        event: 'request.cancelled',
        sessionId: pending.sessionId,
        requestId: pending.id,
        vmids: pending.vmids,
        level: pending.level,
        actor: 'user',
        outcome: 'connection-removed',
      })
    }
  }

  async #expirePending(id) {
    const pending = this.#pending.get(id)
    if (pending === undefined || pending.state !== 'pending') return
    pending.state = 'expired'
    this.#settlePending(pending, {
      approved: false,
      outcome: 'expired',
      message: 'The user did not answer before the access request expired.',
    })
    await this.#audit({
      event: 'request.expired',
      sessionId: pending.sessionId,
      requestId: pending.id,
      vmids: pending.vmids,
      level: pending.level,
      actor: 'system',
    })
  }

  async approveRequest(requestId, options = {}) {
    await this.ready
    const id = String(requestId ?? '')
    const pending = this.#pending.get(id)
    if (pending === undefined) {
      throw new PveAccessError('The access request is no longer pending.', { code: 'request-not-found' })
    }
    if (typeof options.sessionId === 'string' && options.sessionId !== pending.sessionId) {
      throw new PveAccessError('The access request belongs to a different conversation.', { code: 'request-cross-session' })
    }
    if (pending.state !== 'pending') {
      throw new PveAccessError('The access request is already being processed.', { code: 'request-busy' })
    }
    pending.state = 'deciding'
    if (pending.timer !== null) {
      clearTimeout(pending.timer)
      pending.timer = null
    }
    await this.#audit({
      event: 'request.approved',
      sessionId: pending.sessionId,
      requestId: id,
      vmids: pending.vmids,
      level: pending.level,
      minutes: pending.minutes,
      actor: 'user',
    })
    try {
      const grant = await this.#exclusive(async () => {
        const current = await this.#requireConnectionProfile()
        if (current.host !== pending.host || current.port !== pending.port || current.tokenUser !== pending.tokenUser) {
          throw new PveAccessError(
            'The PVE connection changed after this request was created. The request was not granted; ask again with the current connection.',
            { code: 'connection-changed' },
          )
        }
        return this.#issueGrantLocked({
          sessionId: pending.sessionId,
          vmids: pending.vmids,
          level: pending.level,
          minutes: pending.minutes,
          reason: pending.reason,
          requestId: id,
          actor: 'user',
        })
      })
      this.#pending.delete(id)
      pending.resolve({ approved: true, grant: publicGrant(grant) })
      return { approved: true, grant: publicGrant(grant) }
    } catch (error) {
      this.#pending.delete(id)
      pending.resolve({
        approved: false,
        outcome: 'error',
        message: String(error.message ?? error),
      })
      await this.#audit({
        event: 'request.failed',
        severity: 'warn',
        sessionId: pending.sessionId,
        requestId: id,
        vmids: pending.vmids,
        level: pending.level,
        error: String(error.message ?? error).slice(0, 500),
        actor: 'user',
      })
      throw error
    }
  }

  async denyRequest(requestId, options = {}) {
    await this.ready
    const id = String(requestId ?? '')
    const pending = this.#pending.get(id)
    if (pending === undefined) {
      throw new PveAccessError('The access request is no longer pending.', { code: 'request-not-found' })
    }
    if (typeof options.sessionId === 'string' && options.sessionId !== pending.sessionId) {
      throw new PveAccessError('The access request belongs to a different conversation.', { code: 'request-cross-session' })
    }
    if (pending.state !== 'pending') {
      throw new PveAccessError('The access request is already being processed.', { code: 'request-busy' })
    }
    pending.state = 'denied'
    this.#settlePending(pending, {
      approved: false,
      outcome: 'denied',
      message: 'The user denied this PVE access request.',
    })
    await this.#audit({
      event: 'request.denied',
      sessionId: pending.sessionId,
      requestId: pending.id,
      vmids: pending.vmids,
      level: pending.level,
      actor: 'user',
    })
    return { approved: false, outcome: 'denied' }
  }

  cancelRequest(requestId, outcome = 'cancelled', message = 'The agent stopped waiting for this PVE access request.') {
    const pending = this.#pending.get(String(requestId ?? ''))
    if (pending === undefined || pending.state !== 'pending') return
    pending.state = outcome
    this.#settlePending(pending, {
      approved: false,
      outcome,
      message,
    })
    void this.#audit({
      event: 'request.cancelled',
      sessionId: pending.sessionId,
      requestId: pending.id,
      vmids: pending.vmids,
      level: pending.level,
      actor: 'system',
      outcome,
    })
  }

  async getSessionStatus(sessionId) {
    await this.ready
    const sid = requireSessionId(sessionId)
    const now = Date.now()
    const connection = await this.getConnectionInfo()
    return {
      connection: {
        configured: connection.configured === true,
        host: typeof connection.host === 'string' ? connection.host : null,
      },
      settings: { maxGrantMinutes: this.#state.settings.maxGrantMinutes },
      grants: this.#state.grants
        .filter((grant) => grant.sessionId === sid && (grant.status === 'active' || grant.status === 'revoking'))
        .sort((left, right) => right.createdAt - left.createdAt)
        .slice(0, 50)
        .map(publicGrant),
      pending: [...this.#pending.values()]
        .filter((item) => item.sessionId === sid)
        .map(publicPending),
      now,
    }
  }

  async getGrantEnv(options) {
    await this.ready
    const sessionId = requireSessionId(options.sessionId)
    return this.#exclusive(async () => {
      const now = Date.now()
      let candidates
      if (typeof options.grantId === 'string' && options.grantId !== '') {
        const grant = this.#state.grants.find((item) => item.id === options.grantId)
        if (grant === undefined) {
          throw new PveAccessError('The requested PVE grant does not exist.', { code: 'grant-not-found' })
        }
        if (grant.sessionId !== sessionId) {
          await this.#audit({
            event: 'access.cross-session',
            severity: 'critical',
            sessionId,
            grantId: grant.id,
            actor: 'agent',
            message: 'An attempt was made to read a PVE grant belonging to a different conversation.',
          })
          throw new PveAccessError('That PVE grant belongs to a different conversation.', { code: 'grant-cross-session' })
        }
        if (grant.status !== 'active') {
          throw new PveAccessError(`The PVE grant is not active (status: ${grant.status}).`, { code: 'grant-not-active' })
        }
        candidates = [grant]
      } else {
        candidates = this.#state.grants.filter((grant) => grant.sessionId === sessionId)
      }
      if (candidates.length === 0) {
        throw new PveAccessError(
          'No PVE access grant exists for this conversation. Call pve_access_request, or ask the user to grant access in the PVE access panel.',
          { code: 'no-grant' },
        )
      }
      const profile = await this.#requireConnectionProfile()
      const results = []
      for (const grant of candidates) {
        if (grant.status !== 'active') continue
        if (grant.expiresAt <= now) {
          await this.#revokeGrantLocked(grant, { reason: 'expired', actor: 'system', profile })
          continue
        }
        if (now - (grant.verifiedAt || 0) > VERIFY_CACHE_MS) {
          const outcome = await this.#verifyGrantLocked(profile, grant)
          if (!outcome.ok) {
            if (outcome.transient) {
              throw new PveAccessError(
                `The PVE grant could not be verified because the PVE API is unavailable: ${outcome.error}`,
                { code: 'verification-unavailable' },
              )
            }
            continue
          }
        }
        const record = await this.credentials.readRecord(grantKey(grant.id))
        if (record?.kind !== 'api-key' || typeof record.key !== 'string' || record.key === '') {
          await this.#revokeGrantLocked(grant, { reason: 'security-violation', actor: 'system', profile })
          continue
        }
        results.push({ grant: publicGrant(grant), env: buildGrantEnv(grant, record.key) })
        await this.#audit({
          event: 'grant.env',
          sessionId,
          grantId: grant.id,
          vmids: grant.vmids,
          level: grant.level,
          actor: 'agent',
        })
      }
      if (results.length === 0) {
        throw new PveAccessError(
          'No active PVE grant is available for this conversation. Request access again.',
          { code: 'no-active-grant' },
        )
      }
      return { grants: results }
    })
  }

  async revokeGrant(grantId, options = {}) {
    await this.ready
    return this.#exclusive(async () => {
      const grant = this.#state.grants.find((item) => item.id === String(grantId ?? ''))
      if (grant === undefined) {
        throw new PveAccessError('The PVE grant does not exist.', { code: 'grant-not-found' })
      }
      if (typeof options.sessionId === 'string' && grant.sessionId !== options.sessionId) {
        await this.#audit({
          event: 'access.cross-session',
          severity: 'critical',
          sessionId: options.sessionId,
          grantId: grant.id,
          actor: 'agent',
          message: 'An attempt was made to revoke a PVE grant belonging to a different conversation.',
        })
        throw new PveAccessError('That PVE grant belongs to a different conversation.', { code: 'grant-cross-session' })
      }
      await this.#revokeGrantLocked(grant, {
        reason: typeof options.reason === 'string' ? options.reason : 'user',
        actor: typeof options.actor === 'string' ? options.actor : 'user',
      })
      return { grant: publicGrant(grant) }
    })
  }

  async revokeAllGrants(options = {}) {
    await this.ready
    return this.#exclusive(async () => {
      const profile = options.profile ?? await this.#tryReadConnectionProfile()
      const targets = this.#state.grants.filter((grant) => grant.status === 'active' || grant.status === 'revoking')
      for (const grant of targets) {
        await this.#revokeGrantLocked(grant, {
          reason: typeof options.reason === 'string' ? options.reason : 'user',
          actor: typeof options.actor === 'string' ? options.actor : 'user',
          profile,
        })
      }
      const pending = targets.filter((grant) => grant.status === 'revoking').length
      await this.#audit({
        event: 'grants.revoked-all',
        count: targets.length,
        pending,
        actor: typeof options.actor === 'string' ? options.actor : 'user',
      })
      return {
        count: targets.length,
        pending,
        grants: targets.map(publicGrant),
      }
    })
  }

  async verifyNow(options = {}) {
    await this.ready
    return this.#exclusive(async () => {
      const profile = await this.#requireConnectionProfile()
      const targets = typeof options.grantId === 'string' && options.grantId !== ''
        ? this.#state.grants.filter((grant) => grant.id === options.grantId)
        : this.#state.grants.filter((grant) => grant.status === 'active')
      if (targets.length === 0) return { results: [] }
      const results = []
      for (const grant of targets) {
        if (grant.status !== 'active') {
          results.push({ grantId: grant.id, ok: false, skipped: true, status: grant.status })
          continue
        }
        const outcome = await this.#verifyGrantLocked(profile, grant)
        results.push({
          grantId: grant.id,
          ok: outcome.ok === true,
          transient: outcome.transient === true,
          violations: Array.isArray(outcome.violations) ? outcome.violations.map((item) => item.code) : [],
          error: outcome.error,
        })
      }
      await this.#audit({
        event: 'security.verified',
        actor: 'user',
        checked: results.length,
        failed: results.filter((item) => !item.ok).length,
      })
      return { results }
    })
  }
}
