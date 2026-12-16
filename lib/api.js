/**
 * Minimal Proxmox VE API transport used by the access broker.
 *
 * PVE accepts form-encoded write requests. Ticket authentication uses a
 * `PVEAuthCookie` plus `CSRFPreventionToken`; API tokens use the
 * `Authorization: PVEAPIToken=<userid>!<tokenid>=<secret>` header and need no
 * CSRF token. TLS verification is opt-in because PVE ships a self-signed
 * certificate by default.
 */
import { request as httpsRequest } from 'node:https'
import { createHash } from 'node:crypto'

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024
const REQUEST_TIMEOUT_MS = 25_000

/** An error raised by the plugin, with a stable code for callers and audits. */
export class PveAccessError extends Error {
  constructor(message, options = {}) {
    super(message)
    this.name = 'PveAccessError'
    this.code = options.code
    this.status = options.status
    if (options.cause !== undefined) this.cause = options.cause
  }
}

/** Append one value to URLSearchParams the way the PVE API expects it. */
function appendValue(params, key, value) {
  if (value === undefined || value === null) return
  if (Array.isArray(value)) {
    params.append(key, value.join(','))
    return
  }
  if (typeof value === 'boolean') {
    params.append(key, value ? '1' : '0')
    return
  }
  params.append(key, String(value))
}

function encodeParams(values) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(values ?? {})) appendValue(params, key, value)
  return params
}

function describeBody(text) {
  const trimmed = text.trim().slice(0, 500)
  if (trimmed === '') return 'empty response'
  try {
    const parsed = JSON.parse(text)
    if (typeof parsed?.message === 'string' && parsed.message !== '') return parsed.message
    if (parsed && typeof parsed === 'object' && parsed.errors && typeof parsed.errors === 'object') {
      const entries = Object.entries(parsed.errors)
        .slice(0, 8)
        .map(([key, value]) => `${key}: ${String(value)}`)
      if (entries.length > 0) return entries.join('; ')
    }
  } catch {
    // Not JSON; use the bounded body below.
  }
  return trimmed
}

/**
 * One PVE API request. Resolves with the JSON `data` field of a 2xx response.
 * @param {{host: string, port: number, verifyTls: boolean}} profile
 * @param {string} path API path starting with `/`.
 * @param {{method?: string, query?: object, form?: object, headers?: object}} [options]
 * @returns {Promise<unknown>}
 */
export function pveRequest(profile, path, options = {}) {
  const method = (options.method ?? 'GET').toUpperCase()
  const query = options.query && Object.keys(options.query).length > 0
    ? `?${encodeParams(options.query).toString()}`
    : ''
  const body = options.form ? encodeParams(options.form).toString() : undefined
  const headers = {
    accept: 'application/json',
    ...(options.headers ?? {}),
  }
  if (body !== undefined) {
    headers['content-type'] = 'application/x-www-form-urlencoded'
    headers['content-length'] = String(Buffer.byteLength(body))
  }

  return new Promise((resolve, reject) => {
    let settled = false
    const fail = (error) => {
      if (settled) return
      settled = true
      reject(error)
    }
    const request = httpsRequest({
      hostname: profile.host,
      port: profile.port,
      path: `/api2/json${path}${query}`,
      method,
      headers,
      rejectUnauthorized: profile.verifyTls !== false,
      timeout: REQUEST_TIMEOUT_MS,
    }, (response) => {
      const chunks = []
      let size = 0
      response.on('data', (chunk) => {
        if (settled) return
        size += chunk.length
        if (size > MAX_RESPONSE_BYTES) {
          fail(new PveAccessError(`PVE API ${method} ${path} returned an oversized response.`, {
            code: 'pve-response-too-large',
            status: response.statusCode,
          }))
          request.destroy()
          return
        }
        chunks.push(chunk)
      })
      response.on('end', () => {
        if (settled) return
        const text = Buffer.concat(chunks).toString('utf8')
        let parsed
        try {
          parsed = JSON.parse(text)
        } catch {
          fail(new PveAccessError(
            `PVE API ${method} ${path} returned invalid JSON (HTTP ${response.statusCode}).`,
            { code: 'pve-invalid-json', status: response.statusCode },
          ))
          return
        }
        const status = response.statusCode ?? 0
        if (status < 200 || status >= 300) {
          fail(new PveAccessError(
            `PVE API ${method} ${path} failed (HTTP ${status}): ${describeBody(text)}`,
            { code: 'pve-api-error', status },
          ))
          return
        }
        settled = true
        resolve(parsed?.data ?? null)
      })
      response.on('error', (error) => fail(new PveAccessError(
        `PVE API ${method} ${path} response failed: ${error.message}`,
        { code: 'pve-response-error', cause: error },
      )))
    })
    request.on('timeout', () => request.destroy(new PveAccessError(
      'PVE API request timed out.',
      { code: 'pve-timeout' },
    )))
    request.on('error', (error) => {
      if (error instanceof PveAccessError) return fail(error)
      fail(new PveAccessError(
        `Cannot reach the PVE API at ${profile.host}:${profile.port}: ${error.code ?? error.message}`,
        { code: 'pve-unreachable', cause: error },
      ))
    })
    if (body !== undefined) request.write(body)
    request.end()
  })
}

/**
 * Validate and normalize the connection address. Passwords are never accepted
 * inside a URL.
 * @param {{host?: unknown, port?: unknown, verifyTls?: unknown}} input
 */
export function parsePveTarget(input) {
  let raw = typeof input.host === 'string' ? input.host.trim() : ''
  if (raw === '') {
    throw new PveAccessError('A PVE host or IP address is required.', { code: 'invalid-host' })
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`
  let url
  try {
    url = new URL(raw)
  } catch {
    throw new PveAccessError('The PVE address is not valid.', { code: 'invalid-host' })
  }
  if (url.protocol !== 'https:') {
    throw new PveAccessError('The PVE address must use HTTPS.', { code: 'invalid-host' })
  }
  if (url.username !== '' || url.password !== '') {
    throw new PveAccessError('Do not put credentials in the PVE address.', { code: 'invalid-host' })
  }
  if (url.pathname !== '' && url.pathname !== '/') {
    throw new PveAccessError('The PVE address must not include a path.', { code: 'invalid-host' })
  }
  if (url.search !== '' || url.hash !== '') {
    throw new PveAccessError('The PVE address must not include a query or fragment.', { code: 'invalid-host' })
  }
  const host = url.hostname.replace(/^\[|\]$/g, '')
  if (host === '') {
    throw new PveAccessError('The PVE address has no host name.', { code: 'invalid-host' })
  }
  const urlPort = url.port === '' ? undefined : Number(url.port)
  const inputPort = input.port === undefined || input.port === null || input.port === ''
    ? undefined
    : Number(input.port)
  const port = urlPort ?? inputPort ?? 8006
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new PveAccessError('The PVE port must be an integer between 1 and 65535.', { code: 'invalid-port' })
  }
  return { host, port, verifyTls: input.verifyTls !== false }
}

/** A stable in-memory cache key for one connection profile (never logged). */
export function connectionCacheKey(profile) {
  const password = createHash('sha256').update(String(profile.password ?? '')).digest('hex').slice(0, 24)
  return `${profile.host}:${profile.port}|${profile.user}|${password}|${profile.verifyTls ? 'v' : 'n'}|${profile.tokenUser}`
}

/** Validate a `name@realm` user id. */
export function normalizeUserId(value, label) {
  const text = String(value ?? '').trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._-]*$/.test(text)) {
    throw new PveAccessError(`${label} must be a Proxmox user id such as name@pve.`, { code: 'invalid-user' })
  }
  return text
}

/** The service account is always in the local PVE realm so the plugin can create it. */
export function normalizeServiceUserId(value, label) {
  const text = String(value ?? '').trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}@pve$/.test(text)) {
    throw new PveAccessError(
      `${label} must be a user id in the pve realm, for example dsh-access@pve.`,
      { code: 'invalid-service-user' },
    )
  }
  return text
}

/** Deduplicate and validate the requested guest ids. */
export function normalizeVmids(raw, options = {}) {
  const maxItems = options.maxItems ?? 20
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new PveAccessError('At least one VMID is required.', { code: 'invalid-vmids' })
  }
  const ids = []
  for (const item of raw) {
    const value = typeof item === 'string' && item.trim() !== '' ? Number(item) : item
    if (!Number.isInteger(value) || value < 1 || value > 999_999_999) {
      throw new PveAccessError(`Invalid VMID: ${JSON.stringify(item)}`, { code: 'invalid-vmids' })
    }
    if (!ids.includes(value)) ids.push(value)
  }
  if (ids.length > maxItems) {
    throw new PveAccessError(`At most ${maxItems} VMIDs may be requested at once.`, { code: 'invalid-vmids' })
  }
  return ids.sort((a, b) => a - b)
}

/** Validate a human reason; it is displayed to the user and audited. */
export function normalizeReason(value, fallback = '') {
  const text = (value === undefined || value === null ? fallback : String(value)).trim()
  if (text === '') {
    throw new PveAccessError('A reason is required.', { code: 'invalid-reason' })
  }
  if (text.length > 500) {
    throw new PveAccessError('The reason must be at most 500 characters.', { code: 'invalid-reason' })
  }
  return text
}

/** Parse PVE's comma-separated privilege lists. */
export function parsePrivileges(value) {
  return String(value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

/** The PVE endpoint URL expected by the proxmox-vm-ops scripts. */
export function formatPveHost(host, port) {
  const authority = host.includes(':') ? `[${host}]` : host
  return `https://${authority}:${port}`
}

/** Build the per-grant environment consumed by proxmox-vm-ops. */
export function buildGrantEnv(grant, secret) {
  const full = `${grant.tokenUser}!${grant.tokenId}`
  return {
    PVE_HOST: formatPveHost(grant.host, grant.port),
    PVE_USER: full,
    PVE_PASSWORD: secret,
    PVE_API_TOKEN: `${full}=${secret}`,
    PVE_VERIFY: grant.verifyTls ? '1' : '0',
  }
}
