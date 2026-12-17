/**
 * Host half of the PVE access broker.
 *
 * The browser half lives in `client.js`; the PVE credential and grant logic
 * lives in `lib/service.js`. This file only composes the Host contribution:
 * agent tools, exact authenticated browser routes, cleanup and the background
 * verifier. The administrator credential is never registered as a tool or
 * returned by a route; conversations receive only their own scoped, temporary PVE user credentials.
 */
import { PveAccessError } from './lib/api.js'
import { LEVELS, PveAccessService } from './lib/service.js'
import { armAgentScopedSkill, registerBundledSkill } from './lib/skill.js'

export { LEVELS, PveAccessError, PveAccessService }
export const name = 'dsh-pve-access'
export const inject = ['tools', 'credentials', 'approval']

const ACTION_LIMIT_BYTES = 64 * 1024

const REQUEST_GUIDANCE = [
  'PVE access is brokered per conversation. When a task needs Proxmox VE, call `pve_access_request` with only the VM IDs and the minimum level the task requires.',
  'The request uses the native DSH approval prompt (Allow once / Reject). It interrupts the current turn and DSH can deliver it through its notification channels. An unanswered prompt stays pending until the user answers or stops the turn.',
  'The PVE button in the composer toolbar opens the floating PVE status and access panel; use it for manual grants, PVE status, active grants and connection settings.',
  'After approval, use the returned `PVE_HOST`, `PVE_USER`, `PVE_PASSWORD` and `PVE_VERIFY` environment variables with the proxmox-vm-ops scripts. They identify a temporary PVE user scoped to the approved VMs and expiry. Never reuse credentials from another conversation, print them, or write them to a file.',
  'At `manage` level the temporary PVE user includes `VM.Console`, so `pve_console.py` can use termproxy/VNC for console work. `read` and `operate` levels are REST-only. Node-level management is not included.',
  'Use `pve_access_status` to see the active grants of this conversation, `pve_access_env` to retrieve their credentials again, and `pve_access_release` to revoke one when finished.',
].join('\n')

const LEVEL_TITLE = {
  zh: { read: '只读', operate: '操作', manage: '管理' },
  en: { read: 'read', operate: 'operate', manage: 'manage' },
}

function buildApprovalDisplayReason(request) {
  const vmids = request.vmids.join(', ')
  const host = request.host || 'PVE'
  const reason = request.reason.length > 160 ? `${request.reason.slice(0, 157)}…` : request.reason
  return {
    zh: `允许此对话获取 PVE 临时访问凭据：${host} / 虚拟机/容器 ${vmids}（${LEVEL_TITLE.zh[request.level] ?? request.level}，${request.minutes} 分钟）？原因：${reason}`,
    en: `Issue temporary PVE access credentials to this conversation for guest(s) ${vmids} on ${host} (${LEVEL_TITLE.en[request.level] ?? request.level}, ${request.minutes} min)? Reason: ${reason}`,
  }
}

function json(status, value) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  })
}

function success(value) {
  return json(200, { ok: true, ...value })
}

function failure(error, status = 200) {
  return json(status, {
    ok: false,
    error: String(error?.message ?? error).slice(0, 1000),
    code: typeof error?.code === 'string' ? error.code : undefined,
  })
}

function routeError(message, status = 400) {
  return json(status, { ok: false, error: message, code: 'bad-request' })
}

async function readJsonBody(request) {
  const contentType = String(request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase()
  if (contentType !== 'application/json') {
    return { response: routeError('content-type must be application/json', 415), body: undefined }
  }
  let text
  try {
    text = await request.text()
  } catch {
    return { response: routeError('request body could not be read', 400), body: undefined }
  }
  if (Buffer.byteLength(text) > ACTION_LIMIT_BYTES) {
    return { response: routeError('request body is too large', 413), body: undefined }
  }
  let body
  try {
    body = JSON.parse(text)
  } catch {
    return { response: routeError('request body must be JSON', 400), body: undefined }
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { response: routeError('request body must be a JSON object', 400), body: undefined }
  }
  return { response: undefined, body }
}

async function runAction(service, body) {
  const action = typeof body.action === 'string' ? body.action : ''
  switch (action) {
    case 'save-connection':
      return success(await service.saveConnection(body))
    case 'test-connection':
      return success(await service.testConnection(body))
    case 'remove-connection':
      return success(await service.removeConnection())
    case 'grant':
      return success(await service.issueManualGrant({
        sessionId: body.sessionId,
        vmids: body.vmids,
        level: body.level,
        minutes: body.minutes,
        reason: body.reason,
      }))
    case 'approve':
      return success(await service.approveRequest(body.requestId, { sessionId: body.sessionId }))
    case 'deny':
      return success(await service.denyRequest(body.requestId, { sessionId: body.sessionId }))
    case 'revoke':
      return success(await service.revokeGrant(body.grantId, {
        reason: 'user',
        actor: 'user',
        sessionId: body.sessionId,
      }))
    case 'revoke-all':
      return success(await service.revokeAllGrants({ reason: 'user', actor: 'user' }))
    case 'update-settings':
      return success(await service.updateSettings({
        maxGrantMinutes: body.maxGrantMinutes,
        approvalTimeoutSeconds: body.approvalTimeoutSeconds,
        verifyIntervalSeconds: body.verifyIntervalSeconds,
      }))
    case 'verify':
      return success(await service.verifyNow({ grantId: body.grantId }))
    default:
      throw new PveAccessError(`Unknown action: ${JSON.stringify(action)}`, { code: 'unknown-action' })
  }
}

function makeRoutes(service) {
  return [
    {
      path: '/api/pve-access/state',
      methods: ['GET'],
      requestBody: 'buffered',
      async fetch(request) {
        try {
          const url = new URL(request.url)
          const sessionId = url.searchParams.get('sessionId') ?? undefined
          const all = url.searchParams.get('all') === '1'
          return success(await service.getState({ sessionId, all }))
        } catch (error) {
          return failure(error)
        }
      },
    },
    {
      path: '/api/pve-access/inventory',
      methods: ['GET'],
      requestBody: 'buffered',
      async fetch() {
        try {
          return success(await service.getInventory())
        } catch (error) {
          return failure(error)
        }
      },
    },
    {
      path: '/api/pve-access/audit',
      methods: ['GET'],
      requestBody: 'buffered',
      async fetch(request) {
        try {
          const url = new URL(request.url)
          const sessionId = url.searchParams.get('sessionId') ?? undefined
          const limit = Number(url.searchParams.get('limit') ?? 200)
          return success(await service.getAudit({ sessionId, limit }))
        } catch (error) {
          return failure(error)
        }
      },
    },
    {
      path: '/api/pve-access/action',
      methods: ['POST'],
      requestBody: 'buffered',
      async fetch(request) {
        const { response, body } = await readJsonBody(request)
        if (response !== undefined) return response
        try {
          return await runAction(service, body)
        } catch (error) {
          return failure(error)
        }
      },
    },
  ]
}

function sessionIdOf(exec) {
  const sessionId = exec?.agent?.id
  if (typeof sessionId !== 'string' || sessionId === '') {
    throw new Error('PVE access tools require a conversation.')
  }
  return sessionId
}

function exportLines(env) {
  return [
    `export PVE_HOST='${env.PVE_HOST}'`,
    `export PVE_USER='${env.PVE_USER}'`,
    `export PVE_PASSWORD='${env.PVE_PASSWORD}'`,
    `export PVE_VERIFY='${env.PVE_VERIFY}'`,
  ].join('\n')
}

function renderRequestResult(value) {
  if (value?.approved !== true) {
    const outcome = typeof value?.outcome === 'string' ? value.outcome : 'not-approved'
    const message = typeof value?.message === 'string' ? value.message : 'The request was not approved.'
    return [{ type: 'text', text: `PVE access was not granted (${outcome}): ${message}` }]
  }
  const grant = value.grant ?? {}
  const env = value.env ?? {}
  const expires = Number(grant.expiresAt)
  const until = Number.isFinite(expires) ? new Date(expires).toISOString() : 'an unknown time'
  return [{
    type: 'text',
    text: [
      `PVE access granted for VM(s) ${Array.isArray(grant.vmids) ? grant.vmids.join(', ') : '?'} at level ${grant.level ?? '?'} until ${until}.`,
      `Grant id: ${grant.id ?? '?'}`,
      'Temporary credentials for this task (do not write them to files):',
      exportLines(env),
      'Use the REST API commands of proxmox-vm-ops, and pve_console.py for console access at manage level.',
    ].join('\n'),
  }]
}

function renderStatus(value) {
  const lines = []
  const connection = value?.connection ?? {}
  lines.push(connection.configured ? `PVE connection: ${connection.host}` : 'PVE connection: not configured')
  if (typeof value?.settings?.maxGrantMinutes === 'number') {
    lines.push(`Maximum grant duration: ${value.settings.maxGrantMinutes} minutes`)
  }
  const pending = Array.isArray(value?.pending) ? value.pending : []
  if (pending.length === 0) {
    lines.push('Pending requests: none')
  } else {
    lines.push(`Pending requests (${pending.length}):`)
    for (const item of pending) {
      lines.push(`- ${item.id}: VM(s) ${item.vmids.join(', ')} (${item.level}, ${item.minutes} min) until ${new Date(item.expiresAt).toISOString()}`)
    }
  }
  const grants = Array.isArray(value?.grants) ? value.grants : []
  if (grants.length === 0) {
    lines.push('Grants for this conversation: none')
  } else {
    lines.push(`Grants for this conversation (${grants.length}):`)
    for (const grant of grants) {
      lines.push(`- ${grant.id}: VM(s) ${grant.vmids.join(', ')} (${grant.level}, ${grant.status}) until ${new Date(grant.expiresAt).toISOString()}${grant.userId ? `, user ${grant.userId}` : ''}`)
    }
  }
  return [{ type: 'text', text: lines.join('\n') }]
}

function renderEnv(value) {
  const grants = Array.isArray(value?.grants) ? value.grants : []
  const blocks = []
  for (const item of grants) {
    const grant = item.grant ?? {}
    const env = item.env ?? {}
    blocks.push([
      `Grant ${grant.id ?? '?'} — VM(s) ${Array.isArray(grant.vmids) ? grant.vmids.join(', ') : '?'} (${grant.level ?? '?'}) until ${Number.isFinite(Number(grant.expiresAt)) ? new Date(Number(grant.expiresAt)).toISOString() : '?'}`,
      exportLines(env),
    ].join('\n'))
  }
  return [{ type: 'text', text: blocks.join('\n\n') }]
}

export function makeTools(service, approval) {
  const requestTool = {
    name: 'pve_access_request',
    description: 'Ask the user to approve temporary, VM-scoped Proxmox VE access for this conversation through the native DSH approval prompt. The prompt interrupts the current turn and can be answered from the conversation or through DSH notifications. On approval returns a short-lived temporary PVE user, its password and environment variables. The manage level includes console access through the proxmox-vm-ops scripts.',
    parameters: {
      type: 'object',
      properties: {
        vmids: {
          type: 'array',
          items: { type: 'integer', minimum: 1 },
          minItems: 1,
          maxItems: 20,
          description: 'Proxmox guest IDs (LXC containers or QEMU VMs) needed for the task. Request only the guests the task actually needs.',
        },
        level: {
          type: 'string',
          enum: ['read', 'operate', 'manage'],
          description: 'read: view VM status and configuration. operate: read plus power state and snapshots. manage: all VM-level operations including configuration, cloning and backup.',
        },
        reason: {
          type: 'string',
          minLength: 1,
          maxLength: 500,
          description: 'Why this conversation needs the access. The user sees this when deciding.',
        },
        minutes: {
          type: 'integer',
          minimum: 1,
          maximum: 1440,
          description: 'Requested lifetime in minutes. Defaults to 30. The administrator-configured maximum applies.',
        },
      },
      required: ['vmids', 'level', 'reason'],
      additionalProperties: false,
    },
    timeoutMs: 86_400_000,
    output: {
      schema: {
        type: 'object',
        properties: {
          approved: { type: 'boolean' },
          outcome: { type: 'string' },
          message: { type: 'string' },
          grant: { type: 'object' },
          env: { type: 'object' },
        },
        required: ['approved'],
      },
      render(_args, value) {
        return renderRequestResult(value)
      },
    },
    guidance: {
      section: 'pve-access',
      order: 'TOOLS_SDK',
      text: REQUEST_GUIDANCE,
    },
    async execute(args, exec) {
      const sessionId = sessionIdOf(exec)
      if (args === null || typeof args !== 'object') {
        throw new Error('pve_access_request expects an object argument.')
      }
      if (!exec.agent) {
        throw new Error('pve_access_request requires a live agent and an open turn.')
      }
      if (!approval || typeof approval.request !== 'function') {
        throw new Error('The native DSH approval service is unavailable; PVE access cannot be requested.')
      }
      const { request, decision } = await service.createPendingRequest({
        sessionId,
        vmids: args.vmids,
        level: args.level,
        minutes: args.minutes,
        reason: args.reason,
        actor: 'agent',
        native: true,
        requestId: exec.callId,
      })
      const approvalReason = `PVE access requested for guest(s) ${request.vmids.join(', ')} `
        + `(${request.level}, ${request.minutes} min) on ${request.host}: ${request.reason}`
      const controller = new AbortController()
      const forwardAbort = () => controller.abort(exec.signal.reason)
      if (exec.signal.aborted) controller.abort(exec.signal.reason)
      else exec.signal.addEventListener('abort', forwardAbort, { once: true })
      let outcome
      try {
        const approvalPromise = approval.request({
          agent: exec.agent,
          toolName: 'pve_access_request',
          callId: exec.callId,
          reason: approvalReason,
          displayReason: buildApprovalDisplayReason(request),
          signal: controller.signal,
        })
        const first = await Promise.race([
          approvalPromise.then((value) => ({ source: 'approval', value })),
          decision.then((value) => ({ source: 'pending', value })),
        ])
        if (first.source === 'pending') {
          controller.abort(new Error('The PVE access request was settled by the broker.'))
          try {
            await approvalPromise
          } catch {
            // The prompt was dismissed after the pending record settled.
          }
          if (first.value.approved === true && first.value.grant) {
            try {
              const credentials = await service.getGrantEnv({ sessionId, grantId: first.value.grant.id })
              const firstGrant = credentials.grants[0]
              return {
                approved: true,
                grant: firstGrant.grant,
                env: firstGrant.env,
                message: 'Access granted.',
              }
            } catch (error) {
              return { approved: false, outcome: 'error', message: String(error.message ?? error) }
            }
          }
          return {
            approved: false,
            outcome: first.value.outcome ?? 'cancelled',
            message: first.value.message ?? 'The request was not approved.',
          }
        }
        outcome = first.value
      } catch (error) {
        service.cancelRequest(
          request.id,
          'cancelled',
          'The PVE access request could not be presented through the DSH approval prompt.',
        )
        throw error
      } finally {
        exec.signal.removeEventListener('abort', forwardAbort)
      }
      if (outcome === 'rejected') {
        try {
          await service.denyRequest(request.id, { sessionId })
        } catch {
          // The pending record may have been cancelled by a disconnect or stop.
          // The native approval decision is still the user's rejection.
        }
        return {
          approved: false,
          outcome: 'denied',
          message: 'The user denied this PVE access request.',
        }
      }
      if (outcome !== 'allowed-once') {
        const cancelled = outcome === 'cancelled'
        const message = cancelled
          ? 'The PVE access request was cancelled or the turn was interrupted.'
          : 'No DSH approval UI is available, so PVE access was not granted.'
        service.cancelRequest(request.id, cancelled ? 'cancelled' : 'unavailable', message)
        return {
          approved: false,
          outcome: cancelled ? 'cancelled' : 'unavailable',
          message,
        }
      }
      try {
        const granted = await service.approveRequest(request.id, { sessionId })
        const credentials = await service.getGrantEnv({ sessionId, grantId: granted.grant.id })
        const first = credentials.grants[0]
        return {
          approved: true,
          grant: first.grant,
          env: first.env,
          message: 'Access granted.',
        }
      } catch (error) {
        return {
          approved: false,
          outcome: 'error',
          message: String(error.message ?? error),
        }
      }
    },
  }

  const statusTool = {
    name: 'pve_access_status',
    description: "Show this conversation's Proxmox VE access grants and pending requests. Does not expose credentials.",
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    output: {
      schema: { type: 'object' },
      render(_args, value) {
        return renderStatus(value)
      },
    },
    isConcurrencySafe() {
      return true
    },
    async execute(_args, exec) {
      return service.getSessionStatus(sessionIdOf(exec))
    },
  }

  const envTool = {
    name: 'pve_access_env',
    description: 'Return the PVE environment variables for this conversation\'s active grants, verifying their current PVE permissions first. Use when the credentials are needed again after approval. The temporary user passwords are short-lived and scoped to this conversation.',
    parameters: {
      type: 'object',
      properties: {
        grantId: {
          type: 'string',
          description: 'Optional grant id. Omit to retrieve every active grant of this conversation.',
        },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          grants: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                grant: { type: 'object' },
                env: { type: 'object' },
              },
            },
          },
        },
      },
      render(_args, value) {
        return renderEnv(value)
      },
    },
    isConcurrencySafe() {
      return false
    },
    async execute(args, exec) {
      const sessionId = sessionIdOf(exec)
      if (args?.grantId !== undefined && typeof args.grantId !== 'string') {
        throw new Error('grantId must be a string.')
      }
      return service.getGrantEnv({ sessionId, grantId: args?.grantId })
    },
  }

  const releaseTool = {
    name: 'pve_access_release',
    description: "Revoke one of this conversation's PVE access grants when the task no longer needs it. Removes the local password immediately and deletes the temporary PVE user and its ACLs; if PVE is unreachable, removal is retried by the plugin.",
    parameters: {
      type: 'object',
      properties: {
        grantId: {
          type: 'string',
          description: 'The grant id reported by pve_access_status or pve_access_request.',
        },
      },
      required: ['grantId'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          grant: { type: 'object' },
        },
      },
      render(_args, value) {
        const grant = value?.grant ?? {}
        if (grant.status === 'revoking') {
          return [{ type: 'text', text: `Grant ${grant.id ?? '?'} is being revoked. Its local credentials are gone; PVE user cleanup is pending and will be retried.` }]
        }
        return [{ type: 'text', text: `Grant ${grant.id ?? '?'} is ${grant.status ?? 'revoked'} for VM(s) ${Array.isArray(grant.vmids) ? grant.vmids.join(', ') : '?'}.` }]
      },
    },
    isConcurrencySafe() {
      return false
    },
    async execute(args, exec) {
      const sessionId = sessionIdOf(exec)
      if (typeof args?.grantId !== 'string' || args.grantId === '') {
        throw new Error('grantId is required.')
      }
      return service.revokeGrant(args.grantId, { sessionId, reason: 'agent', actor: 'agent' })
    },
  }

  return [requestTool, statusTool, envTool, releaseTool]
}

/**
 * Attach the broker to a Host composition.
 * @param {import('@deepseek-ai/cordis').Context} ctx
 */
export function apply(ctx) {
  const service = new PveAccessService({
    credentials: ctx.credentials,
    logger: ctx.logger ?? console,
  })
  ctx.effect(() => {
    service.start()
    return () => service.dispose()
  })
  for (const tool of makeTools(service, ctx.approval)) {
    ctx.effect(() => ctx.tools.register(tool))
  }
  // Ship the matching proxmox-vm-ops skill with the plugin so a fresh install
  // can use the issued temporary user credentials without a manual skill copy.
  ctx.inject(['skills'], (scoped) => {
    scoped.effect(() => registerBundledSkill(scoped, ctx.logger ?? console))
  })
  ctx.effect(() => armAgentScopedSkill(ctx, ctx.logger ?? console))
  ctx.inject(['connection'], (scoped) => {
    scoped.effect(() => {
      const disposers = makeRoutes(service).map((route) => scoped.connection.fetch.register(route))
      return () => {
        for (const dispose of disposers) {
          try {
            void dispose()
          } catch {
            // Unloading after the carrier is gone is fine.
          }
        }
      }
    })
  })
}
