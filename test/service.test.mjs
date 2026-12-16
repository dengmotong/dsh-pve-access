import test from 'node:test'
import assert from 'node:assert/strict'
import { promises as fs } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import https from 'node:https'
import { createMockPve } from './mock-pve.mjs'
import { PveAccessService, credentialRecordKey } from '../lib/service.js'
import { makeTools } from '../index.js'

// The mock uses a self-signed certificate and the broker intentionally opens
// a fresh request per call. These tests do not need pooled sockets.
https.globalAgent.keepAlive = false

function createCredentials() {
  const records = new Map()
  return {
    records,
    async readRecord(key) {
      return records.get(key)
    },
    async modifyRecord(key, mutate) {
      const current = records.get(key)
      const next = await mutate(current)
      if (next === undefined) return current
      records.set(key, next)
      return next
    },
    async deleteRecord(key) {
      records.delete(key)
    },
  }
}

test('credential record keys always use the DSH <scope>/<id> grammar', () => {
  assert.equal(credentialRecordKey('pve-access', 'connection'), 'pve-access/connection')
  assert.equal(credentialRecordKey('pve-access', 'grant-1a2b3c4d'), 'pve-access/grant-1a2b3c4d')
  assert.throws(() => credentialRecordKey('pve-access', 'grant:1a2b3c4d'), /credential key segment/)
  assert.throws(() => credentialRecordKey('pve_access', 'connection'), /credential key segment/)
  assert.throws(() => credentialRecordKey('pve-access', 'grant/1'), /credential key segment/)
})

async function setup() {
  const server = await createMockPve()
  const credentials = createCredentials()
  const dataDir = await fs.mkdtemp(join(tmpdir(), 'dsh-pve-access-'))
  const service = new PveAccessService({
    credentials,
    dataDir,
    logger: { warn() {}, error() {}, info() {} },
  })
  await service.ready
  await service.saveConnection({
    host: '127.0.0.1',
    port: server.port,
    user: 'root@pam',
    password: 'admin-secret',
    tokenUser: 'dsh-access@pve',
    verifyTls: false,
  })
  return {
    server,
    credentials,
    service,
    dataDir,
    async cleanup() {
      service.dispose()
      await server.close()
      await fs.rm(dataDir, { recursive: true, force: true })
    },
  }
}

function tokenAcls(server, full) {
  return server.state.acls
    .filter((entry) => entry.type === 'token' && entry.ugid === full)
    .map((entry) => `${entry.path}:${entry.roleid}`)
    .sort()
}

function baseAcls(server, userid) {
  return server.state.acls
    .filter((entry) => entry.type === 'user' && entry.ugid === userid)
    .map((entry) => `${entry.path}:${entry.roleid}`)
    .sort()
}

function audits(service, event) {
  return service.getAudit({ limit: 500 }).then((result) => result.entries.filter((entry) => entry.event === event))
}

test('connection, inventory, scoped grant, environment, isolation and audit', async () => {
  const env = await setup()
  try {
    const { service, server, credentials } = env
    assert.equal((await service.getConnectionInfo()).configured, true)

    const inventory = await service.getInventory()
    assert.equal(inventory.version, '8.4.21')
    assert.equal(inventory.guests.length, 2)
    assert.deepEqual(inventory.guests.map((guest) => guest.vmid).sort(), [101, 102])
    assert.equal(inventory.cluster.name, 'pve')
    assert.equal(inventory.cluster.quorate, true)
    assert.equal(inventory.nodes[0].cpu, 0.12)
    assert.equal(inventory.nodes[0].maxmem, 8 * 1024 ** 3)
    assert.equal(inventory.guests.find((guest) => guest.vmid === 101).mem, 1.5 * 1024 ** 3)
    assert.equal(inventory.storage.length, 1)
    assert.equal(inventory.storage[0].storage, 'local')
    assert.deepEqual(inventory.errors, [])

    const { grant } = await service.issueManualGrant({
      sessionId: 'session-a',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect web guest',
    })
    assert.equal(grant.status, 'active')
    assert.equal(grant.role, 'DSHPVE_Read')
    assert.equal(grant.vmids.length, 1)

    assert.equal(server.state.roles.get('DSHPVE_Read').privs, 'VM.Audit')
    assert.equal(
      server.state.roles.get('DSHPVE_Operate').privs,
      'VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback',
    )
    const account = server.state.users.get('dsh-access@pve')
    assert.ok(account)
    assert.deepEqual(account.groups, [])
    assert.equal(account.password.length, 64)

    const full = server.tokenFull('dsh-access@pve', grant.tokenId)
    const token = server.state.tokens.get(full)
    assert.ok(token)
    assert.equal(token.privsep, true)
    assert.equal(token.expire, Math.floor(grant.expiresAt / 1000))
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), ['/vms/101:DSHPVE_Read'])
    assert.deepEqual(tokenAcls(server, full), ['/vms/101:DSHPVE_Read'])

    const record = await credentials.readRecord(`pve-access/grant-${grant.id}`)
    assert.equal(record.kind, 'api-key')
    assert.equal(record.env.user, full)

    const envResult = await service.getGrantEnv({ sessionId: 'session-a', grantId: grant.id })
    assert.equal(envResult.grants.length, 1)
    const variables = envResult.grants[0].env
    assert.equal(variables.PVE_USER, full)
    assert.equal(variables.PVE_HOST, `https://127.0.0.1:${server.port}`)
    assert.equal(variables.PVE_API_TOKEN, `${full}=${record.key}`)
    assert.equal(variables.PVE_VERIFY, '0')

    await assert.rejects(
      service.getGrantEnv({ sessionId: 'session-b', grantId: grant.id }),
      /different conversation/,
    )
    await assert.rejects(
      service.revokeGrant(grant.id, { sessionId: 'session-b' }),
      /different conversation/,
    )

    assert.ok((await audits(service, 'grant.created')).length === 1)
    assert.ok((await audits(service, 'grant.env')).length === 1)
    assert.equal((await audits(service, 'access.cross-session'))[0].severity, 'critical')

    const persisted = JSON.parse(await fs.readFile(join(env.dataDir, 'state.json'), 'utf8'))
    assert.equal(persisted.grants.length, 1)
    assert.equal(JSON.stringify(persisted).includes(record.key), false)
    const auditText = await fs.readFile(join(env.dataDir, 'audit.jsonl'), 'utf8')
    assert.equal(auditText.includes(record.key), false)
  } finally {
    await env.cleanup()
  }
})

test('pending requests wait for a decision, approve, deny and cancel settle exactly once', async () => {
  const env = await setup()
  try {
    const { service } = env
    const first = await service.createPendingRequest({
      sessionId: 'session-pending',
      vmids: [101],
      level: 'operate',
      minutes: 5,
      reason: 'snapshot before upgrade',
    })
    assert.equal((await service.getState({ sessionId: 'session-pending' })).pending.length, 1)
    const approval = await service.approveRequest(first.request.id)
    const decided = await first.decision
    assert.equal(approval.approved, true)
    assert.equal(decided.approved, true)
    assert.equal(decided.grant.id, approval.grant.id)
    const status = await service.getSessionStatus('session-pending')
    assert.equal(status.grants.length, 1)
    assert.equal(status.pending.length, 0)
    await assert.rejects(service.approveRequest(first.request.id), /no longer pending/)

    const second = await service.createPendingRequest({
      sessionId: 'session-pending',
      vmids: [102],
      level: 'read',
      minutes: 5,
      reason: 'read only',
    })
    assert.equal((await service.denyRequest(second.request.id)).outcome, 'denied')
    assert.equal((await second.decision).outcome, 'denied')

    const third = await service.createPendingRequest({
      sessionId: 'session-pending',
      vmids: [102],
      level: 'read',
      minutes: 5,
      reason: 'cancel me',
    })
    service.cancelRequest(third.request.id, 'cancelled')
    assert.equal((await third.decision).outcome, 'cancelled')
    assert.equal((await service.getState({ sessionId: 'session-pending' })).pending.length, 0)

    assert.equal((await audits(service, 'request.created')).length, 3)
    assert.equal((await audits(service, 'request.approved')).length, 1)
    assert.equal((await audits(service, 'request.denied')).length, 1)
    assert.equal((await audits(service, 'request.cancelled')).length, 1)
  } finally {
    await env.cleanup()
  }
})

test('revocation removes the token, both ACL sets and the local secret', async () => {
  const env = await setup()
  try {
    const { service, server, credentials } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-revoke',
      vmids: [101, 102],
      level: 'operate',
      minutes: 10,
      reason: 'temporary',
    })
    const full = server.tokenFull('dsh-access@pve', grant.tokenId)
    assert.equal(server.state.tokens.has(full), true)
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), [
      '/vms/101:DSHPVE_Operate',
      '/vms/102:DSHPVE_Operate',
    ])

    const revoked = await service.revokeGrant(grant.id, { reason: 'user', actor: 'user' })
    assert.equal(revoked.grant.status, 'revoked')
    assert.equal(server.state.tokens.has(full), false)
    assert.deepEqual(tokenAcls(server, full), [])
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), [])
    assert.equal(await credentials.readRecord(`pve-access/grant-${grant.id}`), undefined)
    assert.equal((await service.getState({ sessionId: 'session-revoke' })).grants[0].status, 'revoked')
    assert.equal((await audits(service, 'grant.revoked')).length, 1)
  } finally {
    await env.cleanup()
  }
})

test('a tampered token ACL role is detected and the grant is revoked', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-tamper-token',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    const full = server.tokenFull('dsh-access@pve', grant.tokenId)
    const entry = server.state.acls.find((item) => item.type === 'token' && item.ugid === full)
    assert.ok(entry)
    entry.roleid = 'PVEVMAdmin'

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results.length, 1)
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('acl-escape'))

    const after = await service.getState({ sessionId: 'session-tamper-token' })
    assert.equal(after.grants[0].status, 'revoked')
    assert.equal(server.state.tokens.has(full), false)
    assert.deepEqual(tokenAcls(server, full), [])
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), [])
    const violation = await audits(service, 'grant.violation')
    assert.equal(violation.length, 1)
    assert.equal(violation[0].severity, 'critical')
  } finally {
    await env.cleanup()
  }
})

test('a token without privilege separation is revoked even when effective permissions currently match', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-privsep',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    const full = server.tokenFull('dsh-access@pve', grant.tokenId)
    server.state.tokens.get(full).privsep = false

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('token-privsep-disabled'))
    assert.equal((await service.getState({ sessionId: 'session-privsep' })).grants[0].status, 'revoked')
    assert.equal(server.state.tokens.has(full), false)
  } finally {
    await env.cleanup()
  }
})

test('role privilege drift is detected even though PVE reports the same role to user and token', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-role',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    server.state.roles.get('DSHPVE_Read').privs = 'VM.Audit,VM.PowerMgmt'

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('role-privilege-drift'))
    assert.ok(result.results[0].violations.includes('privilege-extra'))
    assert.equal((await service.getState({ sessionId: 'session-role' })).grants[0].status, 'revoked')
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), [])
  } finally {
    await env.cleanup()
  }
})

test('service-account drift revokes every grant and neutralises the account', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const first = await service.issueManualGrant({
      sessionId: 'session-drift-a',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'read',
    })
    const second = await service.issueManualGrant({
      sessionId: 'session-drift-b',
      vmids: [102],
      level: 'operate',
      minutes: 30,
      reason: 'operate',
    })
    const fullFirst = server.tokenFull('dsh-access@pve', first.grant.tokenId)
    const fullSecond = server.tokenFull('dsh-access@pve', second.grant.tokenId)
    assert.equal(server.state.tokens.has(fullFirst), true)
    assert.equal(server.state.tokens.has(fullSecond), true)

    // A manual grant to the service account that the plugin never requested.
    server.state.acls.push({
      type: 'user',
      ugid: 'dsh-access@pve',
      path: '/vms/102',
      roleid: 'PVEVMAdmin',
      propagate: 1,
    })

    const result = await service.verifyNow({ grantId: first.grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('account-acl-escape'))

    const stateA = await service.getState({ sessionId: 'session-drift-a' })
    const stateB = await service.getState({ sessionId: 'session-drift-b' })
    assert.equal(stateA.grants[0].status, 'revoked')
    assert.equal(stateB.grants[0].status, 'revoked')
    assert.equal(server.state.tokens.has(fullFirst), false)
    assert.equal(server.state.tokens.has(fullSecond), false)
    assert.deepEqual(baseAcls(server, 'dsh-access@pve'), [])
    assert.deepEqual(server.state.users.get('dsh-access@pve').groups, [])
    const neutralized = await audits(service, 'account.neutralized')
    assert.equal(neutralized.length, 1)
    const violation = await audits(service, 'account.violation')
    assert.equal(violation[0].severity, 'critical')
  } finally {
    await env.cleanup()
  }
})

test('an unknown service-account token is detected and blocks further issuance', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-unknown',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    server.state.tokens.set('dsh-access@pve!rogue', {
      userid: 'dsh-access@pve',
      tokenid: 'rogue',
      secret: 'rogue-secret',
      privsep: true,
      expire: Math.floor(Date.now() / 1000) + 3600,
      comment: 'not created by the plugin',
    })

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('account-unknown-token'))
    assert.equal((await service.getState({ sessionId: 'session-unknown' })).grants[0].status, 'revoked')

    await assert.rejects(
      service.issueManualGrant({
        sessionId: 'session-unknown',
        vmids: [101],
        level: 'read',
        minutes: 5,
        reason: 'blocked while the rogue token exists',
      }),
      /not created by this plugin/,
    )
  } finally {
    await env.cleanup()
  }
})

test('connection changes are guarded while grants exist, and disconnect cleans up', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-connection',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    await assert.rejects(
      service.saveConnection({
        host: '127.0.0.1',
        port: server.port,
        user: 'root@pam',
        password: 'admin-secret',
        tokenUser: 'other-access@pve',
        verifyTls: false,
      }),
      /Revoke all active grants/,
    )
    const revoked = await service.revokeAllGrants({ reason: 'user', actor: 'user' })
    assert.equal(revoked.count, 1)
    assert.equal(revoked.pending, 0)
    assert.equal(
      (await service.getState({ sessionId: 'session-connection' })).grants.find((item) => item.id === grant.id).status,
      'revoked',
    )

    await service.saveConnection({
      host: '127.0.0.1',
      port: server.port,
      user: 'root@pam',
      password: 'admin-secret',
      tokenUser: 'other-access@pve',
      verifyTls: false,
    })
    assert.equal((await service.getConnectionInfo()).tokenUser, 'other-access@pve')

    await service.removeConnection()
    assert.equal((await service.getConnectionInfo()).configured, false)
    await assert.rejects(service.getInventory(), /not configured/)
  } finally {
    await env.cleanup()
  }
})

test('the administrator account cannot be used as the service account', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    await assert.rejects(
      service.saveConnection({
        host: '127.0.0.1',
        port: server.port,
        user: 'root@pam',
        password: 'admin-secret',
        tokenUser: 'root@pam',
        verifyTls: false,
      }),
      /pve realm|dedicated account/,
    )
  } finally {
    await env.cleanup()
  }
})

test('a pending request is bound to its target connection and to its conversation', async () => {
  const env = await setup()
  try {
    const { service, server, credentials } = env
    const created = await service.createPendingRequest({
      sessionId: 'session-target-a',
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'bound request',
    })
    assert.equal(created.request.host, '127.0.0.1')
    assert.equal(created.request.tokenUser, 'dsh-access@pve')

    await assert.rejects(
      service.approveRequest(created.request.id, { sessionId: 'session-target-b' }),
      /different conversation/,
    )
    assert.equal((await service.getState({ sessionId: 'session-target-a' })).pending.length, 1)

    // Simulate the saved connection changing outside the guarded install path.
    const record = credentials.records.get('pve-access/connection')
    const original = JSON.parse(JSON.stringify(record))
    record.env.host = '127.0.0.2'
    await assert.rejects(
      service.approveRequest(created.request.id, { sessionId: 'session-target-a' }),
      /connection changed/,
    )
    assert.equal((await created.decision).outcome, 'error')
    assert.equal((await service.getState({ sessionId: 'session-target-a' })).pending.length, 0)
    credentials.records.set('pve-access/connection', original)

    const second = await service.createPendingRequest({
      sessionId: 'session-target-a',
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'approve normally',
    })
    const approval = await service.approveRequest(second.request.id, { sessionId: 'session-target-a' })
    assert.equal(approval.approved, true)
    assert.equal((await second.decision).approved, true)
  } finally {
    await env.cleanup()
  }
})

test('connection target changes are blocked while requests are pending, and disconnect cancels them', async () => {
  const env = await setup()
  try {
    const { service, server, credentials } = env
    const created = await service.createPendingRequest({
      sessionId: 'session-pending-target',
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'pending target',
    })
    await assert.rejects(
      service.saveConnection({
        host: '127.0.0.1',
        port: server.port,
        user: 'root@pam',
        password: 'admin-secret',
        tokenUser: 'other-access@pve',
        verifyTls: false,
      }),
      /pending PVE access requests/,
    )
    await service.removeConnection()
    assert.equal((await created.decision).outcome, 'cancelled')
    assert.equal((await service.getConnectionInfo()).configured, false)
    assert.equal((await service.getState({ sessionId: 'session-pending-target' })).pending.length, 0)
    assert.equal(await credentials.readRecord('pve-access/connection'), undefined)
    assert.equal((await audits(service, 'request.cancelled')).length, 1)
  } finally {
    await env.cleanup()
  }
})

test('agent requests use the native DSH approval prompt and keep the broker audit trail', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    let approvalRequest
    const approval = {
      async request(request) {
        approvalRequest = request
        return 'allowed-once'
      },
    }
    const tools = makeTools(service, approval)
    const requestTool = tools.find((tool) => tool.name === 'pve_access_request')
    const exec = {
      agent: { id: 'session-native', session: {} },
      callId: 'call-native-1',
      signal: new AbortController().signal,
    }
    const result = await requestTool.execute({
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'native approval test',
    }, exec)
    assert.equal(result.approved, true)
    assert.ok(result.env.PVE_API_TOKEN)
    assert.equal(approvalRequest.agent, exec.agent)
    assert.equal(approvalRequest.toolName, 'pve_access_request')
    assert.equal(approvalRequest.callId, 'call-native-1')
    assert.match(approvalRequest.displayReason.zh, /101/)
    assert.match(approvalRequest.displayReason.en, /101/)
    assert.match(approvalRequest.displayReason.zh, /5/)
    assert.ok(server.state.tokens.has(`dsh-access@pve!${result.grant.tokenId}`))

    const audit = await service.getAudit({ limit: 500 })
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'request.created' && entry.requestId === 'call-native-1' && entry.native === true))
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'request.approved' && entry.requestId === 'call-native-1'))
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'grant.created' && entry.requestId === 'call-native-1'))

    const deniedTools = makeTools(service, { async request() { return 'rejected' } })
    const deniedTool = deniedTools.find((tool) => tool.name === 'pve_access_request')
    const deniedExec = {
      agent: { id: 'session-native', session: {} },
      callId: 'call-native-2',
      signal: new AbortController().signal,
    }
    const denied = await deniedTool.execute({
      vmids: [102],
      level: 'read',
      minutes: 5,
      reason: 'should be denied',
    }, deniedExec)
    assert.equal(denied.approved, false)
    assert.equal(denied.outcome, 'denied')
    const after = await service.getAudit({ limit: 500 })
    assert.ok(after.entries.some((entry) =>
      entry.event === 'request.denied' && entry.requestId === 'call-native-2'))
  } finally {
    await env.cleanup()
  }
})

test('an externally cancelled pending request withdraws the native approval prompt', async () => {
  const env = await setup()
  try {
    const { service } = env
    let signal
    let markStarted
    const started = new Promise((resolve) => { markStarted = resolve })
    const approval = {
      request(request) {
        signal = request.signal
        markStarted()
        return new Promise((_resolve, reject) => {
          request.signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
        })
      },
    }
    const tools = makeTools(service, approval)
    const requestTool = tools.find((tool) => tool.name === 'pve_access_request')
    const exec = {
      agent: { id: 'session-native-cancel', session: {} },
      callId: 'call-native-3',
      signal: new AbortController().signal,
    }
    const pending = requestTool.execute({
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'cancel test',
    }, exec)
    await started
    service.cancelRequest('call-native-3', 'cancelled', 'connection removed')
    const result = await pending
    assert.equal(result.approved, false)
    assert.equal(result.outcome, 'cancelled')
    assert.equal(signal.aborted, true)
    const audit = await service.getAudit({ limit: 500 })
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'request.cancelled' && entry.requestId === 'call-native-3'))
  } finally {
    await env.cleanup()
  }
})
