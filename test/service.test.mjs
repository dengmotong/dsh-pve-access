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

function userAcls(server, userid) {
  return server.state.acls
    .filter((entry) => entry.type === 'user' && entry.ugid === userid)
    .map((entry) => `${entry.path}:${entry.roleid}`)
    .sort()
}

function tokenAcls(server, full) {
  return server.state.acls
    .filter((entry) => entry.type === 'token' && entry.ugid === full)
    .map((entry) => `${entry.path}:${entry.roleid}`)
    .sort()
}

function tokensFor(server, userid) {
  return [...server.state.tokens.values()].filter((token) => token.userid === userid)
}

function audits(service, event) {
  return service.getAudit({ limit: 500 }).then((result) => result.entries.filter((entry) => entry.event === event))
}

test('connection, inventory, scoped temporary-user grant, environment, isolation and audit', async () => {
  const env = await setup()
  try {
    const { service, server, credentials } = env
    const connection = await service.getConnectionInfo()
    assert.equal(connection.configured, true)
    assert.equal('tokenUser' in connection, false)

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
    assert.match(grant.userId, /^dsh-[a-f0-9]{16}@pve$/)

    assert.equal(server.state.roles.get('DSHPVE_Read').privs, 'VM.Audit')
    assert.equal(
      server.state.roles.get('DSHPVE_Operate').privs,
      'VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback',
    )
    const account = server.state.users.get(grant.userId)
    assert.ok(account)
    assert.deepEqual(account.groups, [])
    assert.match(account.password, /^[A-Za-z0-9_-]{32}$/)
    assert.equal(account.enable, 1)
    assert.equal(account.expire, Math.ceil(grant.expiresAt / 1000))
    assert.match(account.comment, /DeepSeek Harness PVE access/u)
    assert.equal(tokensFor(server, grant.userId).length, 0, 'no API token is created for the grant user')
    assert.deepEqual(userAcls(server, grant.userId), ['/vms/101:DSHPVE_Read'])
    assert.equal(server.state.users.has('dsh-access@pve'), false, 'no shared service account is created')

    const record = await credentials.readRecord(`pve-access/grant-${grant.id}`)
    assert.equal(record.kind, 'api-key')
    assert.equal(record.key, account.password)
    assert.equal(record.env.user, grant.userId)

    const envResult = await service.getGrantEnv({ sessionId: 'session-a', grantId: grant.id })
    assert.equal(envResult.grants.length, 1)
    const variables = envResult.grants[0].env
    assert.equal(variables.PVE_USER, grant.userId)
    assert.equal(variables.PVE_HOST, `https://127.0.0.1:${server.port}`)
    assert.equal(variables.PVE_PASSWORD, record.key)
    assert.equal(variables.PVE_VERIFY, '0')
    assert.equal('PVE_API_TOKEN' in variables, false)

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

test('revocation deletes the temporary user, its ACLs and the local password', async () => {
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
    assert.equal(server.state.users.has(grant.userId), true)
    assert.deepEqual(userAcls(server, grant.userId), [
      '/vms/101:DSHPVE_Operate',
      '/vms/102:DSHPVE_Operate',
    ])

    const revoked = await service.revokeGrant(grant.id, { reason: 'user', actor: 'user' })
    assert.equal(revoked.grant.status, 'revoked')
    assert.equal(server.state.users.has(grant.userId), false)
    assert.deepEqual(userAcls(server, grant.userId), [])
    assert.equal(await credentials.readRecord(`pve-access/grant-${grant.id}`), undefined)
    assert.equal((await service.getState({ sessionId: 'session-revoke' })).grants[0].status, 'revoked')
    assert.equal((await audits(service, 'grant.revoked')).length, 1)
  } finally {
    await env.cleanup()
  }
})

test('a tampered temporary-user ACL role is detected and the grant is revoked', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-tamper-user',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    const entry = server.state.acls.find((item) => item.type === 'user' && item.ugid === grant.userId)
    assert.ok(entry)
    entry.roleid = 'PVEVMAdmin'

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results.length, 1)
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('acl-escape'))
    assert.ok(result.results[0].violations.includes('acl-missing'))

    const after = await service.getState({ sessionId: 'session-tamper-user' })
    assert.equal(after.grants[0].status, 'revoked')
    assert.equal(server.state.users.has(grant.userId), false)
    assert.deepEqual(userAcls(server, grant.userId), [])
    const violation = await audits(service, 'grant.violation')
    assert.equal(violation.length, 1)
    assert.equal(violation[0].severity, 'critical')
  } finally {
    await env.cleanup()
  }
})

test('a temporary user in a group is detected and revoked', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const { grant } = await service.issueManualGrant({
      sessionId: 'session-groups',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    server.state.users.get(grant.userId).groups = ['unexpected-group']

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('user-groups'))
    assert.equal((await service.getState({ sessionId: 'session-groups' })).grants[0].status, 'revoked')
    assert.equal(server.state.users.has(grant.userId), false)
  } finally {
    await env.cleanup()
  }
})

test('role privilege drift is detected even though PVE reports the same role to the user', async () => {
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
    assert.equal(server.state.users.has(grant.userId), false)
    assert.deepEqual(userAcls(server, grant.userId), [])
  } finally {
    await env.cleanup()
  }
})

test('disabled, missing and externally revoked grant users are detected', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const first = await service.issueManualGrant({
      sessionId: 'session-disabled',
      vmids: [101],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    server.state.users.get(first.grant.userId).enable = 0
    const disabled = await service.verifyNow({ grantId: first.grant.id })
    assert.equal(disabled.results[0].ok, false)
    assert.ok(disabled.results[0].violations.includes('user-disabled'))
    assert.equal(server.state.users.has(first.grant.userId), false)

    const second = await service.issueManualGrant({
      sessionId: 'session-missing',
      vmids: [102],
      level: 'read',
      minutes: 30,
      reason: 'inspect',
    })
    server.state.users.delete(second.grant.userId)
    const missing = await service.verifyNow({ grantId: second.grant.id })
    assert.equal(missing.results[0].ok, false)
    assert.ok(missing.results[0].violations.includes('user-missing'))
    assert.deepEqual(userAcls(server, second.grant.userId), [])
  } finally {
    await env.cleanup()
  }
})

test('an unexpected API token on a temporary user is detected and removed', async () => {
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
    const full = `${grant.userId}!rogue`
    server.state.tokens.set(full, {
      userid: grant.userId,
      tokenid: 'rogue',
      secret: 'rogue-secret',
      privsep: true,
      expire: Math.floor(Date.now() / 1000) + 3600,
      comment: 'not created by the plugin',
    })
    server.state.acls.push({
      type: 'token',
      ugid: full,
      path: '/vms/101',
      roleid: 'DSHPVE_Read',
      propagate: 1,
    })

    const result = await service.verifyNow({ grantId: grant.id })
    assert.equal(result.results[0].ok, false)
    assert.ok(result.results[0].violations.includes('user-unknown-token'))
    assert.ok(result.results[0].violations.includes('user-token-acl'))
    assert.equal(server.state.users.has(grant.userId), false)
    assert.equal(server.state.tokens.has(full), false)
    assert.deepEqual(tokenAcls(server, full), [])
  } finally {
    await env.cleanup()
  }
})

test('connection changes are guarded while grants exist, and disconnect cleans up', async () => {
  const env = await setup()
  const other = await createMockPve()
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
        port: other.port,
        user: 'root@pam',
        password: 'admin-secret',
        verifyTls: false,
      }),
      /Revoke all active grants/,
    )
    const revoked = await service.revokeAllGrants({ reason: 'user', actor: 'user' })
    assert.equal(revoked.count, 1)
    assert.equal(revoked.pending, 0)
    assert.equal(server.state.users.has(grant.userId), false)
    assert.equal(
      (await service.getState({ sessionId: 'session-connection' })).grants.find((item) => item.id === grant.id).status,
      'revoked',
    )

    const { grant: second } = await service.issueManualGrant({
      sessionId: 'session-remove',
      vmids: [102],
      level: 'operate',
      minutes: 30,
      reason: 'remove with connection',
    })
    await service.removeConnection()
    assert.equal(server.state.users.has(second.userId), false)
    assert.equal((await service.getConnectionInfo()).configured, false)
    await assert.rejects(service.getInventory(), /not configured/)

    await service.saveConnection({
      host: '127.0.0.1',
      port: other.port,
      user: 'root@pam',
      password: 'admin-secret',
      verifyTls: false,
    })
    assert.equal((await service.getConnectionInfo()).port, other.port)
  } finally {
    await other.close()
    await env.cleanup()
  }
})

test('a pending request is bound to its target connection and to its conversation', async () => {
  const env = await setup()
  try {
    const { service, credentials } = env
    const created = await service.createPendingRequest({
      sessionId: 'session-target-a',
      vmids: [101],
      level: 'read',
      minutes: 5,
      reason: 'bound request',
    })
    assert.equal(created.request.host, '127.0.0.1')
    assert.equal(created.request.tokenUser, undefined)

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
  const other = await createMockPve()
  try {
    const { service, credentials } = env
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
        port: other.port,
        user: 'root@pam',
        password: 'admin-secret',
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
    await other.close()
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
    assert.ok(result.env.PVE_PASSWORD)
    assert.equal('PVE_API_TOKEN' in result.env, false)
    assert.equal(result.env.PVE_USER, result.grant.userId)
    assert.equal(server.state.users.has(result.grant.userId), true)
    assert.equal(approvalRequest.agent, exec.agent)
    assert.equal(approvalRequest.toolName, 'pve_access_request')
    assert.equal(approvalRequest.callId, 'call-native-1')
    assert.match(approvalRequest.displayReason.zh, /101/)
    assert.match(approvalRequest.displayReason.en, /101/)
    assert.match(approvalRequest.displayReason.zh, /5/)
    assert.equal(approvalRequest.reason.includes('API token'), false)

    const audit = await service.getAudit({ limit: 500 })
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'request.created' && entry.requestId === 'call-native-1' && entry.native === true))
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'request.approved' && entry.requestId === 'call-native-1'))
    assert.ok(audit.entries.some((entry) =>
      entry.event === 'grant.created' && entry.requestId === 'call-native-1' && entry.userId === result.grant.userId))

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

test('a version 1 token state is migrated and its legacy service account is neutralised', async () => {
  const server = await createMockPve()
  const credentials = createCredentials()
  const dataDir = await fs.mkdtemp(join(tmpdir(), 'dsh-pve-access-legacy-'))
  try {
    const legacyUser = 'dsh-access@pve'
    server.state.users.set(legacyUser, {
      userid: legacyUser,
      password: 'legacy-password',
      groups: ['legacy-group'],
      enable: 1,
      expire: 0,
      comment: 'Managed by DeepSeek Harness PVE access.',
    })
    const full = server.tokenFull(legacyUser, 'dsh-0123456789abcdef')
    server.state.tokens.set(full, {
      userid: legacyUser,
      tokenid: 'dsh-0123456789abcdef',
      secret: 'legacy-secret',
      privsep: true,
      expire: 0,
      comment: 'DeepSeek Harness grant 0123456789abcdef',
    })
    server.state.acls.push(
      { type: 'user', ugid: legacyUser, path: '/vms/101', roleid: 'DSHPVE_Read', propagate: 1 },
      { type: 'token', ugid: full, path: '/vms/101', roleid: 'DSHPVE_Read', propagate: 1 },
    )
    credentials.records.set('pve-access/connection', {
      kind: 'api-key',
      key: 'admin-secret',
      env: {
        host: '127.0.0.1',
        port: String(server.port),
        user: 'root@pam',
        tokenUser: legacyUser,
        verifyTls: '0',
      },
    })
    credentials.records.set('pve-access/grant-0123456789abcdef', {
      kind: 'api-key',
      key: 'legacy-secret',
      env: { host: '127.0.0.1', port: String(server.port), user: full, verifyTls: '0' },
    })
    await fs.writeFile(join(dataDir, 'state.json'), JSON.stringify({
      version: 1,
      settings: { maxGrantMinutes: 120, approvalTimeoutSeconds: 600, verifyIntervalSeconds: 60 },
      grants: [{
        id: '0123456789abcdef',
        sessionId: 'legacy-session',
        vmids: [101],
        level: 'read',
        role: 'DSHPVE_Read',
        minutes: 30,
        reason: 'legacy',
        createdAt: Date.now() - 60_000,
        expiresAt: Date.now() + 60_000,
        status: 'active',
        tokenUser: legacyUser,
        tokenId: 'dsh-0123456789abcdef',
        host: '127.0.0.1',
        port: server.port,
        verifyTls: false,
      }],
    }))
    const service = new PveAccessService({
      credentials,
      dataDir,
      logger: { warn() {}, error() {}, info() {} },
    })
    try {
      await service.ready
      const migrated = JSON.parse(await fs.readFile(join(dataDir, 'state.json'), 'utf8'))
      assert.equal(migrated.version, 2)
      assert.equal(migrated.grants.length, 0)
      assert.equal(migrated.legacy.length, 1)
      assert.equal((await service.getState({ sessionId: 'legacy-session' })).grants.length, 0)

      await service.tick()
      const cleaned = JSON.parse(await fs.readFile(join(dataDir, 'state.json'), 'utf8'))
      assert.equal(cleaned.legacy.length, 0)
      assert.deepEqual(
        server.state.acls.filter((entry) => entry.ugid === legacyUser || entry.ugid === full),
        [],
      )
      assert.equal(server.state.tokens.has(full), false)
      assert.equal(server.state.users.has(legacyUser), false)
      assert.equal(credentials.records.get('pve-access/connection').env.tokenUser, undefined)
      assert.equal(credentials.records.has('pve-access/grant-0123456789abcdef'), false)
    } finally {
      service.dispose()
    }
  } finally {
    await server.close()
    await fs.rm(dataDir, { recursive: true, force: true })
  }
})

test('the orphan sweep removes a marked temporary user with no live grant', async () => {
  const env = await setup()
  try {
    const { service, server } = env
    const orphan = 'dsh-0123456789abcdef@pve'
    server.state.users.set(orphan, {
      userid: orphan,
      password: 'orphan-password',
      groups: [],
      enable: 1,
      expire: 0,
      comment: 'Managed by DeepSeek Harness PVE access; grant 0123456789abcdef; temporary user for one conversation.',
    })
    server.state.acls.push({
      type: 'user',
      ugid: orphan,
      path: '/vms/101',
      roleid: 'DSHPVE_Read',
      propagate: 1,
    })
    await service.tick()
    assert.equal(server.state.users.has(orphan), false)
    assert.deepEqual(userAcls(server, orphan), [])
    assert.equal((await audits(service, 'grant.orphan-removed')).length, 1)
  } finally {
    await env.cleanup()
  }
})
