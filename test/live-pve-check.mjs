/**
 * Read-only live check against a real PVE using credentials from the
 * environment. It never issues a grant unless LIVE_GRANT=1. Useful for
 * validating the transport and inventory against a real PVE without writing
 * anything when used as a connection check.
 */
import { promises as fs } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PveAccessService } from '../lib/service.js'

const records = new Map()
const credentials = {
  async readRecord(key) { return records.get(key) },
  async modifyRecord(key, mutate) {
    const next = await mutate(records.get(key))
    if (next === undefined) return records.get(key)
    records.set(key, next)
    return next
  },
  async deleteRecord(key) { records.delete(key) },
}

const host = process.env.PVE_HOST
const user = process.env.PVE_USER
const password = process.env.PVE_PASSWORD
if (!host || !user || !password) {
  console.error('Set PVE_HOST, PVE_USER and PVE_PASSWORD.')
  process.exit(2)
}
const dataDir = await fs.mkdtemp(join(tmpdir(), 'dsh-pve-access-live-'))
const service = new PveAccessService({ credentials, dataDir, logger: console })
try {
  await service.ready
  const saved = await service.saveConnection({
    host,
    port: Number(process.env.PVE_PORT ?? 8006),
    user,
    password,
    tokenUser: process.env.PVE_TOKEN_USER ?? 'dsh-access@pve',
    verifyTls: process.env.PVE_VERIFY === '1',
  })
  console.log('connection', JSON.stringify(saved))
  const inventory = await service.getInventory()
  console.log('inventory', JSON.stringify({ ...inventory, guests: inventory.guests.map(({ vmid, name, type, status, node }) => ({ vmid, name, type, status, node })) }, null, 2))
  if (process.env.LIVE_GRANT === '1') {
    try {
      const result = await service.issueManualGrant({
        sessionId: 'live-check-session',
        vmids: [101],
        level: 'read',
        minutes: 5,
        reason: 'live transport check',
      })
      console.log('grant', JSON.stringify(result))
      const env = await service.getGrantEnv({ sessionId: 'live-check-session', grantId: result.grant.id })
      console.log('env fields', Object.keys(env.grants[0].env))
      await service.revokeGrant(result.grant.id, { reason: 'user', actor: 'user' })
      console.log('grant revoked')
    } catch (error) {
      console.log('grant expected to fail for a limited account:', String(error.message))
    }
  }
  const audit = await service.getAudit({ limit: 10 })
  console.log('audit', audit.entries.map((entry) => `${entry.severity ?? 'info'} ${entry.event}`).join(' | '))
  if (process.env.KEEP_CONNECTION !== '1') {
    await service.removeConnection().catch((error) => console.log('remove connection:', error.message))
  }
} finally {
  service.dispose()
  await fs.rm(dataDir, { recursive: true, force: true })
}
