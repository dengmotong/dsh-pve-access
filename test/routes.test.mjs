import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

test('the browser and Host agree on the owner-only /api/pve-access routes', async () => {
  const host = await readFile(new URL('../index.js', import.meta.url), 'utf8')
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  for (const route of [
    '/api/pve-access/state',
    '/api/pve-access/inventory',
    '/api/pve-access/audit',
    '/api/pve-access/action',
  ]) {
    assert.ok(host.includes(`path: '${route}'`), `Host must register ${route}`)
    assert.ok(client.includes(route), `client must call ${route}`)
  }
  assert.doesNotMatch(client, /requestJson\(['"`]\/pve-access\//, 'client must not bypass the /api carrier')
})
