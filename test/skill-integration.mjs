import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, promises as fs } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createMockPve } from './mock-pve.mjs'
import { PveAccessService } from '../lib/service.js'

const bundledSkillDir = fileURLToPath(new URL('../skill/proxmox-vm-ops', import.meta.url))
const skillDir = process.env.PVE_OPS_SKILL_DIR
  || bundledSkillDir
const PVE_PY = join(skillDir, 'scripts', 'pve.py')
const PVE_CONSOLE_PY = join(skillDir, 'scripts', 'pve_console.py')

if (!existsSync(PVE_PY) || !existsSync(PVE_CONSOLE_PY)) {
  if (process.env.PVE_OPS_SKILL_DIR) {
    console.log(`SKIP skill integration test: proxmox-vm-ops scripts not found under ${skillDir}`)
    process.exit(0)
  }
  throw new Error(`bundled proxmox-vm-ops scripts are missing under ${skillDir}`)
}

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

function run(command, args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', ...env },
    })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`timed out: ${command} ${args.join(' ')}`))
    }, 20_000)
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('close', (status) => {
      clearTimeout(timer)
      resolve({ status, stdout, stderr })
    })
  })
}

const server = await createMockPve()
const dataDir = await fs.mkdtemp(join(tmpdir(), 'dsh-pve-access-skill-'))
const service = new PveAccessService({ credentials, dataDir, logger: { warn() {}, error() {}, info() {} } })
try {
  await service.ready
  await service.saveConnection({
    host: '127.0.0.1',
    port: server.port,
    user: 'root@pam',
    password: 'admin-secret',
    verifyTls: false,
  })
  const { grant } = await service.issueManualGrant({
    sessionId: 'skill-session',
    vmids: [101],
    level: 'manage',
    minutes: 10,
    reason: 'temporary user integration check',
  })
  const envResult = await service.getGrantEnv({ sessionId: 'skill-session', grantId: grant.id })
  const env = envResult.grants[0].env
  assert.equal(env.PVE_USER, grant.userId)
  assert.equal('PVE_API_TOKEN' in env, false)

  const list = await run('python3', [PVE_PY, 'ls'], env)
  assert.equal(list.status, 0, list.stderr || list.stdout)
  assert.match(list.stdout, /101/)
  assert.doesNotMatch(list.stdout, /\b102\b/)

  const status = await run('python3', [PVE_PY, 'status', '101'], env)
  assert.equal(status.status, 0, status.stderr || status.stdout)
  assert.match(status.stdout, /"vmid": 101/)

  const other = await run('python3', [PVE_PY, 'status', '102'], env)
  assert.notEqual(other.status, 0, 'a grant for 101 must not read 102')

  // The console script must accept the temporary PVE user credentials and
  // complete a ticket login. The mock PVE does not implement termproxy itself.
  const consoleLogin = await run('python3', [
    '-c',
    [
      'import argparse, os, sys',
      `sys.path.insert(0, ${JSON.stringify(join(skillDir, 'scripts'))})`,
      'import pve_console',
      'args = argparse.Namespace(host=None, user=None, password=None)',
      'c = pve_console.client(args)',
      'print("console-login", c.user)',
    ].join('\n'),
  ], env)
  assert.equal(consoleLogin.status, 0, consoleLogin.stderr || consoleLogin.stdout)
  assert.match(consoleLogin.stdout, new RegExp(`console-login ${grant.userId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))

  console.log(JSON.stringify({
    pveList: list.stdout.trim().split('\n')[0],
    status: 'ok',
    crossVmDenied: 'ok',
    consoleCredentialLogin: 'ok',
  }, null, 2))
} finally {
  service.dispose()
  await server.close()
  await fs.rm(dataDir, { recursive: true, force: true })
}
