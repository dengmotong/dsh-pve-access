import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PROXMOX_SKILL_NAME,
  armAgentScopedSkill,
  parseSkillMarkdown,
  readBundledSkill,
  registerBundledSkill,
} from '../lib/skill.js'

const skillDir = fileURLToPath(new URL('../skill/proxmox-vm-ops/', import.meta.url))
  .replace(/[\\/]+$/u, '')

test('the package ships the complete proxmox-vm-ops skill with its scripts', async () => {
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  assert.ok(
    manifest.files.some((entry) => entry.startsWith('skill/proxmox-vm-ops/')),
    'package files must include the bundled skill',
  )
  for (const file of [
    'SKILL.md',
    'scripts/pve.py',
    'scripts/pve_console.py',
    'scripts/pveterm.py',
    'scripts/start-browser.sh',
  ]) {
    assert.ok(existsSync(join(skillDir, file)), `missing bundled skill file ${file}`)
  }
})

test('the bundled skill exposes its SKILL.md description and directory resource base', () => {
  const skill = readBundledSkill()
  assert.equal(skill.name, PROXMOX_SKILL_NAME)
  assert.match(skill.description, /Proxmox VE/)
  assert.doesNotMatch(skill.content, /^---/u, 'frontmatter must be stripped from the instruction body')
  assert.match(skill.content, /Temporary PVE user from `dsh-pve-access`/u)
  assert.deepEqual(skill.resourceBase, { kind: 'directory', path: skillDir })
  assert.equal(skill.path, join(skillDir, 'SKILL.md'))
})

test('a missing description is rejected instead of registering an unusable skill', () => {
  assert.throws(() => parseSkillMarkdown('---\nname: proxmox-vm-ops\n---\nbody'), /no description/u)
})

test('registerBundledSkill registers on ctx.skills and returns its disposer', () => {
  const registered = []
  let disposed = false
  const ctx = {
    logger: { warn() {} },
    skills: {
      register(skill) {
        registered.push(skill)
        return () => { disposed = true }
      },
    },
  }
  const dispose = registerBundledSkill(ctx)
  assert.equal(registered.length, 1)
  assert.equal(registered[0].name, PROXMOX_SKILL_NAME)
  assert.equal(registered[0].source, 'bundled')
  dispose()
  assert.equal(disposed, true)
})

test('armAgentScopedSkill registers in existing and new Agent scopes and cleans up', () => {
  const created = []
  const disposed = []
  const agentSkills = {
    register(skill) {
      created.push(skill)
      return () => disposed.push(skill)
    },
  }
  const agentContext = { get: (service) => service === 'skills' ? agentSkills : undefined }
  const existingAgent = { ctx: agentContext }
  const newAgent = { ctx: agentContext }
  const listeners = new Map()
  const ctx = {
    logger: { warn() {} },
    get: (service) => service === 'agents' ? { list: () => [existingAgent] } : undefined,
    on(event, listener) {
      listeners.set(event, listener)
      return () => listeners.delete(event)
    },
    inject(_services, callback) { callback(ctx) },
  }

  const dispose = armAgentScopedSkill(ctx)
  assert.equal(created.length, 1, 'existing Agents receive the skill')
  listeners.get('agent/created')({ agent: newAgent })
  assert.equal(created.length, 2, 'new Agents receive the skill')
  listeners.get('agent/disposed')({ agent: newAgent })
  dispose()
  assert.equal(disposed.length, 2)
  assert.equal(listeners.size, 0)
})

test('the bundled skill stops at guest console login prompts instead of looping', async () => {
  const skill = await readFile(join(skillDir, 'SKILL.md'), 'utf8')
  const consoleScript = await readFile(join(skillDir, 'scripts', 'pve_console.py'), 'utf8')
  assert.match(skill, /Guest login prompt — stop and ask the user, never loop/u)
  assert.match(skill, /login_required/u)
  assert.match(skill, /PVE_GUEST_LOGIN_PASSWORD/u)
  assert.match(skill, /Do not retry the command/u)
  assert.match(skill, /cmode=shell/u)
  assert.match(consoleScript, /PVE_GUEST_LOGIN_PASSWORD/u)
  assert.match(consoleScript, /login_required/u)
})
