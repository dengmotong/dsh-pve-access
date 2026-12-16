/**
 * The `proxmox-vm-ops` skill shipped with this plugin.
 *
 * The package carries the complete skill (instructions plus its Python
 * scripts) under `skill/proxmox-vm-ops`. Registering it on `ctx.skills` makes
 * it available as soon as the plugin is enabled, without copying files into
 * `$DSH_HOME/skills`. The skill's resource base points at the packaged
 * directory so relative script paths resolve inside the installed plugin.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const PROXMOX_SKILL_NAME = 'proxmox-vm-ops'

const SKILL_DIRECTORY = fileURLToPath(new URL('../skill/proxmox-vm-ops/', import.meta.url))
  .replace(/[\\/]+$/u, '')

/**
 * Split a SKILL.md into its frontmatter description and instruction body.
 * The bundled file is controlled by this repository, so the small parser only
 * needs to read the single-line `description` field it carries.
 * @param {string} raw
 * @param {string} [label]
 * @returns {{ description: string, content: string }}
 */
export function parseSkillMarkdown(raw, label = 'SKILL.md') {
  const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/u.exec(raw)
  if (!frontmatter) throw new Error(`${label} has no YAML frontmatter`)
  const descriptionLine = /^description:[ \t]*(.*)$/mu.exec(frontmatter[1])
  if (!descriptionLine) throw new Error(`${label} has no description`)
  let description = descriptionLine[1].trim()
  if (
    (description.startsWith('"') && description.endsWith('"'))
    || (description.startsWith("'") && description.endsWith("'"))
  ) {
    description = description.slice(1, -1)
  }
  if (description.length === 0) throw new Error(`${label} has an empty description`)
  return { description, content: raw.slice(frontmatter[0].length).trim() }
}

/**
 * Build the bundled skill registration from the packaged files.
 * @returns {object} a `ctx.skills.register()` input
 */
export function readBundledSkill() {
  const skillFile = join(SKILL_DIRECTORY, 'SKILL.md')
  const raw = readFileSync(skillFile, 'utf8')
  const { description, content } = parseSkillMarkdown(raw, skillFile)
  return {
    name: PROXMOX_SKILL_NAME,
    description,
    source: 'bundled',
    path: skillFile,
    content,
    resourceBase: { kind: 'directory', path: SKILL_DIRECTORY },
  }
}

/**
 * Register the bundled skill on a context that exposes `skills`.
 * A missing or malformed packaged skill is reported and skipped so the PVE
 * broker itself stays usable.
 * @param {any} ctx context carrying `skills`
 * @param {Pick<Console, 'warn'>} [logger]
 * @returns {() => void} disposer
 */
export function registerBundledSkill(ctx, logger = ctx.logger ?? console) {
  const skills = typeof ctx?.get === 'function' ? ctx.get('skills') : ctx?.skills
  if (skills === undefined || skills === null || typeof skills.register !== 'function') return () => {}
  let skill
  try {
    skill = readBundledSkill()
  } catch (error) {
    logger.warn(`dsh-pve-access: bundled skill unavailable: ${String(error?.message ?? error)}`)
    return () => {}
  }
  return skills.register(skill)
}

/**
 * Register the bundled skill in every Agent's scope as well as the global one.
 *
 * The standard Agent preset mounts its own filesystem skill provider inside
 * the Agent scope. A nearer layer wins a duplicate name outright, so a user
 * copy in `~/.dsh/skills/proxmox-vm-ops` would otherwise shadow the plugin's
 * global runtime skill. Registering inside the same Agent layer puts the
 * bundled skill at runtime rank, ahead of the user-level filesystem skill,
 * while project-level skills still win.
 * @param {any} ctx host context
 * @param {Pick<Console, 'warn'>} [logger]
 * @returns {() => void} disposer
 */
export function armAgentScopedSkill(ctx, logger = ctx.logger ?? console) {
  const registrations = new Map()
  let active = true

  const registerForAgent = (agent) => {
    if (!active || agent === undefined || agent === null || registrations.has(agent)) return
    const dispose = registerBundledSkill(agent.ctx, logger)
    registrations.set(agent, dispose)
  }
  const syncExistingAgents = (targetCtx) => {
    const agents = typeof targetCtx?.get === 'function' ? targetCtx.get('agents') : targetCtx?.agents
    if (agents === undefined || agents === null || typeof agents.list !== 'function') return
    for (const agent of agents.list()) registerForAgent(agent)
  }

  let stopCreated = () => {}
  let stopDisposed = () => {}
  if (typeof ctx.on === 'function') {
    stopCreated = ctx.on('agent/created', ({ agent }) => {
      registerForAgent(agent)
      return undefined
    })
    stopDisposed = ctx.on('agent/disposed', ({ agent }) => {
      const dispose = registrations.get(agent)
      registrations.delete(agent)
      try {
        dispose?.()
      } catch {
        // The Agent scope may already have unwound its own registration.
      }
      return undefined
    })
  }

  syncExistingAgents(ctx)
  if (typeof ctx.inject === 'function') {
    ctx.inject(['agents'], (injected) => {
      syncExistingAgents(injected)
    })
  }

  return () => {
    if (!active) return
    active = false
    stopDisposed()
    stopCreated()
    for (const dispose of [...registrations.values()].reverse()) {
      try {
        dispose()
      } catch {
        // The Agent scope may already have unwound its own registration.
      }
    }
    registrations.clear()
  }
}
