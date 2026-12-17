/**
 * A small, PVE-shaped HTTPS test server. It models the access-control pieces
 * the broker depends on: tickets, API tokens, ACLs, roles, the effective
 * permission intersection of privilege-separated tokens, and token expiry.
 * It is intentionally not a general Proxmox emulator.
 */
import { createServer } from 'node:https'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const VMPRIVS = 'VM.Allocate,VM.Audit,VM.Backup,VM.Clone,VM.Config.CDROM,VM.Config.CPU,VM.Config.Cloudinit,VM.Config.Disk,VM.Config.HWType,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.Console,VM.Migrate,VM.Monitor,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback'

function response(res, status, data, message) {
  const body = status >= 200 && status < 300
    ? { data: data ?? null }
    : { data: null, message: message ?? 'error' }
  const text = JSON.stringify(body)
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.setHeader('content-length', String(Buffer.byteLength(text)))
  res.end(text)
}

async function readBody(req) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

function parseForm(text) {
  const params = new URLSearchParams(text)
  return {
    raw: params,
    get(key) { return params.get(key) ?? undefined },
    has(key) { return params.has(key) },
    split(key) {
      const value = params.get(key) ?? undefined
      if (value === undefined || value === '') return []
      return value.split(',').map((item) => item.trim()).filter(Boolean)
    },
    bool(key) {
      const value = params.get(key) ?? undefined
      return value === '1' || value === 'true' || value === 'yes' || value === 'on'
    },
    int(key) {
      const value = params.get(key) ?? undefined
      return value === undefined || value === '' ? undefined : Number(value)
    },
  }
}

export async function createMockPve() {
  const state = {
    users: new Map([
      ['root@pam', { userid: 'root@pam', password: 'admin-secret', groups: [], enable: 1, expire: 0, comment: 'admin' }],
    ]),
    roles: new Map([
      ['PVEVMAdmin', { roleid: 'PVEVMAdmin', privs: VMPRIVS, special: 1 }],
      ['PVEAuditor', { roleid: 'PVEAuditor', privs: 'Datastore.Audit,Mapping.Audit,Pool.Audit,SDN.Audit,Sys.Audit,VM.Audit', special: 1 }],
      ['PVEVMUser', { roleid: 'PVEVMUser', privs: 'VM.Audit,VM.Backup,VM.Config.CDROM,VM.Config.Cloudinit,VM.Console,VM.PowerMgmt', special: 1 }],
      ['Administrator', { roleid: 'Administrator', privs: 'Permissions.Modify,User.Modify,VM.Allocate,VM.Audit,VM.Console,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback', special: 1 }],
    ]),
    tokens: new Map(),
    acls: [],
    tickets: new Map(),
    nodes: [{
      node: 'pve',
      status: 'online',
      level: '',
      cpu: 0.12,
      maxcpu: 4,
      mem: 2 * 1024 ** 3,
      maxmem: 8 * 1024 ** 3,
      disk: 10 * 1024 ** 3,
      maxdisk: 100 * 1024 ** 3,
      uptime: 123456,
    }],
    resources: [
      {
        id: 'qemu/101', type: 'qemu', vmid: 101, name: 'web', node: 'pve', status: 'running',
        cpu: 0.35, maxcpu: 2, mem: 1.5 * 1024 ** 3, maxmem: 2 * 1024 ** 3,
        disk: 8 * 1024 ** 3, maxdisk: 32 * 1024 ** 3, uptime: 3600,
      },
      {
        id: 'lxc/102', type: 'lxc', vmid: 102, name: 'db', node: 'pve', status: 'stopped',
        cpu: 0, maxcpu: 1, mem: 0, maxmem: 1024 ** 3,
        disk: 2 * 1024 ** 3, maxdisk: 16 * 1024 ** 3, uptime: 0,
      },
      { id: 'storage/pve/local', type: 'storage', storage: 'local', node: 'pve', status: 'available', disk: 20 * 1024 ** 3, maxdisk: 100 * 1024 ** 3, plugintype: 'dir', shared: 0 },
    ],
  }

  function tokenFull(userid, tokenid) {
    return `${userid}!${tokenid}`
  }

  function rolesFor(userid) {
    return new Map([...state.roles].map(([id, role]) => [id, role.privs.split(',').filter(Boolean)]))
  }

  function permissionsForUser(userid) {
    const roles = rolesFor(userid)
    const user = state.users.get(userid)
    const groups = new Set(user?.groups ?? [])
    const map = new Map()
    for (const entry of state.acls) {
      const applies = (entry.type === 'user' && entry.ugid === userid)
        || (entry.type === 'group' && groups.has(entry.ugid))
      if (!applies) continue
      const privileges = roles.get(entry.roleid)
      if (privileges === undefined) continue
      const set = map.get(entry.path) ?? new Set()
      for (const privilege of privileges) set.add(privilege)
      map.set(entry.path, set)
    }
    return map
  }

  function permissionsForToken(token) {
    const roles = rolesFor(token.userid)
    const userPerms = permissionsForUser(token.userid)
    if (!token.privsep) return userPerms
    const tokenPerms = new Map()
    for (const entry of state.acls) {
      if (entry.type !== 'token' || entry.ugid !== tokenFull(token.userid, token.tokenid)) continue
      const privileges = roles.get(entry.roleid)
      if (privileges === undefined) continue
      const set = tokenPerms.get(entry.path) ?? new Set()
      for (const privilege of privileges) set.add(privilege)
      tokenPerms.set(entry.path, set)
    }
    const effective = new Map()
    for (const [path, tokenSet] of tokenPerms) {
      const userSet = userPerms.get(path)
      if (userSet === undefined) continue
      const intersection = new Set([...tokenSet].filter((privilege) => userSet.has(privilege)))
      if (intersection.size > 0) effective.set(path, intersection)
    }
    return effective
  }

  function permissionResponse(map) {
    const data = {}
    for (const [path, privileges] of map) {
      const entry = {}
      for (const privilege of privileges) entry[privilege] = 1
      if (Object.keys(entry).length > 0) data[path] = entry
    }
    return data
  }

  function permissionsForAuth(auth) {
    if (auth.kind === 'token') return permissionsForToken(auth.token)
    return permissionsForUser(auth.userid)
  }

  function authenticate(req) {
    const authorization = req.headers.authorization
    if (typeof authorization === 'string' && authorization.startsWith('PVEAPIToken=')) {
      const value = authorization.slice('PVEAPIToken='.length)
      const separator = value.indexOf('=')
      if (separator <= 0) return undefined
      const full = value.slice(0, separator)
      const secret = value.slice(separator + 1)
      const token = state.tokens.get(full)
      if (token === undefined || token.secret !== secret) return undefined
      const nowSeconds = Math.floor(Date.now() / 1000)
      if (token.expire > 0 && nowSeconds >= token.expire) return undefined
      const user = state.users.get(token.userid)
      if (user === undefined || Number(user.enable) === 0) return undefined
      return { kind: 'token', userid: token.userid, token, tokenFull: full }
    }
    const cookie = req.headers.cookie
    if (typeof cookie === 'string') {
      const match = /(?:^|;\s*)PVEAuthCookie=([^;]+)/.exec(cookie)
      if (match) {
        const ticket = state.tickets.get(match[1])
        if (ticket !== undefined) return { kind: 'ticket', userid: ticket.userid, ticket }
      }
    }
    return undefined
  }

  const server = createServer({
    cert: readFileSync(join(here, 'fixtures', 'cert.pem')),
    key: readFileSync(join(here, 'fixtures', 'key.pem')),
  }, async (req, res) => {
    try {
      const url = new URL(req.url, 'https://localhost')
      const path = url.pathname
      const bodyText = req.method === 'GET' || req.method === 'HEAD' ? '' : await readBody(req)
      const form = parseForm(bodyText)

      if (path === '/api2/json/access/ticket' && req.method === 'POST') {
        const username = form.get('username')
        const password = form.get('password')
        const user = username === undefined ? undefined : state.users.get(username)
        const nowSeconds = Math.floor(Date.now() / 1000)
        if (
          user === undefined
          || user.password !== password
          || Number(user.enable) === 0
          || (Number(user.expire) > 0 && Number(user.expire) <= nowSeconds)
        ) {
          response(res, 401, undefined, 'authentication failure')
          return
        }
        const ticket = `PVE:${randomUUID()}`
        const csrf = randomUUID()
        state.tickets.set(ticket, { userid: username, csrf })
        response(res, 200, { username, ticket, CSRFPreventionToken: csrf, cap: {} })
        return
      }

      if (!path.startsWith('/api2/json/')) {
        response(res, 404, undefined, 'not found')
        return
      }
      const segments = path.slice('/api2/json/'.length).split('/').filter(Boolean).map((part) => decodeURIComponent(part))
      const auth = authenticate(req)
      if (auth === undefined) {
        response(res, 401, undefined, 'authentication failure')
        return
      }
      if (auth.kind === 'ticket') {
        const write = req.method !== 'GET' && req.method !== 'HEAD'
        if (write && req.headers.csrfpreventiontoken !== auth.ticket.csrf) {
          response(res, 401, undefined, 'CSRF token missing or invalid')
          return
        }
      } else if (req.method !== 'GET') {
        response(res, 403, undefined, 'API tokens cannot perform this request')
        return
      }

      if (segments[0] === 'version' && req.method === 'GET') {
        response(res, 200, { version: '8.4.21', release: '8.4', repoid: 'mock' })
        return
      }
      if (segments[0] === 'nodes' && segments.length === 1 && req.method === 'GET') {
        response(res, 200, state.nodes)
        return
      }
      if (segments[0] === 'cluster' && segments[1] === 'resources' && req.method === 'GET') {
        if (auth.userid !== 'root@pam') {
          const permissions = permissionsForAuth(auth)
          response(res, 200, state.resources.filter((resource) =>
            resource.type !== 'qemu' && resource.type !== 'lxc'
            || permissions.get(`/vms/${resource.vmid}`)?.has('VM.Audit')))
        } else {
          response(res, 200, state.resources)
        }
        return
      }
      if (segments[0] === 'cluster' && segments[1] === 'status' && req.method === 'GET') {
        response(res, 200, [
          { type: 'cluster', name: 'pve', quorate: 1, nodes: 1, version: '8.4.21' },
          { type: 'node', name: 'pve', online: 1 },
        ])
        return
      }
      if (segments[0] === 'nodes' && segments[2] && segments[4] === 'status' && segments[5] === 'current' && req.method === 'GET') {
        const kind = segments[2]
        const vmid = Number(segments[3])
        const resource = state.resources.find((item) => item.vmid === vmid && item.type === kind)
        if (resource === undefined) {
          response(res, 404, undefined, 'guest not found')
          return
        }
        if (auth.userid !== 'root@pam') {
          const permissions = permissionsForAuth(auth)
          if (!permissions.get(`/vms/${vmid}`)?.has('VM.Audit')) {
            response(res, 403, undefined, 'Permission check failed (VM.Audit)')
            return
          }
        }
        response(res, 200, {
          vmid,
          name: resource.name,
          status: resource.status,
          type: resource.type,
          maxcpu: resource.maxcpu,
          maxmem: resource.maxmem,
          node: resource.node,
          uptime: 12345,
        })
        return
      }
      if (segments[0] === 'nodes' && segments[2] && segments[4] === 'config' && req.method === 'GET') {
        const kind = segments[2]
        const vmid = Number(segments[3])
        const resource = state.resources.find((item) => item.vmid === vmid && item.type === kind)
        if (resource === undefined) {
          response(res, 404, undefined, 'guest not found')
          return
        }
        if (auth.userid !== 'root@pam') {
          const permissions = permissionsForAuth(auth)
          if (!permissions.get(`/vms/${vmid}`)?.has('VM.Audit')) {
            response(res, 403, undefined, 'Permission check failed (VM.Audit)')
            return
          }
        }
        response(res, 200, { name: resource.name, memory: resource.maxmem / 1024 ** 2 })
        return
      }
      if (segments[0] === 'access' && segments[1] === 'permissions' && req.method === 'GET') {
        if (auth.kind === 'token') {
          response(res, 200, permissionResponse(permissionsForToken(auth.token)))
        } else {
          response(res, 200, permissionResponse(permissionsForUser(auth.userid)))
        }
        return
      }
      if (segments[0] === 'access' && segments[1] === 'roles') {
        if (segments.length === 2 && req.method === 'GET') {
          response(res, 200, [...state.roles.values()])
          return
        }
        if (segments.length === 2 && req.method === 'POST') {
          const roleid = form.get('roleid')
          if (roleid === undefined || roleid === '' || state.roles.has(roleid)) {
            response(res, 400, undefined, 'role already exists or is invalid')
            return
          }
          state.roles.set(roleid, { roleid, privs: form.get('privs') ?? '', special: 0 })
          response(res, 200, null)
          return
        }
        if (segments.length === 3 && req.method === 'GET') {
          const role = state.roles.get(segments[2])
          if (role === undefined) response(res, 404, undefined, 'role does not exist')
          else response(res, 200, role)
          return
        }
      }
      if (segments[0] === 'access' && segments[1] === 'users') {
        if (segments.length === 2 && req.method === 'GET') {
          response(res, 200, [...state.users.values()].map((user) => ({
            userid: user.userid,
            groups: [...(user.groups ?? [])],
            enable: user.enable,
            expire: user.expire,
            comment: user.comment,
          })))
          return
        }
        if (segments.length === 2 && req.method === 'POST') {
          const userid = form.get('userid')
          if (userid === undefined || userid === '' || state.users.has(userid)) {
            response(res, 400, undefined, 'user already exists or is invalid')
            return
          }
          state.users.set(userid, {
            userid,
            password: form.get('password') ?? '',
            groups: form.split('groups'),
            enable: form.has('enable') ? (form.bool('enable') ? 1 : 0) : 1,
            expire: form.int('expire') ?? 0,
            comment: form.get('comment') ?? '',
          })
          response(res, 200, null)
          return
        }
        if (segments.length === 3 && req.method === 'GET') {
          const user = state.users.get(segments[2])
          if (user === undefined) response(res, 404, undefined, 'user does not exist')
          else {
            response(res, 200, {
              userid: user.userid,
              groups: [...(user.groups ?? [])],
              enable: user.enable,
              expire: user.expire,
              comment: user.comment,
            })
          }
          return
        }
        if (segments.length === 3 && req.method === 'PUT') {
          const user = state.users.get(segments[2])
          if (user === undefined) {
            response(res, 404, undefined, 'user does not exist')
            return
          }
          if (form.has('groups')) user.groups = form.split('groups')
          if (form.has('enable')) user.enable = form.bool('enable') ? 1 : 0
          if (form.has('expire')) user.expire = form.int('expire') ?? 0
          if (form.has('comment')) user.comment = form.get('comment') ?? ''
          response(res, 200, null)
          return
        }
        if (segments.length === 3 && req.method === 'DELETE') {
          const userid = segments[2]
          if (!state.users.has(userid)) {
            response(res, 404, undefined, 'user does not exist')
            return
          }
          state.users.delete(userid)
          for (const [full, token] of [...state.tokens]) {
            if (token.userid === userid) state.tokens.delete(full)
          }
          response(res, 200, null)
          return
        }
        if (segments[3] === 'token') {
          const userid = segments[2]
          if (segments.length === 4 && req.method === 'GET') {
            const tokens = [...state.tokens.values()].filter((token) => token.userid === userid).map((token) => ({
              tokenid: token.tokenid,
              privsep: token.privsep,
              expire: token.expire,
              comment: token.comment,
            }))
            response(res, 200, tokens)
            return
          }
          if (segments.length === 5 && req.method === 'POST') {
            const tokenid = segments[4]
            const full = tokenFull(userid, tokenid)
            if (state.tokens.has(full)) {
              response(res, 400, undefined, 'token already exists')
              return
            }
            const secret = randomUUID()
            state.tokens.set(full, {
              userid,
              tokenid,
              secret,
              privsep: form.has('privsep') ? form.bool('privsep') : true,
              expire: form.int('expire') ?? 0,
              comment: form.get('comment') ?? '',
            })
            response(res, 200, { full, value: secret })
            return
          }
          if (segments.length === 5 && req.method === 'GET') {
            const token = state.tokens.get(tokenFull(userid, segments[4]))
            if (token === undefined) response(res, 404, undefined, 'token does not exist')
            else {
              response(res, 200, {
                tokenid: token.tokenid,
                privsep: token.privsep,
                expire: token.expire,
                comment: token.comment,
              })
            }
            return
          }
          if (segments.length === 5 && req.method === 'DELETE') {
            const full = tokenFull(userid, segments[4])
            if (!state.tokens.has(full)) {
              response(res, 404, undefined, 'token does not exist')
              return
            }
            state.tokens.delete(full)
            response(res, 200, null)
            return
          }
        }
      }
      if (segments[0] === 'access' && segments[1] === 'acl') {
        if (req.method === 'GET') {
          response(res, 200, state.acls.map((entry) => ({ ...entry })))
          return
        }
        if (req.method === 'PUT') {
          const path = form.get('path')
          if (path === undefined || path === '') {
            response(res, 400, undefined, 'path is required')
            return
          }
          const roles = form.split('roles')
          const targets = [
            ...form.split('users').map((ugid) => ({ type: 'user', ugid })),
            ...form.split('groups').map((ugid) => ({ type: 'group', ugid })),
            ...form.split('tokens').map((ugid) => ({ type: 'token', ugid })),
          ]
          const deleting = form.bool('delete')
          if (deleting) {
            state.acls = state.acls.filter((entry) => !(
              entry.path === path
              && roles.includes(entry.roleid)
              && targets.some((target) => target.type === entry.type && target.ugid === entry.ugid)
            ))
          } else {
            for (const target of targets) {
              for (const roleid of roles) {
                const exists = state.acls.some((entry) => entry.path === path
                  && entry.roleid === roleid
                  && entry.type === target.type
                  && entry.ugid === target.ugid)
                if (!exists) state.acls.push({ type: target.type, ugid: target.ugid, path, roleid, propagate: 1 })
              }
            }
          }
          response(res, 200, null)
          return
        }
      }
      response(res, 404, undefined, `unsupported mock endpoint: ${req.method} ${path}`)
    } catch (error) {
      response(res, 500, undefined, String(error?.stack ?? error))
    }
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  const port = typeof address === 'object' && address !== null ? address.port : 0

  return {
    port,
    state,
    tokenFull,
    close() {
      server.closeAllConnections?.()
      return new Promise((resolve) => server.close(() => resolve()))
    },
  }
}
