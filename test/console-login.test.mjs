import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const scripts = fileURLToPath(new URL('../skill/proxmox-vm-ops/scripts', import.meta.url))

const probe = `
import os, sys
sys.path.insert(0, ${JSON.stringify(scripts)})
import pve_console as pc

assert pc.console_state('Ubuntu 20.04 LTS Wechat tty1\\n\\nWechat login: ') == 'login'
assert pc.console_state('Password: ') == 'password'
assert pc.console_state('root@Wechat:~# ') == 'shell'
assert pc.console_state('Login incorrect\\nWechat login:') == 'login-failed'
assert pc.console_state('plain output\\n') is None

class Args:
    guest_user = None
    guest_password = None

class Terminal:
    def __init__(self, states):
        self.states = list(states)
        self.writes = []
    def wait_for(self, classify, timeout=5.0):
        text = self.states.pop(0)
        return text, classify(text)
    def write(self, data):
        self.writes.append(data)

os.environ.pop('PVE_GUEST_USER', None)
os.environ.pop('PVE_GUEST_LOGIN_PASSWORD', None)
blocked = pc.login_guest(Terminal(['Wechat login: ']), Args())
assert blocked['ok'] is False and blocked['login_required'] is True

os.environ['PVE_GUEST_USER'] = 'root'
os.environ['PVE_GUEST_LOGIN_PASSWORD'] = 'secret'
t = Terminal(['Wechat login: ', 'Password: ', 'root@Wechat:~# '])
logged_in = pc.login_guest(t, Args())
assert logged_in['ok'] is True and logged_in['logged_in'] is True
assert t.writes == ['root\\r', 'secret\\r']

failed = pc.login_guest(
    Terminal(['Wechat login: ', 'Password: ', 'Login incorrect\\nWechat login: ']),
    Args(),
)
assert failed['ok'] is False and failed['login_failed'] is True
print('console login ok')
`

test('the console script stops at a guest login prompt and supports explicit guest credentials', () => {
  const result = spawnSync('python3', ['-c', probe], {
    encoding: 'utf8',
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
  })
  assert.equal(result.status, 0, result.stderr || result.stdout)
  assert.match(result.stdout, /console login ok/u)
})
