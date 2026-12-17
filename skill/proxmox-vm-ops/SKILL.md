---
name: proxmox-vm-ops
description: Manage a Proxmox VE host and its guests — list/query LXC containers and QEMU VMs, power and snapshots, run commands inside a guest through the PVE console (termproxy) with no Linux account on the host, and temporarily enable/disable SSH for debugging. Use when the user asks to operate a PVE server, get a shell inside an LXC/VM, or open and close SSH access to one.
---

# Proxmox VE operations (LXC + QEMU)

Three channels. Prefer the API for repeatable work, the console when you need
to run commands inside a guest, and the browser when the user wants to see the
GUI or when only a graphical console exists.

| Channel | Use for | Needs |
| --- | --- | --- |
| REST API (`scripts/pve.py`) | status, config, power, snapshots, RRD | `VM.*` on `/vms/<id>` |
| Guest console (`scripts/pve_console.py`) | run commands inside LXC/VM, temp SSH | `VM.Console` on `/vms/<id>` |
| browser-skill (`bsk`) | GUI navigation, noVNC, screenshots | a connected browser |

The first two are the important ones for a **PVE-only account**: an operator
with a `pve`-realm login has no Linux account on the host and no SSH into the
guests, but `VM.Console` is enough to get a root shell inside a container.

## Configuration

```bash
export PVE_HOST=192.168.1.102      # host or full https URL
export PVE_USER=your-user@pve      # user@realm — the realm is part of the name
export PVE_PASSWORD='<password>'
export PVE_NODE=pve                # optional; defaults to the first visible node
```

Never write credentials into files you commit.

## Temporary PVE user from `dsh-pve-access`

A conversation that the user approved in the `dsh-pve-access` plugin receives
these environment variables. They identify a temporary PVE user that exists
only for this conversation's approved VM ids, permission level and expiry.

```bash
export PVE_HOST=https://192.168.1.102:8006
export PVE_USER='dsh-1a2b3c4d5e6f7a8b@pve'
export PVE_PASSWORD='<temporary-password>'
export PVE_VERIFY=0
```

Both `pve.py` and `pve_console.py` authenticate with the PVE user name and
password, then use PVE's short-lived login ticket. At `manage` level the
temporary user includes `VM.Console`, so `pve_console.py` can open termproxy/VNC
consoles. The `read` and `operate` levels remain REST-only. Pass the values
inline for the command that needs them; do not write them into workspace files.
The account is deleted when the grant is revoked or expires.

## Guest inventory and lifecycle — `pve.py`

Handles both guest types; `--kind` defaults to `auto` (probes `lxc`, then `qemu`).

```bash
python3 scripts/pve.py ls                       # LXC and QEMU together
python3 scripts/pve.py ls --kind lxc
python3 scripts/pve.py status 117               # works for LXC and QEMU
python3 scripts/pve.py config 117
python3 scripts/pve.py snaps 117
python3 scripts/pve.py rrd 117 --timeframe day
python3 scripts/pve.py raw /cluster/resources
```

`monitor` and `vnc` are QEMU-only and say so instead of failing obscurely.

### Power and snapshot actions — confirm first

These interrupt or change a running workload. Say what you intend and get an
explicit yes before running them.

```bash
python3 scripts/pve.py shutdown 117 --timeout 60   # graceful
python3 scripts/pve.py stop 117                    # hard power off
python3 scripts/pve.py start 117
python3 scripts/pve.py snapshot 117 before-change -d "pre upgrade"
python3 scripts/pve.py rollback 117 before-change --yes   # refuses without --yes
```

They return a task UPID, not the result. Poll it:

```bash
python3 scripts/pve.py raw "/nodes/pve/tasks/<UPID>/status"
```

## Console control — `pve_console.py`

Runs commands inside a guest through PVE's own console proxy (`termproxy`).
This is the channel for a PVE-only account: LXC gets a pty into the container,
QEMU gets its serial console. It does not give a host shell and does not need
SSH; the guest console may still ask for the guest's own login.

```bash
python3 scripts/pve_console.py info 117          # kind, name, addresses, OS
python3 scripts/pve_console.py exec 117 'uptime'
python3 scripts/pve_console.py exec 117 'systemctl is-active ssh'
python3 scripts/pve_console.py shell 117         # line-based interactive
```

`exec` prints the command's output and exits with its status (0 ok, non-zero
failed, non-zero if it timed out). `--json` returns
`{rc, output, timed_out, login_required, message}`; a guest login prompt sets
`login_required: true` and exits 2 without sending the command.

Caveats worth knowing:

- **LXC**: always available while the container runs.
- **QEMU**: `termproxy` needs a serial device. Check with
  `pve.py config <vmid>` for a `serial0`; if there is none, the console proxy
  refuses. Options are to add `serial0: socket` (a hardware change — confirm
  with the user first) or fall back to the noVNC keyboard route in the GUI
  section. Without either, there is no text channel into the VM.
- Output is a pty stream, so it is scrubbed of ANSI escapes and the echoed
  command line; it is not byte-exact for binary payloads.

### Guest login prompt — stop and ask the user, never loop

The PVE console is the guest's console, not a host shell. An LXC's default
`cmode=tty` attaches the container's tty1/getty, and a QEMU serial console can
also show a login prompt. With `cmode=tty`, `pve_console.py exec` cannot run a
command until someone logs into the guest; sending commands at the login prompt
just gets `Login incorrect` or a timeout.

**The moment you see a login/password prompt, stop.** Signals are
`login_required: true` from `pve_console.py`, output ending in `login:` /
`Password:` / `Login incorrect`, or a timed-out command whose output is a
login prompt. Do not retry the command, try variants, or guess/brute-force
credentials; repeated attempts can lock the guest account and waste turns.

Ask the user once (use `ask_user_question` when available) and wait. Explain
the situation and offer these choices:

1. **Provide guest login credentials.** Then run the same command with
   `PVE_GUEST_USER` (user name; defaults to `root` when only a password is
   given) and `PVE_GUEST_LOGIN_PASSWORD` set in the environment:

   ```bash
   PVE_GUEST_USER=root PVE_GUEST_LOGIN_PASSWORD='<from the user>' \
     python3 scripts/pve_console.py exec 117 'uptime'
   ```

   Do not write the guest password into a file. The console script logs in
   only when it actually sees a login prompt. These are **guest** credentials
   and are different from the temporary PVE user (`PVE_USER`/`PVE_PASSWORD`).
   If login fails once, report it and ask the user again; do not retry in a
   loop.

2. **The user logs in manually.** Let the user operate in the PVE Web UI
   Console. Do not assume their login also logs in the agent's next
   `pve_console.py` session. Stop automatic retries and wait for the user's
   decision; if they want you to continue, use option 1 or 3.

3. **Switch an LXC to console shell mode (only with explicit approval).**
   Setting `cmode=shell` makes the PVE console attach directly to a root shell
   in the container, without a guest login. This modifies the container
   configuration — it needs `VM.Config.Options` (available at `manage` level) —
   and normally needs a restart before it takes effect. Confirm with the user
   first because it interrupts the container, and treat the resulting root
   console as a security-sensitive change:

   ```bash
   python3 scripts/pve.py raw /nodes/<node>/lxc/<vmid>/config \
     --method PUT --data 'cmode=shell'
   python3 scripts/pve.py reboot <vmid>     # confirm the restart first
   ```

   Restore `cmode=tty` (and restart) when the task no longer needs it, or if
   the user declines to keep shell mode. QEMU has no `cmode` equivalent; use
   option 1 or 2 (or noVNC for a human) there.

If the user says they will handle it themselves, stop and do not keep probing
or retrying. Never start another attempt while the user's decision is pending.

### Protocol (if you need to reimplement it)

Captured from the web UI against PVE 8.4.21 and implemented in `pveterm.py`:

```
POST /nodes/<node>/{lxc|qemu}/<vmid>/termproxy        -> {ticket, port, user}
WS   /api2/json/nodes/<node>/{lxc|qemu}/<vmid>/vncwebsocket?port=..&vncticket=..
     client -> text   "{user}:{ticket}\n"     once, right after the upgrade
     server -> binary "OK"
     client -> text   "1:{cols}:{rows}:"      terminal size
     client -> text   "0:{n}:{data}"          n bytes of input, in ONE frame
     server -> binary                          raw pty bytes
```

The ticket must be URL-encoded in the query string but sent verbatim in the
first frame. Each input chunk is a single frame; splitting the length prefix
and the payload across frames corrupts the stream.

## Temporary SSH — `pve_console.py ssh-enable / ssh-disable`

Typical debug loop: no SSH → enter through the PVE console → open SSH → debug
with real tooling → close it again. `ssh-enable` saves the guest's own
`sshd_config` to `/root/.pve-ssh-toggle/` **before** touching anything, plus the
prior systemd state, so `ssh-disable` can restore it exactly — even from a
later session.

```bash
# 1. see what is there now (read-only)
python3 scripts/pve_console.py ssh-status 117

# 2. open it; passes the existing root password through, or set one
python3 scripts/pve_console.py ssh-enable 117
python3 scripts/pve_console.py ssh-enable 117 --root-password 'temp-...'

# 3. debug over SSH
ssh root@192.168.1.117

# 4. close it — restores config, listener and service state
python3 scripts/pve_console.py ssh-disable 117
python3 scripts/pve_console.py ssh-disable 117 --hard   # also stop+disable ssh
```

What `ssh-enable` changes: `PermitRootLogin yes` and
`PasswordAuthentication yes` in `/etc/ssh/sshd_config`, `systemctl enable ssh`,
and a restart. The root password is **only** changed if you pass
`--root-password` (or `PVE_GUEST_PASSWORD`).

Safety rules for this section:

- Opening root password login is a real security change. Keep the window short,
  and prefer `--hard` when the goal is "closed afterwards".
- Prefer a temporary key over a password when you can: append the pubkey to
  `/root/.ssh/authorized_keys` via `exec`, use it, then delete that line. The
  skill was validated that way.
- `ssh-disable` without a baseline refuses to guess; it only acts with `--hard`
  or when `/root/.pve-ssh-toggle/sshd_config.orig` exists.
- `/root/.pve-ssh-toggle/` stays behind as the restore point. It contains no
  secrets (the shadow file is untouched) — remove it once you no longer need
  the baseline.

### Verify with the *effective* config, not the client

`ssh root@host` printing `Permission denied (publickey,password)` does **not**
mean password login is on: `passwordauthentication yes` is the default, so sshd
lists `password` even while `PermitRootLogin` still forbids it for root. The
authoritative check is inside the guest:

```bash
python3 scripts/pve_console.py exec 117 "sshd -T | grep -E '^(permitrootlogin|passwordauthentication)'"
```

`ssh-status` reports these effective values. Note `sshd -T` needs `/run/sshd`
to exist; the helper creates it first.

## Permission model — check this before blaming the tool

PVE ACLs are path-scoped. An account granted privileges on `/vms/<id>` has
**no** node-level rights:

- `GET /nodes/<node>/status` → **403** `Permission check failed (..., Sys.Audit)`
- `/nodes/<node>/storage` → `[]` (empty, not an error)
- GUI node view shows only Search / Task History / Subscription
- node row in the resource grid shows `-` for CPU and memory

Read the real boundary instead of guessing:

```bash
python3 scripts/pve.py raw /access/permissions
```

Node-level work (host shell, storage admin, network config) needs
`Sys.Audit` / `Sys.Modify` on `/nodes/<node>` — an ACL change in
Datacenter → Permissions, not something the API can grant itself. A VM-only
account can still fully operate its guests through the console channel above,
which is usually the point.

## Web GUI via browser-skill

Load the `browser-skill` skill first. PVE specifics:

### Bringing the browser up

The extension and the CLI must speak the **same protocol major version**. A
mismatch shows in `bsk logs` as `kicked: protocol major mismatch (peer=2.0,
local=1.9)` and `bsk browsers` stays empty even though the extension is loaded.
Build the extension from the tag matching the installed CLI:

```bash
bsk --version                                  # e.g. 0.5.0
git -C /opt/browserskill fetch --depth 1 origin refs/tags/cli-v0.5.0
git -C /opt/browserskill checkout FETCH_HEAD
pnpm -C /opt/browserskill install --frozen-lockfile
pnpm -C /opt/browserskill --filter @browser-skill/extension build   # → dist/chrome-mv3
```

Then `scripts/start-browser.sh` (safe to re-run) and `bsk doctor` → want
`extension connected = 1 browser(s)`. Chrome needs
`--ignore-certificate-errors` for the self-signed PVE certificate, and the same
`--user-data-dir` to keep the PVE cookie.

### Login

The **Realm** combo defaults to `Linux PAM standard authentication`. A `pve`
realm account cannot log in until it is switched to
`Proxmox VE authentication server`. The username goes in without `@realm`.

Deep links reach a panel directly:

```text
https://<host>:8006/#v1:0:=lxc%2F117:8::::::      # LXC 117
https://<host>:8006/#v1:0:=qemu%2F206:8::::::     # VM 206
```

This beats clicking the resource tree, which PVE re-renders on a timer and
which invalidates refs mid-interaction.

### Cooperation context

When bsk answers `This action requires the context returned by the latest
cooperate sync`, sync and pass the **top-level** `observation_id` (not
`observation.observation_id`) plus `context_id`:

```bash
SYNC=$(bsk cooperate sync --session "$SID" --json)
OBS=$(echo "$SYNC" | python3 -c 'import json,sys;print(json.load(sys.stdin)["observation_id"])')
CTX=$(echo "$SYNC" | python3 -c 'import json,sys;print(json.load(sys.stdin)["context_id"])')
bsk click --session "$SID" --context "$CTX" --observation "$OBS" --ref @e12
```

### Console in the GUI

The left config menu **Console** opens noVNC inline for a VM and an xterm for an
LXC. The toolbar **Console** button opens a separate window — same label,
different control, so match the label exactly. noVNC renders inside an iframe
(`?console=kvm&vmid=...&novnc=1`); click the canvas before sending keys.

## Troubleshooting

**`VM/CT <id> - Console — Error: connection timed out`** is usually not a fault.
`POST .../vncproxy` only issues a ticket; if no WebSocket attaches within ~10s
the task records a timeout. Compare durations: exactly ~10s = nobody attached;
18–24s = a real session.

**`systemctl restart ssh` silently kills `ssh.socket`.** They both want port 22:
starting `ssh.service` makes systemd stop the socket, and stopping the service
afterwards leaves nothing listening. Restore the two units **in the right
order** (whichever was serving before), then re-check the listener — that is
what `ssh-disable` does.

**`sshd -T` fails with `Missing privilege separation directory: /run/sshd`.**
Create it (`mkdir -p /run/sshd`) or run through `ssh-status`, which does.

**`fixme: no color definition` / HTTP 500 on `/nodes/<node>/qemu/<id>/rrd`** —
use `/rrddata` instead.

**Self-signed certificate** — API calls use `verify=False` by default; a browser
needs `--ignore-certificate-errors` or navigation fails with
`ERR_CERT_AUTHORITY_INVALID`.

**"No Guest Agent configured"** — the VM lacks `qemu-guest-agent`, so the GUI
cannot show the guest IP. Install it in the guest plus
`qm set <id> --agent enabled=1`, then restart the guest.
