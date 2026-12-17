#!/usr/bin/env python3
"""Control LXC containers and QEMU VMs through the PVE console (termproxy).

Everything here goes through the PVE API with a PVE account — it needs only
`VM.Console` on `/vms/<id>`. No SSH into the guest and no shell on the PVE
host are required, which is the whole point: a `pve`-realm operator has no
Linux rights on the host.

Commands:
  exec <vmid> <command>        run one command inside the guest
  shell <vmid>                 interactive console (line based)
  ssh-status <vmid>            report sshd / listener / root login state
  ssh-enable <vmid>            open SSH for debugging (reversible)
  ssh-disable <vmid>           put SSH back the way it was
  info <vmid>                  kind, addresses, sshd presence

The PVE console is the guest's own console, not a shell. If it displays a
login/password prompt, the script stops instead of feeding commands to the
prompt. Ask the user for the guest credentials (set PVE_GUEST_USER and
PVE_GUEST_LOGIN_PASSWORD) or for another approach; never retry in a loop.

`ssh-enable` records the pre-change state inside the guest under
/root/.pve-ssh-toggle/ so that `ssh-disable` can restore it exactly, even from
a later session. Nothing is invented: the backup is the guest's own
sshd_config.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pve                                    # noqa: E402
import pveterm                                # noqa: E402

STATE_DIR = "/root/.pve-ssh-toggle"
MARK = "# pve-ssh-toggle"


# --------------------------------------------------------------------------
# connection helpers
# --------------------------------------------------------------------------
def client(args) -> pve.PVE:
    host = args.host or os.environ.get("PVE_HOST")
    user = args.user or os.environ.get("PVE_USER")
    password = args.password or os.environ.get("PVE_PASSWORD")
    if not host:
        raise SystemExit("set PVE_HOST (or pass --host)")
    if not user or not password:
        raise SystemExit(
            "PVE console requires user credentials: set PVE_HOST / PVE_USER / PVE_PASSWORD "
            "(or --host/--user/--password). API tokens cannot access VM/CT console endpoints."
        )
    if "!" in user:
        raise SystemExit(
            "PVE console requires a PVE user account such as dsh-0123456789abcdef@pve, "
            "not an API token identity (user@realm!token)."
        )
    c = pve.PVE(host, user, password)
    c.login()
    return c


def node_of(c: pve.PVE, args) -> str:
    if args.node:
        return args.node
    if os.environ.get("PVE_NODE"):
        return os.environ["PVE_NODE"]
    nodes = c.call("/nodes") or []
    if not nodes:
        raise SystemExit("no visible nodes")
    return nodes[0]["node"]


def guest_kind(c: pve.PVE, node: str, vmid: int, explicit: str | None = None) -> str:
    if explicit and explicit != "auto":
        return explicit
    for kind in ("lxc", "qemu"):
        try:
            c.call(f"/nodes/{node}/{kind}/{vmid}/status/current")
            return kind
        except SystemExit:
            continue
    raise SystemExit(f"VMID {vmid} is neither a visible LXC nor a QEMU guest")


def terminal(c: pve.PVE, node: str, vmid: int, kind: str) -> pveterm.GuestTerminal:
    return pveterm.GuestTerminal(c, node, vmid, kind, timeout=25.0)


def run(t: pveterm.GuestTerminal, cmd: str, timeout: float = 30.0) -> tuple[int | None, str]:
    r = t.run(cmd, hard_timeout=timeout)
    return r["rc"], r["output"].strip()


# --------------------------------------------------------------------------
# guest console login
# --------------------------------------------------------------------------
LOGIN_FAILURE = re.compile(r"(?i)\b(login incorrect|authentication failure|sorry, try again)\b")
LOGIN_PROMPT = re.compile(r"(?i)\blogin:\s*$")
PASSWORD_PROMPT = re.compile(r"(?i)\bpassword:\s*$")
SHELL_PROMPT = re.compile(r"[#$>]\s*$")


def console_state(text: str) -> str | None:
    """Classify the last line of a console screen: login, password or shell."""
    if LOGIN_FAILURE.search(text):
        return "login-failed"
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    last = lines[-1]
    if LOGIN_PROMPT.search(last):
        return "login"
    if PASSWORD_PROMPT.search(last):
        return "password"
    if SHELL_PROMPT.search(last):
        return "shell"
    return None


def guest_credentials(args) -> tuple[str | None, str | None]:
    user = args.guest_user or os.environ.get("PVE_GUEST_USER")
    password = args.guest_password or os.environ.get("PVE_GUEST_LOGIN_PASSWORD")
    if password and not user:
        user = "root"
    return user, password


def login_guest(t: pveterm.GuestTerminal, args) -> dict:
    """Log into a guest console when it presents a login prompt.

    Returns ``{"ok": bool, ...}``. Callers must not send commands to the
    console when ``ok`` is false: that is how a login prompt turns into a
    retry loop.
    """
    text, state = t.wait_for(console_state, timeout=3.0)
    base = {"state": state, "output": text}
    if state in (None, "shell"):
        return {"ok": True, **base}
    if state == "login-failed":
        return {"ok": False, "login_required": True, "login_failed": True, **base}
    if state == "password":
        return {"ok": False, "login_required": True, **base}
    user, password = guest_credentials(args)
    if not user or not password:
        return {"ok": False, "login_required": True, **base}

    t.write(f"{user}\r")
    text, state = t.wait_for(console_state, timeout=5.0)
    base = {"state": state, "output": text}
    if state == "shell":
        return {"ok": True, "logged_in": True, **base}
    if state != "password":
        return {"ok": False, "login_required": True, "login_failed": True, **base}

    t.write(f"{password}\r")
    text, state = t.wait_for(console_state, timeout=10.0)
    base = {"state": state, "output": text}
    if state == "shell":
        return {"ok": True, "logged_in": True, **base}
    return {"ok": False, "login_required": True, "login_failed": True, **base}


def login_required_message(login: dict) -> str:
    prefix = "guest console login failed" if login.get("login_failed") else "guest console requires login"
    return (
        f"{prefix}: the command was NOT sent. Ask the user for the guest login "
        "(set PVE_GUEST_USER and PVE_GUEST_LOGIN_PASSWORD), for the user to log in "
        "manually, or for permission to switch the LXC console mode. "
        "Do not retry in a loop."
    )


@contextmanager
def guest_session(args):
    c = client(args)
    node = node_of(c, args)
    kind = guest_kind(c, node, args.vmid)
    with terminal(c, node, args.vmid, kind) as t:
        login = login_guest(t, args)
        yield c, node, kind, t, login


def require_login(args, kind: str, login: dict) -> None:
    if login["ok"]:
        return
    if login.get("output"):
        print(login["output"], file=sys.stderr)
    print(f"[{login_required_message(login)}]", file=sys.stderr)
    raise SystemExit(2)


# --------------------------------------------------------------------------
# ssh provisioning
# --------------------------------------------------------------------------
def ssh_effective(t: pveterm.GuestTerminal) -> dict:
    """The values sshd will actually use.

    The client-side "Permission denied (publickey,password)" message is NOT a
    reliable indicator: `passwordauthentication yes` is the default, so sshd
    advertises password even when PermitRootLogin still forbids it for root.
    Only `sshd -T` tells the truth. It needs /run/sshd to exist, which sshd
    normally creates itself on start.
    """
    # sshd -T refuses to run without its privsep directory. systemd's
    # RuntimeDirectory creates it only while ssh.service is up, so create it for
    # the probe and remove it again if it was not already there — a read-only
    # status check should not leave anything behind.
    _, out = run(t, "d=/run/sshd; made=0; "
                    "[ -d $d ] || { mkdir -p $d; made=1; }; "
                    "sshd -T 2>/dev/null | grep -E "
                    "'^(permitrootlogin|passwordauthentication|"
                    "pubkeyauthentication|kbdinteractiveauthentication)'; "
                    "[ $made = 1 ] && rmdir $d 2>/dev/null; true")
    eff = {}
    for line in out.splitlines():
        if " " in line:
            k, v = line.split(None, 1)
            eff[k] = v.strip()
    return eff


def ssh_state(t: pveterm.GuestTerminal) -> dict:
    _, out = run(t, (
        'echo "SSHD=$(command -v sshd >/dev/null && echo yes || echo no)"; '
        'echo "SVC_ACTIVE=$(systemctl is-active ssh 2>/dev/null)"; '
        'echo "SVC_ENABLED=$(systemctl is-enabled ssh 2>/dev/null)"; '
        'echo "SOCK_ACTIVE=$(systemctl is-active ssh.socket 2>/dev/null)"; '
        'echo "LISTEN=$(ss -lnt 2>/dev/null | grep -c \':22 \')"; '
        'echo "ROOTPW=$(passwd -S root 2>/dev/null | awk \'{print $2}\')"'
    ))
    state = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            state[k.strip()] = v.strip()
    eff = ssh_effective(t)
    state["EFF_PERMITROOTLOGIN"] = eff.get("permitrootlogin", "?")
    state["EFF_PASSWORDAUTH"] = eff.get("passwordauthentication", "?")
    return state


def cmd_ssh_status(args) -> None:
    with guest_session(args) as (_c, node, kind, t, login):
        require_login(args, kind, login)
        st = ssh_state(t)
        _, addrs = run(t, "hostname -I 2>/dev/null || ip -4 -o addr show | awk '{print $4}'")
        st["ADDRESSES"] = " ".join(addrs.split())
        st["KIND"] = kind
        _, restore = run(t, f"test -f {STATE_DIR}/sshd_config.orig && echo yes || echo no")
        st["BASELINE_SAVED"] = restore
    if args.json:
        print(json.dumps(st, indent=2))
        return
    print(f"guest {args.vmid} ({kind})  addresses: {st.get('ADDRESSES','?')}")
    print(f"  sshd binary     : {st.get('SSHD')}")
    print(f"  ssh.service     : active={st.get('SVC_ACTIVE')} enabled={st.get('SVC_ENABLED')}")
    print(f"  ssh.socket      : active={st.get('SOCK_ACTIVE')}")
    print(f"  port 22 listener: {'yes' if st.get('LISTEN','0') != '0' else 'no'}")
    print(f"  root password   : {st.get('ROOTPW')}   (P=set, L=locked, NP=none)")
    print(f"  PermitRootLogin : {st.get('EFF_PERMITROOTLOGIN')}   (effective, from sshd -T)")
    print(f"  PasswordAuth    : {st.get('EFF_PASSWORDAUTH')}   (effective)")
    print(f"  baseline saved  : {st.get('BASELINE_SAVED')}")


def cmd_ssh_enable(args) -> None:
    pw = args.root_password or os.environ.get("PVE_GUEST_PASSWORD")

    with guest_session(args) as (_c, node, kind, t, login):
        require_login(args, kind, login)
        st = ssh_state(t)
        if st.get("SSHD") != "yes":
            raise SystemExit(
                f"no sshd inside guest {args.vmid}; install openssh-server first "
                f"(e.g. `pve_console.py exec {args.vmid} 'apt-get install -y openssh-server'`)")
        _, addrs = run(t, "hostname -I 2>/dev/null")
        addresses = addrs.split()

        # 1. keep a pristine copy of sshd_config (only the first time)
        run(t, f"mkdir -p {STATE_DIR}")
        rc, _ = run(t, f"test -f {STATE_DIR}/sshd_config.orig")
        if rc != 0:
            rc, out = run(t, f"cp -a /etc/ssh/sshd_config {STATE_DIR}/sshd_config.orig && echo saved")
            print(f"[1/5] baseline saved: {out}")
        else:
            print("[1/5] baseline already saved")

        # 2. record service state for a faithful revert
        run(t, f"printf 'SVC_ACTIVE=%s\\nSVC_ENABLED=%s\\nSOCK_ACTIVE=%s\\n' "
               f'"$(systemctl is-active ssh 2>/dev/null)" '
               f'"$(systemctl is-enabled ssh 2>/dev/null)" '
               f'"$(systemctl is-active ssh.socket 2>/dev/null)" > {STATE_DIR}/state')
        print("[2/5] prior service state recorded")

        # 3. allow root login with a password (sshd uses the *first* value,
        #    so rewrite existing directives rather than appending duplicates)
        run(t, "sed -i -E 's|^[#[:space:]]*PermitRootLogin[[:space:]]+.*|PermitRootLogin yes|I' "
               "/etc/ssh/sshd_config")
        run(t, "grep -qiE '^[[:space:]]*PermitRootLogin[[:space:]]+yes' /etc/ssh/sshd_config "
               f"|| printf '\\n{MARK}\\nPermitRootLogin yes\\n' >> /etc/ssh/sshd_config")
        run(t, "sed -i -E 's|^[#[:space:]]*PasswordAuthentication[[:space:]]+.*|PasswordAuthentication yes|I' "
               "/etc/ssh/sshd_config")
        run(t, "grep -qiE '^[[:space:]]*PasswordAuthentication[[:space:]]+yes' /etc/ssh/sshd_config "
               f"|| printf 'PasswordAuthentication yes\\n' >> /etc/ssh/sshd_config")
        print("[3/5] sshd_config: PermitRootLogin yes, PasswordAuthentication yes")

        # 4. credential
        if pw:
            run(t, f"printf 'root:%s\\n' {shell_quote(pw)} | chpasswd")
            print("[4/5] root password set to the supplied value")
        elif st.get("ROOTPW") in ("P", "PS"):
            print("[4/5] root already has a password; keeping it (pass --root-password to set one)")
        else:
            print("[4/5] WARNING: root has no usable password and none was supplied — "
                  "password login will fail. Pass --root-password or PVE_GUEST_PASSWORD.")

        # 5. turn the service on and verify against the effective config
        run(t, "systemctl unmask ssh 2>/dev/null; systemctl enable ssh >/dev/null 2>&1; "
               "systemctl restart ssh 2>/dev/null || systemctl start ssh 2>/dev/null; "
               "systemctl start ssh.socket 2>/dev/null; true")
        _, listen = run(t, "ss -lnt 2>/dev/null | grep -c ':22 '")
        _, active = run(t, "systemctl is-active ssh 2>/dev/null")
        eff = ssh_effective(t)
        print(f"[5/5] ssh.service={active or 'unknown'}  port22_listeners={listen}  "
              f"permitrootlogin={eff.get('permitrootlogin','?')}  "
              f"passwordauthentication={eff.get('passwordauthentication','?')}")
        if eff.get("permitrootlogin") != "yes":
            print("WARNING: sshd still reports permitrootlogin="
                  f"{eff.get('permitrootlogin','?')} — root password login may not work")

        if args.json:
            print(json.dumps({"vmid": args.vmid, "addresses": addresses,
                              "listening": listen not in ("", "0"),
                              "effective": eff}, indent=2))
        else:
            host = next((a for a in addresses if not a.startswith(("127.", "172.", "10."))),
                        addresses[0] if addresses else "<guest-ip>")
            print()
            print(f"SSH is open. Connect with:  ssh root@{host}")
            if not pw:
                print("(password = the guest root password; none was changed)")
            print(f"Remember to close it afterwards:  pve_console.py ssh-disable {args.vmid}")


def cmd_ssh_disable(args) -> None:
    with guest_session(args) as (_c, node, kind, t, login):
        require_login(args, kind, login)
        rc, _ = run(t, f"test -f {STATE_DIR}/sshd_config.orig")
        if rc != 0 and not args.hard:
            raise SystemExit(
                f"no baseline in {STATE_DIR}; refusing to guess. Use --hard to just stop "
                f"ssh (and ssh.socket) without restoring sshd_config.")
        if rc == 0:
            run(t, f"cp -a {STATE_DIR}/sshd_config.orig /etc/ssh/sshd_config")
            print("[1/4] sshd_config restored from the saved baseline")
        else:
            print("[1/4] no baseline; leaving sshd_config untouched")

        run(t, "systemctl restart ssh 2>/dev/null || true")
        print("[2/4] sshd reloaded with the original settings")

        _, state = run(t, f"cat {STATE_DIR}/state 2>/dev/null")
        prior = dict(l.split("=", 1) for l in state.splitlines() if "=" in l)

        if args.hard:
            run(t, "systemctl stop ssh.socket 2>/dev/null; systemctl stop ssh 2>/dev/null; "
                   "systemctl disable ssh >/dev/null 2>&1; true")
            print("[3/4] ssh.service and ssh.socket stopped and disabled (--hard)")
        else:
            want_sock = prior.get("SOCK_ACTIVE") == "active"
            want_svc = prior.get("SVC_ACTIVE") == "active"
            # Restoring these two is order sensitive: starting ssh.service makes
            # systemd stop ssh.socket to free port 22, and vice versa. Bring back
            # whichever one was actually serving before.
            if want_svc:
                run(t, "systemctl stop ssh.socket 2>/dev/null; "
                       "systemctl start ssh 2>/dev/null; true")
                print("[3/4] ssh.service restored to active")
            else:
                run(t, "systemctl stop ssh 2>/dev/null; true")
                print("[3/4] ssh.service restored to inactive (socket activation)")
            if want_sock:
                run(t, "systemctl start ssh.socket 2>/dev/null; true")
                print("[3/4] ssh.socket restored to active (port 22 listening again)")
            else:
                run(t, "systemctl stop ssh.socket 2>/dev/null; true")
                print("[3/4] ssh.socket restored to inactive")
            if prior.get("SVC_ENABLED") == "disabled":
                run(t, "systemctl disable ssh >/dev/null 2>&1; true")

        _, listen = run(t, "ss -lnt 2>/dev/null | grep -c ':22 '")
        eff = ssh_effective(t)
        _, sock = run(t, "systemctl is-active ssh.socket 2>/dev/null")
        print(f"[4/4] port22_listeners={listen}  ssh.socket={sock or '?'}  "
              f"permitrootlogin={eff.get('permitrootlogin','?')} (effective)")
        print()
        if args.hard:
            print("SSH is closed (hard mode): ssh.service and ssh.socket are stopped")
            print("and disabled. Re-open later with `ssh-enable`.")
        else:
            if prior.get("SOCK_ACTIVE") == "active" and listen in ("0", ""):
                print("WARNING: port 22 was listening before and is not now — check ssh.socket")
            print("SSH is back to its previous state. Use `--hard` to leave it closed.")


# --------------------------------------------------------------------------
def shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def cmd_exec(args) -> None:
    with guest_session(args) as (_c, _node, kind, t, login):
        if not login["ok"]:
            result = {
                "rc": None,
                "timed_out": True,
                "output": login.get("output", ""),
                "raw_len": len(login.get("output", "").encode()),
                "vmid": args.vmid,
                "kind": kind,
                "login_required": True,
                "login_failed": bool(login.get("login_failed")),
                "message": login_required_message(login),
            }
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                if result["output"]:
                    print(result["output"])
                print(f"[{result['message']}]", file=sys.stderr)
            sys.exit(2)
        r = t.run(args.command, hard_timeout=args.timeout)
    if args.json:
        print(json.dumps({**r, "vmid": args.vmid, "kind": kind}, indent=2))
    else:
        if r["output"]:
            print(r["output"])
        if r["timed_out"]:
            print("[timed out waiting for the command to finish]", file=sys.stderr)
    sys.exit(0 if r["rc"] == 0 and not r["timed_out"] else (r["rc"] or 1))


def cmd_info(args) -> None:
    row = {}
    with guest_session(args) as (c, node, kind, t, login):
        require_login(args, kind, login)
        for r in c.call("/cluster/resources") or []:
            if r.get("vmid") == args.vmid:
                row = r
        _, out = run(t, "hostname; echo ---; hostname -I 2>/dev/null; echo ---; "
                        "cat /etc/os-release 2>/dev/null | grep -E '^(ID|VERSION_ID)='")
    print(f"vmid   : {args.vmid}  ({kind}, {row.get('status','?')})  name={row.get('name','?')}")
    print(f"node   : {node}")
    for line in out.splitlines():
        print(f"  {line}" if line != "---" else "")


def cmd_shell(args) -> None:
    with guest_session(args) as (_c, _node, kind, t, login):
        require_login(args, kind, login)
        print(f"# console to {kind} {args.vmid}; blank line or Ctrl-D exits", file=sys.stderr)
        t.drain(0.4)
        while True:
            try:
                line = input()
            except EOFError:
                break
            if not line.strip():
                break
            r = t.run(line, hard_timeout=args.timeout)
            if r["output"]:
                print(r["output"])


def main() -> None:
    p = argparse.ArgumentParser(description="PVE guest console / SSH control")
    p.add_argument("--host")
    p.add_argument("--user")
    p.add_argument("--password")
    p.add_argument("--node")
    p.add_argument("--guest-user", help="guest console login user (default: $PVE_GUEST_USER or root when a password is set)")
    p.add_argument("--guest-password", help="guest console login password (prefer $PVE_GUEST_LOGIN_PASSWORD)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--kind", default="auto", choices=["auto", "lxc", "qemu"])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("exec", help="run a command inside the guest")
    s.add_argument("vmid", type=int)
    s.add_argument("command")
    s.add_argument("--timeout", type=float, default=60.0)
    s.set_defaults(func=cmd_exec)

    s = sub.add_parser("shell", help="interactive console")
    s.add_argument("vmid", type=int)
    s.add_argument("--timeout", type=float, default=120.0)
    s.set_defaults(func=cmd_shell)

    s = sub.add_parser("info", help="guest type, name, addresses, OS")
    s.add_argument("vmid", type=int)
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("ssh-status", help="report sshd state inside the guest")
    s.add_argument("vmid", type=int)
    s.set_defaults(func=cmd_ssh_status)

    s = sub.add_parser("ssh-enable", help="open SSH for debugging")
    s.add_argument("vmid", type=int)
    s.add_argument("--root-password", help="set this root password (else keep the existing one)")
    s.set_defaults(func=cmd_ssh_enable)

    s = sub.add_parser("ssh-disable", help="restore the pre-change SSH state")
    s.add_argument("vmid", type=int)
    s.add_argument("--hard", action="store_true",
                   help="also stop and disable ssh + ssh.socket")
    s.set_defaults(func=cmd_ssh_disable)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
