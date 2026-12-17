#!/usr/bin/env python3
"""Proxmox VE REST API CLI — one file, stdlib only.

Configuration (env vars, or matching flags on each subcommand):
  PVE_HOST      192.168.1.102            host or https URL
  PVE_USER      your-user@pve            user@realm
  PVE_PASSWORD  <password>               password
  PVE_API_TOKEN user@realm!token=secret  optional legacy API token (REST only)
  PVE_NODE      pve                      default node name (optional)

The dsh-pve-access plugin provides a temporary PVE user through
PVE_USER/PVE_PASSWORD; it does not issue API tokens. When PVE_USER itself
contains `!` (for example `user@pve!token`) and PVE_PASSWORD is the token
secret, the client still uses API-token authentication for REST calls.
PVE API tokens cannot open the VM/node console endpoints; use pve_console.py
only with a PVE user password.

Examples:
  pve.py ls
  pve.py status 206
  pve.py shutdown 207 --timeout 60
  pve.py snapshot 206 before-upgrade -d "pre kernel upgrade"
  pve.py rrd 206 --timeframe day
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PORT = 8006


def _base(host: str) -> str:
    if not host.startswith(("http://", "https://")):
        host = f"https://{host}"
    if ":" not in host.split("//", 1)[1]:
        host = f"{host}:{DEFAULT_PORT}"
    return host.rstrip("/") + "/api2/json"


class PVE:
    def __init__(self, host: str, user: str, password: str, verify: bool = False,
                 api_token: str | None = None):
        self.base = _base(host)
        self.user = user
        self.password = password
        self.api_token = None
        self.ctx = ssl.create_default_context()
        if not verify:
            # PVE ships a self-signed certificate by default.
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.ticket = None
        self.csrf = None
        token = api_token
        if not token and user and "!" in user and password:
            token = f"{user}={password}"
        if token:
            if "=" not in token:
                raise SystemExit(
                    "API token must be USER@REALM!TOKENID=SECRET "
                    "(set PVE_API_TOKEN or use a token-style PVE_USER/PVE_PASSWORD)"
                )
            full, secret = token.split("=", 1)
            if not full or not secret:
                raise SystemExit("API token must contain both the token id and the secret")
            self.api_token = (full, secret)
            self.user = full

    def login(self) -> None:
        if self.api_token is not None:
            # API tokens are stateless and do not use a ticket.
            return
        data = urllib.parse.urlencode(
            {"username": self.user, "password": self.password}
        ).encode()
        req = urllib.request.Request(
            f"{self.base}/access/ticket", data=data, method="POST"
        )
        with urllib.request.urlopen(req, context=self.ctx, timeout=20) as r:
            payload = json.load(r)["data"]
        self.ticket = payload["ticket"]
        self.csrf = payload["CSRFPreventionToken"]

    def call(self, path: str, method: str = "GET", params=None, data=None):
        if self.api_token is None and self.ticket is None:
            self.login()
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=body, method=method)
        if self.api_token is not None:
            full, secret = self.api_token
            req.add_header("Authorization", f"PVEAPIToken={full}={secret}")
        else:
            req.add_header("Cookie", f"PVEAuthCookie={self.ticket}")
            if method != "GET":
                req.add_header("CSRFPreventionToken", self.csrf)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=90) as r:
                return json.load(r).get("data")
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise SystemExit(f"HTTP {e.code} {method} {path}\n{detail}")


def client_from_args(a) -> PVE:
    host = a.host or os.environ.get("PVE_HOST")
    user = a.user or os.environ.get("PVE_USER")
    pwd = a.password or os.environ.get("PVE_PASSWORD")
    token = getattr(a, "token", None) or os.environ.get("PVE_API_TOKEN")
    verify = bool(getattr(a, "verify", False)) or os.environ.get("PVE_VERIFY", "").lower() in ("1", "true", "yes")
    if token:
        if not host:
            raise SystemExit("missing host: set PVE_HOST (or pass --host)")
        return PVE(host, user or "", pwd or "", verify=verify, api_token=token)
    if not (host and user and pwd):
        raise SystemExit(
            "missing credentials: set PVE_HOST / PVE_USER / PVE_PASSWORD "
            "(or pass --host --user --password)"
        )
    return PVE(host, user, pwd, verify=verify)


def node_of(a, pve: PVE) -> str:
    if getattr(a, "node", None):
        return a.node
    env = os.environ.get("PVE_NODE")
    if env:
        return env
    nodes = pve.call("/nodes") or []
    if not nodes:
        raise SystemExit("no nodes visible to this account")
    return nodes[0]["node"]


def dump(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def guest_path(pve: PVE, node: str, vmid, explicit: str | None = None) -> str:
    """Return /nodes/<node>/<lxc|qemu>/<vmid> after confirming the guest exists.

    PVE exposes LXC and QEMU under different paths, so every per-guest command
    needs the right one; guessing "qemu" silently breaks on container-only hosts.
    """
    kinds = [explicit] if explicit and explicit != "auto" else ["lxc", "qemu"]
    for kind in kinds:
        try:
            pve.call(f"/nodes/{node}/{kind}/{vmid}/status/current")
            return f"/nodes/{node}/{kind}/{vmid}"
        except SystemExit:
            continue
    raise SystemExit(f"VMID {vmid} is not a visible LXC container or QEMU VM")


def main() -> None:
    p = argparse.ArgumentParser(description="Proxmox VE API CLI")
    p.add_argument("--host", help="PVE host (default $PVE_HOST)")
    p.add_argument("--user", help="user@realm (default $PVE_USER)")
    p.add_argument("--password", help="password (default $PVE_PASSWORD)")
    p.add_argument("--token", help="API token USER@REALM!TOKENID=SECRET (default $PVE_API_TOKEN)")
    p.add_argument("--node", help="node name (default $PVE_NODE or first node)")
    p.add_argument("--kind", default="auto", choices=["auto", "lxc", "qemu"],
                   help="guest type; auto probes lxc then qemu")
    p.add_argument("--verify", action="store_true", help="verify TLS certificate")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, help_text):
        s = sub.add_parser(name, help=help_text)
        return s

    add("ls", "list VMs (cluster resources)")
    add("nodes", "list nodes")
    add("tasks", "recent tasks").add_argument("--limit", type=int, default=15)
    add("nextid", "next free VMID")

    for name, helptext in [
        ("status", "current VM status"),
        ("config", "VM configuration"),
        ("snaps", "list snapshots"),
    ]:
        s = add(name, helptext)
        s.add_argument("vmid")

    for name, helptext in [
        ("start", "start VM"),
        ("stop", "stop VM (hard power off)"),
        ("shutdown", "graceful ACPI shutdown"),
        ("reboot", "reboot VM"),
    ]:
        s = add(name, helptext)
        s.add_argument("vmid")
        s.add_argument("--timeout", type=int, default=None,
                       help="shutdown/stop timeout seconds")

    s = add("snapshot", "create a snapshot")
    s.add_argument("vmid")
    s.add_argument("name")
    s.add_argument("-d", "--description", default="")
    s.add_argument("--vmstate", action="store_true", help="include RAM state")

    s = add("rollback", "roll back to a snapshot")
    s.add_argument("vmid")
    s.add_argument("name")
    s.add_argument("--yes", action="store_true", help="skip confirmation")

    s = add("monitor", "send a QEMU monitor command (read-only ones are safe)")
    s.add_argument("vmid")
    s.add_argument("command")

    s = add("rrd", "performance data")
    s.add_argument("vmid")
    s.add_argument("--timeframe", default="hour",
                   choices=["hour", "day", "week", "month", "year"])

    s = add("vnc", "get a noVNC console ticket")
    s.add_argument("vmid")

    s = add("raw", "call an arbitrary API path")
    s.add_argument("path")
    s.add_argument("--method", default="GET")
    s.add_argument("--data", default=None, help="urlencoded body, e.g. a=1&b=2")

    a = p.parse_args()
    pve = client_from_args(a)

    if a.cmd == "ls":
        rows = [r for r in (pve.call("/cluster/resources") or [])
                if r.get("type") in ("qemu", "lxc")]
        if a.kind != "auto":
            rows = [r for r in rows if r.get("type") == a.kind]
        for r in sorted(rows, key=lambda x: x.get("vmid", 0)):
            print(f"{r.get('vmid'):>5}  {r.get('type'):5} {r.get('name',''):20} "
                  f"{r.get('status',''):9} node={r.get('node')}  "
                  f"cpu={r.get('maxcpu')}  mem={(r.get('maxmem') or 0) / 2**30:.1f}GiB")
        return

    if a.cmd == "nodes":
        dump(pve.call("/nodes"))
        return

    if a.cmd == "tasks":
        node = node_of(a, pve)
        dump(pve.call(f"/nodes/{node}/tasks", params={"limit": a.limit}))
        return

    if a.cmd == "nextid":
        print(pve.call("/cluster/nextid"))
        return

    node = None
    if hasattr(a, "vmid"):
        node = node_of(a, pve)
        q = guest_path(pve, node, a.vmid, getattr(a, "kind", None))

    if a.cmd == "status":
        dump(pve.call(f"{q}/status/current"))
    elif a.cmd == "config":
        dump(pve.call(f"{q}/config"))
    elif a.cmd == "snaps":
        dump([{k: v for k, v in s.items() if k != "digest"}
              for s in (pve.call(f"{q}/snapshot") or [])])
    elif a.cmd in ("start", "stop", "shutdown", "reboot"):
        data = {}
        if a.timeout is not None and a.cmd != "start" and a.cmd != "reboot":
            data["timeout"] = a.timeout
        dump({"task": pve.call(f"{q}/status/{a.cmd}", method="POST", data=data or None)})
    elif a.cmd == "snapshot":
        data = {"snapname": a.name}
        if a.description:
            data["description"] = a.description
        if a.vmstate:
            data["vmstate"] = 1
        dump({"task": pve.call(f"{q}/snapshot", method="POST", data=data)})
    elif a.cmd == "rollback":
        if not a.yes:
            raise SystemExit("refusing to roll back without --yes")
        dump({"task": pve.call(f"{q}/snapshot/{a.name}/rollback", method="POST")})
    elif a.cmd == "monitor":
        if "/lxc/" in q:
            raise SystemExit("QEMU monitor does not exist for LXC containers; "
                             "use `pve_console.py exec <vmid> ...` to run commands instead")
        dump(pve.call(f"{q}/monitor", method="POST", data={"command": a.command}))
    elif a.cmd == "rrd":
        dump(pve.call(f"{q}/rrddata", params={"timeframe": a.timeframe, "cf": "AVERAGE"}))
    elif a.cmd == "vnc":
        if "/lxc/" in q:
            raise SystemExit("noVNC is for QEMU VMs; for an LXC console use "
                             "`pve_console.py exec <vmid> ...` or `pve_console.py shell <vmid>`")
        r = pve.call(f"{q}/vncproxy", method="POST", data={"websocket": 1})
        dump({k: r.get(k) for k in ("port", "user", "cert", "upid")} | {
            "ticket_len": len(r.get("ticket", "")),
            "note": "ticket is consumed by the web UI; a bare call logs "
                    "'connection timed out' after ~10s if no WebSocket attaches",
        })
    elif a.cmd == "raw":
        data = dict(urllib.parse.parse_qsl(a.data)) if a.data else None
        dump(pve.call(a.path, method=a.method, data=data))
    else:  # pragma: no cover
        raise SystemExit(f"unknown command {a.cmd}")


if __name__ == "__main__":
    main()
