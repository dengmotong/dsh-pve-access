#!/usr/bin/env python3
"""Drive a PVE guest console (termproxy) over WebSocket — stdlib only.

This is the channel that works with a *PVE* account: it needs only
`VM.Console` on `/vms/<id>`, not a Linux login on the host and not SSH into
the guest. PVE proxies a pty (LXC) or the serial console (QEMU), and we speak
its tiny text protocol, captured from the web UI's own WebSocket frames:

    client -> "{user}:{ticket}\\n"   once, right after the upgrade
    server -> binary frames          raw pty bytes
    client -> "1:{cols}:{rows}:"     terminal size
    client -> "0:{n}:{data}"         n bytes of keyboard input, in ONE frame

Verified against PVE 8.4.21.
"""

from __future__ import annotations

import base64
import os
import re
import socket
import ssl
import struct
import time
import urllib.parse

ANSI = re.compile(
    rb"\x1b\[[0-9;?]*[ -/]*[@-~]"         # CSI
    rb"|\x1b\][^\x07\x1b]*(\x07|\x1b\\)"  # OSC
    rb"|\x1b[@-Z\\-_]"                    # other escapes
)

PROMPT_TAIL = re.compile(r"[#$>]\s*$")


def strip_ansi(data: bytes) -> str:
    text = ANSI.sub(b"", data).decode("utf-8", "replace")
    return text.replace("\r\n", "\n").replace("\r", "")


class WebSocket:
    """Minimal RFC6455 client: text/binary frames, ping/pong, fragmentation.

    Incoming bytes accumulate in ``_buf`` and a frame is consumed only once it
    is complete, so a socket timeout mid-frame can never desynchronise the
    stream (which matters because we poll with short timeouts while waiting for
    the pty to go quiet).
    """

    def __init__(self, host: str, port: int, path: str, *, tls=True,
                 headers: dict | None = None, timeout: float = 20.0):
        raw = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        self.sock = raw
        self.timeout = timeout
        self._buf = b""

        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
            f"Origin: https://{host}:{port}",
        ]
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(1)
            if not chunk:
                raise ConnectionError("connection closed during websocket upgrade")
            head += chunk
        status = head.split(b"\r\n", 1)[0].decode("latin-1")
        if "101" not in status:
            raise ConnectionError(f"websocket upgrade failed: {status}")

    # ---- framing ---------------------------------------------------
    def _parse_buffered(self):
        """Return (final, opcode, payload) for a complete buffered frame."""
        buf = self._buf
        if len(buf) < 2:
            return None
        b1, b2 = buf[0], buf[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        pos = 2
        if length == 126:
            if len(buf) < 4:
                return None
            length = struct.unpack("!H", buf[2:4])[0]
            pos = 4
        elif length == 127:
            if len(buf) < 10:
                return None
            length = struct.unpack("!Q", buf[2:10])[0]
            pos = 10
        mask = b""
        if masked:
            if len(buf) < pos + 4:
                return None
            mask = buf[pos:pos + 4]
            pos += 4
        if len(buf) < pos + length:
            return None
        payload = buf[pos:pos + length]
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._buf = buf[pos + length:]
        return fin, opcode, payload

    def _fill(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("websocket closed")
        self._buf += chunk

    def send(self, data: bytes, opcode: int = 0x1) -> None:
        header = bytearray([0x80 | opcode])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        mask = os.urandom(4)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self.send(text.encode(), 0x1)

    def recv(self) -> tuple[int, bytes]:
        payload = b""
        opcode = None
        while True:
            frame = self._parse_buffered()
            if frame is None:
                self._fill()
                continue
            fin, op, data = frame
            if op == 0x8:
                raise ConnectionError("server closed the websocket")
            if op == 0x9:
                self.send(data, 0xA)
                continue
            if op == 0xA:
                continue
            if op != 0x0:
                opcode = op
            payload += data
            if fin:
                return opcode or 0x2, payload

    def set_timeout(self, seconds: float) -> None:
        self.timeout = seconds
        self.sock.settimeout(seconds)

    def close(self) -> None:
        try:
            self.send(b"", 0x8)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


class GuestTerminal:
    """A termproxy session on an LXC container or a QEMU serial console."""

    def __init__(self, pve, node: str, vmid: int, kind: str = "lxc",
                 timeout: float = 25.0):
        self.pve = pve
        self.node = node
        self.vmid = vmid
        self.kind = kind
        self.timeout = timeout
        self.ws = None
        self.port = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()

    def open(self) -> None:
        r = self.pve.call(f"/nodes/{self.node}/{self.kind}/{self.vmid}/termproxy",
                          method="POST")
        ticket, port = r["ticket"], r["port"]
        user = r.get("user") or self.pve.user
        self.port = port
        path = (f"/api2/json/nodes/{self.node}/{self.kind}/{self.vmid}/vncwebsocket"
                f"?port={port}&vncticket={urllib.parse.quote(ticket, safe='')}")
        host = urllib.parse.urlsplit(self.pve.base).hostname
        self.ws = WebSocket(host, 8006, path,
                            headers={"Cookie": f"PVEAuthCookie={self.pve.ticket}"},
                            timeout=self.timeout)
        # The proxy wants "<user>:<vncticket>\n" before anything else.
        self.ws.send_text(f"{user}:{ticket}\n")
        _, data = self.ws.recv()
        if data != b"OK":
            raise ConnectionError(f"console handshake rejected: {data[:80]!r}")
        self.resize(120, 40)

    def resize(self, cols: int, rows: int) -> None:
        self.ws.send_text(f"1:{cols}:{rows}:")

    def write(self, data: str) -> None:
        """Send keyboard input exactly as the pty expects: one frame per chunk."""
        raw = data.encode()
        for i in range(0, len(raw), 1024):
            chunk = raw[i:i + 1024]
            self.ws.send(b"0:%d:" % len(chunk) + chunk, 0x1)

    def drain(self, settle: float = 0.35) -> bytes:
        """Read until the stream has been quiet for `settle` seconds."""
        out = b""
        self.ws.set_timeout(settle)
        try:
            while True:
                try:
                    _, data = self.ws.recv()
                except (socket.timeout, TimeoutError):
                    break
                except ConnectionError:
                    break
                out += data
        finally:
            self.ws.set_timeout(self.timeout)
        return out

    def wait_for(self, classify, timeout: float = 5.0):
        """Read until ``classify(text)`` returns a non-None state.

        ``classify`` receives the ANSI-stripped text accumulated since this
        call started. Returns ``(text, state)``; ``state`` is ``None`` when
        the timeout expires without a recognized state.
        """
        buf = b""
        deadline = time.time() + timeout
        self.ws.set_timeout(min(0.25, timeout))
        try:
            while time.time() < deadline:
                try:
                    _, data = self.ws.recv()
                except (socket.timeout, TimeoutError):
                    continue
                except ConnectionError:
                    break
                buf += data
                text = strip_ansi(buf)
                state = classify(text)
                if state is not None:
                    return text, state
            return strip_ansi(buf), None
        finally:
            self.ws.set_timeout(self.timeout)

    def run(self, command: str, settle: float = 0.35, hard_timeout: float = 30.0) -> dict:
        """Run one command and return {rc, output, raw_len}."""
        token = f"__END_{os.urandom(4).hex()}__"
        self.drain(0.2)                              # swallow the pending prompt
        self.write(f"{command}; echo {token}$?\r")
        buf = b""
        deadline = time.time() + hard_timeout
        marker = token.encode()
        completed = False
        while time.time() < deadline:
            try:
                _, data = self.ws.recv()
            except (socket.timeout, TimeoutError):
                continue
            except ConnectionError:
                break
            buf += data
            if re.search(re.escape(marker) + rb"\d", buf):
                completed = True
                buf += self.drain(settle)            # flush the trailing prompt
                break
        text = strip_ansi(buf)
        rc = None
        m = re.search(re.escape(token) + r"(\d+)", text)
        if m:
            rc = int(m.group(1))
            text = text[:m.start()]
        # The pty echoes our input. Drop the echoed command line and any
        # wrapped remnant: a terminal that wraps a long command splits that
        # echo across lines, so match the sentinel prefix rather than the
        # whole token.
        lines = text.split("\n")
        lines = [ln for ln in lines if "__END_" not in ln]
        while lines and lines[0].strip() == "":
            lines.pop(0)
        if lines:
            idx = lines[0].find(command)
            if idx != -1:
                lines[0] = lines[0][idx + len(command):]
                if lines[0].strip() == "":
                    lines.pop(0)
        while lines and PROMPT_TAIL.search(lines[-1]):
            lines.pop()
        return {
            "rc": rc if completed else None,
            "timed_out": not completed,
            "output": "\n".join(lines),
            "raw_len": len(buf),
        }

    def close(self) -> None:
        if self.ws:
            self.ws.close()
            self.ws = None
