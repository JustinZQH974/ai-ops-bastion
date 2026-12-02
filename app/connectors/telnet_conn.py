"""Pure-socket RFC 854 Telnet Connector compatible with Python 3.12+ (no deprecated telnetlib)."""

import re
import socket
import time
from typing import Any, Dict, Tuple
from app.connectors.base import BaseConnector, ExecutionResult

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _strip_iac_and_negotiate(sock: socket.socket, data: bytes) -> bytes:
    """Filter Telnet IAC sequences and politely refuse option negotiations."""
    clean = bytearray()
    reply = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != IAC:
            clean.append(b)
            i += 1
            continue
        if i + 1 >= n:
            break
        cmd = data[i + 1]
        if cmd == IAC:
            clean.append(IAC)
            i += 2
        elif cmd in (DO, DONT) and i + 2 < n:
            opt = data[i + 2]
            reply.extend([IAC, WONT, opt])
            i += 3
        elif cmd in (WILL, WONT) and i + 2 < n:
            opt = data[i + 2]
            reply.extend([IAC, DONT, opt])
            i += 3
        elif cmd == SB:
            end = data.find(bytes([IAC, SE]), i + 2)
            i = (end + 2) if end != -1 else n
        else:
            i += 2
    if reply:
        try:
            sock.sendall(bytes(reply))
        except OSError:
            pass
    return bytes(clean)


def _read_until(sock: socket.socket, patterns: Tuple[bytes, ...], timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    sock.settimeout(0.4)
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf.extend(_strip_iac_and_negotiate(sock, chunk))
            lower_tail = bytes(buf[-256:]).lower()
            if any(p in lower_tail for p in patterns):
                break
        except socket.timeout:
            if buf and not patterns:
                break
            continue
    return bytes(buf)


class TelnetConnector(BaseConnector):
    protocol = "telnet"

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        host = asset["host"]
        port = int(asset.get("port") or 23)
        username = (credentials.get("username") or "").strip()
        password = credentials.get("password") or ""
        command = (payload.get("command") or "").strip()
        timeout = min(int(payload.get("timeout") or 15), 45)
        extra = asset.get("extra_config") or {}
        prompt_bytes = tuple(
            p.encode("utf-8") for p in extra.get("prompts", ["#", ">", "$", "]"])
        )

        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=min(timeout, 10))
            banner = _read_until(sock, (b"login:", b"username:", b"user:", b"password:") + prompt_bytes, 5.0)
            banner_low = banner.lower()

            if username and any(k in banner_low for k in (b"login:", b"username:", b"user:")):
                sock.sendall((username + "\r\n").encode("utf-8"))
                banner = _read_until(sock, (b"password:", b"passwd:") + prompt_bytes, 5.0)
                banner_low = banner.lower()

            if password and any(k in banner_low for k in (b"password:", b"passwd:")):
                sock.sendall((password + "\r\n").encode("utf-8"))
                post_auth = _read_until(sock, prompt_bytes + (b"incorrect", b"failed", b"denied"), 5.0)
                if any(err in post_auth.lower() for err in (b"login incorrect", b"authentication failed", b"access denied")):
                    elapsed = int((time.perf_counter() - t0) * 1000)
                    return ExecutionResult(False, 401, "", "Telnet 认证失败：用户名或密码错误", elapsed)

            disable_paging = extra.get("disable_paging_cmd")
            if disable_paging:
                sock.sendall((disable_paging.strip() + "\r\n").encode("utf-8"))
                _read_until(sock, prompt_bytes, 2.5)

            sock.sendall((command + "\r\n").encode("utf-8"))
            raw_out = _read_until(sock, prompt_bytes, float(timeout))
            text = ANSI_RE.sub("", raw_out.decode("utf-8", errors="replace")).strip()
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(True, 0, text, "", elapsed)
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"Telnet 连接或执行异常: {exc}", elapsed)
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        extra = asset.get("extra_config") or {}
        probe_cmd = extra.get("probe_cmd") or "display version"
        return self.execute(asset, credentials, {"command": probe_cmd, "timeout": 8})
