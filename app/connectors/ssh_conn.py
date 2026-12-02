"""SSH Connector supporting both Linux exec_command and Network/Security interactive shell."""

import io
import re
import time
from typing import Any, Dict
import paramiko
from app.connectors.base import BaseConnector, ExecutionResult

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _load_pkey(key_pem: str, passphrase: str | None = None) -> paramiko.PKey:
    key_classes = [
        paramiko.RSAKey,
        paramiko.Ed25519Key,
        paramiko.ECDSAKey,
    ]
    last_err: Exception | None = None
    for cls in key_classes:
        try:
            return cls.from_private_key(io.StringIO(key_pem), password=passphrase or None)
        except Exception as exc:
            last_err = exc
    raise ValueError(f"无法解析 SSH 私钥: {last_err}")


class SSHConnector(BaseConnector):
    protocol = "ssh"

    def _connect(self, asset: Dict[str, Any], credentials: Dict[str, Any], timeout: int = 12) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        host = asset["host"]
        port = int(asset.get("port") or 22)
        username = credentials.get("username") or "root"
        password = credentials.get("password")
        private_key = credentials.get("private_key")
        passphrase = credentials.get("passphrase")

        connect_kwargs: Dict[str, Any] = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": timeout,
            "banner_timeout": timeout,
            "auth_timeout": timeout,
            "look_for_keys": False,
            "allow_agent": False,
        }
        if private_key:
            connect_kwargs["pkey"] = _load_pkey(private_key, passphrase)
        else:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        return client

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        command = (payload.get("command") or "").strip()
        timeout = min(int(payload.get("timeout") or 25), 60)
        extra = asset.get("extra_config") or {}
        ssh_mode = extra.get("ssh_mode", "exec")  # 'exec' for Linux, 'shell' for switches/firewalls

        # Ensure Linux ping always terminates if agent omitted -c
        if ssh_mode == "exec" and re.match(r"^ping\s+(?!.*-c\s+\d+)", command):
            command = f"ping -c 4 {command[4:].strip()}"

        client = None
        try:
            client = self._connect(asset, credentials, timeout=min(timeout, 15))
            if ssh_mode == "shell":
                chan = client.invoke_shell(width=200, height=1000)
                chan.settimeout(timeout)
                time.sleep(0.5)
                if chan.recv_ready():
                    chan.recv(65535)

                # Disable pagination on common network/security OS if configured
                disable_paging = extra.get("disable_paging_cmd")
                if disable_paging:
                    chan.send(disable_paging.strip() + "\n")
                    time.sleep(0.4)
                    if chan.recv_ready():
                        chan.recv(65535)

                chan.send(command + "\n")
                buf = bytearray()
                idle_Wait = 0.0
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if chan.recv_ready():
                        chunk = chan.recv(32768)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        idle_Wait = 0.0
                    else:
                        time.sleep(0.2)
                        idle_Wait += 0.2
                        if buf and idle_Wait >= 1.2:
                            break
                chan.close()
                raw_text = ANSI_ESCAPE_RE.sub("", buf.decode("utf-8", errors="replace"))
                elapsed = int((time.perf_counter() - t0) * 1000)
                return ExecutionResult(True, 0, raw_text.strip(), "", elapsed)

            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            stdin.close()
            out_bytes = stdout.read(256 * 1024)
            err_bytes = stderr.read(128 * 1024)
            exit_code = stdout.channel.recv_exit_status()
            out_str = out_bytes.decode("utf-8", errors="replace").strip()
            err_str = err_bytes.decode("utf-8", errors="replace").strip()
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(
                success=(exit_code == 0),
                exit_code=exit_code,
                output=out_str,
                error=err_str,
                duration_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"SSH 执行异常: {exc}", elapsed)
        finally:
            if client:
                try:
                    client.close()
                except Exception:
                    pass

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        extra = asset.get("extra_config") or {}
        probe_cmd = extra.get("probe_cmd") or ("display version" if extra.get("ssh_mode") == "shell" else "uname -sr && hostname")
        return self.execute(asset, credentials, {"command": probe_cmd, "timeout": 10})
