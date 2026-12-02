"""WinRM Connector for Windows Server administration via PowerShell / CMD."""

import time
from typing import Any, Dict
import winrm
from app.connectors.base import BaseConnector, ExecutionResult


class WinRMConnector(BaseConnector):
    protocol = "winrm"

    def _build_session(self, asset: Dict[str, Any], credentials: Dict[str, Any], timeout: int = 20) -> winrm.Session:
        host = asset["host"]
        port = int(asset.get("port") or 5985)
        extra = asset.get("extra_config") or {}
        use_ssl = bool(extra.get("use_ssl", port == 5986))
        scheme = "https" if use_ssl else "http"
        transport = extra.get("transport", "ntlm")
        verify_ssl = "validate" if extra.get("verify_ssl", False) else "ignore"
        endpoint = f"{scheme}://{host}:{port}/wsman"

        username = credentials.get("username") or "Administrator"
        password = credentials.get("password") or ""

        return winrm.Session(
            target=endpoint,
            auth=(username, password),
            transport=transport,
            server_cert_validation=verify_ssl,
            read_timeout_sec=timeout + 5,
            operation_timeout_sec=timeout,
        )

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        command = (payload.get("command") or "").strip()
        timeout = min(int(payload.get("timeout") or 25), 60)
        shell_type = (payload.get("shell") or "powershell").lower()

        try:
            session = self._build_session(asset, credentials, timeout=timeout)
            if shell_type == "cmd":
                resp = session.run_cmd(command)
            else:
                # Force UTF-8 output encoding inside PowerShell session
                wrapped_ps = f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {command}"
                resp = session.run_ps(wrapped_ps)

            out_str = resp.std_out.decode("utf-8", errors="replace").strip()
            err_str = resp.std_err.decode("utf-8", errors="replace").strip()
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(
                success=(resp.status_code == 0),
                exit_code=resp.status_code,
                output=out_str,
                error=err_str,
                duration_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"WinRM 执行异常: {exc}", elapsed)

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        return self.execute(
            asset,
            credentials,
            {"command": "$PSVersionTable.PSVersion.ToString() + ' | ' + $env:COMPUTERNAME", "timeout": 12},
        )
