"""REST/HTTP API Connector for Cloud Platforms, Virtualization (vCenter/PVE/OpenStack), and Security Appliances."""

import json
import time
from typing import Any, Dict
import httpx
from app.connectors.base import BaseConnector, ExecutionResult


class APIConnector(BaseConnector):
    protocol = "api"

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        extra = asset.get("extra_config") or {}
        scheme = extra.get("scheme") or ("https" if int(asset.get("port") or 443) != 80 else "http")
        base_prefix = (extra.get("base_path") or "").rstrip("/")
        host = asset["host"].strip()
        port = int(asset.get("port") or (443 if scheme == "https" else 80))

        if host.startswith("http://") or host.startswith("https://"):
            base_url = host.rstrip("/") + base_prefix
        else:
            default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
            port_part = "" if default_port else f":{port}"
            base_url = f"{scheme}://{host}{port_part}{base_prefix}"

        endpoint_path = (payload.get("endpoint_path") or "/").strip()
        if not endpoint_path.startswith("/"):
            endpoint_path = "/" + endpoint_path
        url = base_url + endpoint_path

        method = (payload.get("method") or "GET").upper().strip()
        query_params = dict(payload.get("query_params") or {})
        json_body = payload.get("json_body")
        timeout = min(int(payload.get("timeout") or 20), 60)
        verify_ssl = bool(extra.get("verify_ssl", False))

        headers: Dict[str, str] = {"Accept": "application/json, text/plain, */*"}
        custom_headers = extra.get("default_headers")
        if isinstance(custom_headers, dict):
            for hk, hv in custom_headers.items():
                headers[str(hk)] = str(hv)

        auth_type = (credentials.get("auth_type") or "bearer").lower()
        auth_tuple = None
        if auth_type == "bearer" and credentials.get("token"):
            headers["Authorization"] = f"Bearer {credentials['token']}"
        elif auth_type == "api_key_header" and credentials.get("api_key"):
            header_name = credentials.get("header_name") or "X-API-Key"
            headers[header_name] = str(credentials["api_key"])
        elif auth_type == "api_key_query" and credentials.get("api_key"):
            param_name = credentials.get("param_name") or "api_key"
            query_params[param_name] = str(credentials["api_key"])
        elif auth_type == "basic" and credentials.get("username"):
            auth_tuple = (str(credentials["username"]), str(credentials.get("password") or ""))

        try:
            with httpx.Client(verify=verify_ssl, timeout=timeout, follow_redirects=False) as client:
                resp = client.request(
                    method=method,
                    url=url,
                    params=query_params or None,
                    json=json_body if json_body is not None else None,
                    headers=headers,
                    auth=auth_tuple,
                )
            elapsed = int((time.perf_counter() - t0) * 1000)
            body_text = resp.text[:256 * 1024]
            try:
                parsed = resp.json()
                body_text = json.dumps(parsed, ensure_ascii=False, indent=2)[:256 * 1024]
            except Exception:
                pass

            header_summary = f"HTTP {resp.status_code} ({method} {endpoint_path})"
            ok = 200 <= resp.status_code < 400
            return ExecutionResult(
                success=ok,
                exit_code=resp.status_code,
                output=f"{header_summary}\n{body_text}".strip(),
                error="" if ok else f"远端 API 返回非成功状态码: {resp.status_code}",
                duration_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"API 请求异常: {exc}", elapsed)

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        extra = asset.get("extra_config") or {}
        health_path = extra.get("health_path") or "/"
        return self.execute(asset, credentials, {"method": "GET", "endpoint_path": health_path, "timeout": 10})


class PortalWebConnector(BaseConnector):
    """Web Portal Entry Connector for Business Systems without backend API proxy."""

    protocol = "portal"

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        return ExecutionResult(
            False,
            400,
            "",
            f"业务系统 [{asset.get('name')}] 为纯 Web 门户入口资产（未开启后端 API 代理托管），请在个人门户直接点击进入访问",
            0,
        )

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        extra = asset.get("extra_config") or {}
        portal_url = (extra.get("portal_url") or "").strip()
        if not portal_url:
            scheme = extra.get("scheme") or ("https" if int(asset.get("port") or 443) != 80 else "http")
            host = (asset.get("host") or "").strip()
            port = int(asset.get("port") or (443 if scheme == "https" else 80))
            if host.startswith("http://") or host.startswith("https://"):
                portal_url = host
            else:
                default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
                portal_url = f"{scheme}://{host}{'' if default_port else f':{port}'}/"
        verify_ssl = bool(extra.get("verify_ssl", False))
        try:
            with httpx.Client(verify=verify_ssl, timeout=10, follow_redirects=False) as client:
                resp = client.get(portal_url)
            elapsed = int((time.perf_counter() - t0) * 1000)
            ok = 200 <= resp.status_code < 405
            return ExecutionResult(
                success=ok,
                exit_code=resp.status_code,
                output=f"业务系统入口可达: HTTP {resp.status_code} ({portal_url})",
                error="" if ok else f"业务系统入口返回异常状态码: HTTP {resp.status_code}",
                duration_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"业务系统入口探测异常: {exc}", elapsed)

