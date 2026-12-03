"""
Enterprise Custom MCP Hub & Fine-Grained Parameter Policy Engine (`v1.4.0`).

Supports:
1. Standard `mcp.json` (`{"mcpServers": {...}}`) batch import (Claude / Cursor / Cline format);
2. Remote Streamable HTTP & HTTP+SSE upstream MCP servers (with Fernet-encrypted headers & verified user forwarding);
3. Managed local Stdio MCP servers (command + args + encrypted env, OR inline hosted Python/Node MCP script);
4. Automatic upstream `tools/list` schema discovery, per-sub-tool L1/L2/L3/BLOCKED risk & Four-Eyes approval policy,
   and parameter-level ABAC constraints (`regex_allow`, `enum_allow`, `regex_deny`, `required`).
"""

import json
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

import httpx

from app.config import DATA_DIR
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import get_conn, utc_now_iso

HOSTED_MCP_DIR = os.path.join(DATA_DIR, "hosted_mcps")


def normalize_mcp_slug(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", (raw or "").strip()).strip("_").lower()
    if not cleaned:
        cleaned = "custom_mcp"
    return cleaned[:40]


def make_qualified_tool_name(server_slug: str, orig_tool_name: str) -> str:
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", server_slug.strip().lower())
    safe_tool = re.sub(r"[^a-zA-Z0-9_-]", "_", orig_tool_name.strip())
    q = f"{safe_slug}__{safe_tool}"
    return q[:64]


def _ensure_hosted_script_file(slug: str, content: str, command_hint: str = "") -> Tuple[str, List[str]]:
    os.makedirs(HOSTED_MCP_DIR, exist_ok=True)
    is_node = "node" in (command_hint or "").lower()
    ext = ".mjs" if is_node else ".py"
    script_path = os.path.join(HOSTED_MCP_DIR, f"{slug}{ext}")
    with open(script_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    exe = "node" if is_node else sys.executable
    return exe, [script_path]


def serialize_imported_tool(row: Any) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["inputSchema"] = json.loads(d.pop("input_schema_json", "{}") or "{}")
    except Exception:
        d["inputSchema"] = {"type": "object", "properties": {}}
    try:
        d["param_rules"] = json.loads(d.pop("param_rules_json", "[]") or "[]")
    except Exception:
        d["param_rules"] = []
    d["require_approval"] = bool(d.get("require_approval"))
    d["enabled"] = bool(d.get("enabled"))
    return d


def serialize_imported_server(row: Any, include_tools: bool = True) -> Dict[str, Any]:
    d = dict(row)
    enc = d.pop("encrypted_secrets", "")
    sec = decrypt_credentials(enc) if enc else {}
    headers_map = sec.get("headers") or {}
    env_map = sec.get("env") or {}
    d["secret_summary"] = {
        "header_keys": list(headers_map.keys()),
        "env_keys": list(env_map.keys()),
        "has_headers": bool(headers_map),
        "has_env": bool(env_map),
    }
    try:
        d["args"] = json.loads(d.pop("args_json", "[]") or "[]")
    except Exception:
        d["args"] = []
    d["pass_user_header"] = bool(d.get("pass_user_header"))
    d["enabled"] = bool(d.get("enabled"))
    if include_tools:
        conn = get_conn()
        try:
            t_rows = conn.execute(
                "SELECT * FROM imported_mcp_tools WHERE server_id = ? ORDER BY id ASC",
                (d["id"],),
            ).fetchall()
            d["tools"] = [serialize_imported_tool(r) for r in t_rows]
        finally:
            conn.close()
    return d


def list_imported_mcp_servers(enabled_only: bool = False) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        sql = "SELECT * FROM imported_mcp_servers"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql).fetchall()
    finally:
        conn.close()
    return [serialize_imported_server(r, include_tools=True) for r in rows]


def list_active_imported_tools_for_gateway() -> List[Dict[str, Any]]:
    """Return all enabled imported MCP tools belonging to enabled MCP servers, formatted for MCP `tools/list`."""
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT t.*, s.name AS server_name, s.enabled AS server_enabled
            FROM imported_mcp_tools t
            JOIN imported_mcp_servers s ON t.server_id = s.id
            WHERE s.enabled = 1 AND t.enabled = 1 AND t.risk_level != 'BLOCKED'
            ORDER BY s.id ASC, t.id ASC
            """
        ).fetchall()
    finally:
        conn.close()

    out: List[Dict[str, Any]] = []
    for r in rows:
        td = serialize_imported_tool(r)
        schema = td["inputSchema"] if isinstance(td["inputSchema"], dict) else {"type": "object", "properties": {}}
        if "type" not in schema:
            schema["type"] = "object"
        props = dict(schema.get("properties") or {})
        if "operator_user" not in props:
            props["operator_user"] = {
                "type": "string",
                "description": "可选：当前操作员工标识（AD账号/邮箱/飞书OpenID），用于堡垒机人员权限校验",
            }
        schema["properties"] = props
        out.append(
            {
                "name": td["qualified_name"],
                "description": f"[{r['server_name']} · {td['risk_level']}] {td['description'] or td['orig_name']}",
                "inputSchema": schema,
                "_bastion_meta": {
                    "server_id": td["server_id"],
                    "server_slug": td["server_slug"],
                    "server_name": r["server_name"],
                    "orig_name": td["orig_name"],
                    "risk_level": td["risk_level"],
                    "require_approval": td["require_approval"],
                },
            }
        )
    return out


def get_imported_tool_with_server(qualified_name: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]]:
    """Return `(tool_dict, server_dict, decrypted_secrets)` for a qualified tool name, or None."""
    conn = get_conn()
    try:
        t_row = conn.execute(
            "SELECT * FROM imported_mcp_tools WHERE qualified_name = ?",
            (qualified_name.strip(),),
        ).fetchone()
        if not t_row:
            return None
        s_row = conn.execute(
            "SELECT * FROM imported_mcp_servers WHERE id = ?",
            (t_row["server_id"],),
        ).fetchone()
        if not s_row:
            return None
    finally:
        conn.close()

    s_raw = dict(s_row)
    sec = decrypt_credentials(s_raw.get("encrypted_secrets") or "") if s_raw.get("encrypted_secrets") else {}
    return serialize_imported_tool(t_row), serialize_imported_server(s_row, include_tools=False), sec


# -------------------- Parameter-Level ABAC Validation --------------------

def validate_imported_tool_params(
    tool_cfg: Dict[str, Any],
    arguments: Dict[str, Any],
) -> Optional[Tuple[str, str]]:
    """
    Validate incoming MCP tool arguments against fine-grained parameter rules (`param_rules`).
    Supported rule types:
      - `required`    : parameter must exist and be non-empty
      - `regex_allow` : str(value) must match regex `pattern`
      - `enum_allow`  : str(value) must be one of `values` (list or comma-separated string)
      - `regex_deny`  : str(value) must NOT match regex `pattern`
    Returns `(rule_desc, block_reason)` if blocked, or `None` if allowed.
    """
    rules = tool_cfg.get("param_rules") or []
    if not rules:
        return None

    args = arguments or {}
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        p_name = (rule.get("param") or "").strip()
        r_type = (rule.get("rule_type") or "").strip().lower()
        pattern = (rule.get("pattern") or "").strip()
        raw_vals = rule.get("values")
        custom_reason = (rule.get("reason") or "").strip()

        if not p_name or not r_type:
            continue

        present = p_name in args and args[p_name] is not None and str(args[p_name]).strip() != ""
        val_str = str(args.get(p_name) or "")

        if r_type == "required":
            if not present:
                return (
                    f"PARAM-REQ-{idx+1}",
                    custom_reason or f"参数级安全约束拦截：调用 [{tool_cfg['qualified_name']}] 必须提供非空参数 `{p_name}`",
                )

        elif r_type == "regex_allow":
            if not present:
                return (
                    f"PARAM-REGEX-{idx+1}",
                    custom_reason or f"参数级白名单拦截：缺少受控参数 `{p_name}`（要求匹配 `{pattern}`）",
                )
            try:
                if not re.search(pattern, val_str):
                    return (
                        f"PARAM-REGEX-{idx+1}",
                        custom_reason or f"参数级白名单拦截：参数 `{p_name}` 的值 `{val_str[:80]}` 不符合允许范围正则 `{pattern}`",
                    )
            except re.error as exc:
                return (f"PARAM-REGEX-ERR", f"参数白名单正则表达式配置错误: {exc}")

        elif r_type == "enum_allow":
            if isinstance(raw_vals, list):
                allowed_set = [str(x).strip() for x in raw_vals if str(x).strip()]
            else:
                allowed_set = [s.strip() for s in str(raw_vals or pattern).split(",") if s.strip()]
            if not present or val_str.strip() not in allowed_set:
                return (
                    f"PARAM-ENUM-{idx+1}",
                    custom_reason or f"参数级枚举白名单拦截：参数 `{p_name}` 仅允许取值 {allowed_set}（当前传入 `{val_str[:80]}`）",
                )

        elif r_type == "regex_deny":
            if present and pattern:
                try:
                    if re.search(pattern, val_str, re.IGNORECASE):
                        return (
                            f"PARAM-DENY-{idx+1}",
                            custom_reason or f"参数级高危特征拦截：参数 `{p_name}` 命中禁止特征 `{pattern}`",
                        )
                except re.error as exc:
                    return (f"PARAM-DENY-ERR", f"参数禁用正则表达式配置错误: {exc}")

    return None


# -------------------- Upstream MCP Transport Protocols (Streamable HTTP / SSE / Stdio) --------------------

def _parse_http_mcp_response(resp: httpx.Response) -> Dict[str, Any]:
    ctype = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ctype:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                data_part = line[5:].strip()
                if data_part:
                    try:
                        obj = json.loads(data_part)
                        if isinstance(obj, dict) and ("result" in obj or "error" in obj):
                            return obj
                    except Exception:
                        continue
        raise ValueError(f"上游 MCP SSE 流未返回有效 JSON-RPC 报文: {resp.text[:240]}")
    return resp.json()


def _build_upstream_headers(
    server_cfg: Dict[str, Any],
    secrets: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    hdrs: Dict[str, str] = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    for k, v in (secrets.get("headers") or {}).items():
        if k and v is not None:
            hdrs[str(k)] = str(v)
    if server_cfg.get("pass_user_header", True) and operator_user:
        hdrs["X-Bastion-Verified-User"] = str(operator_user.get("username") or "")
        if operator_user.get("email"):
            hdrs["X-Bastion-User-Email"] = str(operator_user["email"])
    return hdrs


def _exchange_streamable_http(
    server_cfg: Dict[str, Any],
    secrets: Dict[str, Any],
    method: str,
    params: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    url = (server_cfg.get("endpoint_url") or "").strip()
    if not url:
        raise ValueError("缺少远程 MCP Endpoint URL")
    timeout = float(server_cfg.get("timeout_sec") or 30)
    hdrs = _build_upstream_headers(server_cfg, secrets, operator_user)

    with httpx.Client(timeout=timeout, verify=False) as client:
        init_resp = client.post(
            url,
            headers=hdrs,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "ai-ops-bastion-hub", "version": "1.4.0"},
                },
            },
        )
        init_resp.raise_for_status()
        upstream_sid = init_resp.headers.get("Mcp-Session-Id") or init_resp.headers.get("mcp-session-id")
        if upstream_sid:
            hdrs["Mcp-Session-Id"] = upstream_sid

        try:
            client.post(url, headers=hdrs, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception:
            pass

        rpc_resp = client.post(
            url,
            headers=hdrs,
            json={"jsonrpc": "2.0", "id": 2, "method": method, "params": params},
        )
        rpc_resp.raise_for_status()
        parsed = _parse_http_mcp_response(rpc_resp)
        if "error" in parsed:
            err = parsed["error"]
            raise RuntimeError(err.get("message") if isinstance(err, dict) else str(err))
        return parsed.get("result") or {}


def _exchange_sse_mcp(
    server_cfg: Dict[str, Any],
    secrets: Dict[str, Any],
    method: str,
    params: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    sse_url = (server_cfg.get("endpoint_url") or "").strip()
    if not sse_url:
        raise ValueError("缺少远程 SSE MCP URL")
    timeout = float(server_cfg.get("timeout_sec") or 30)
    hdrs = _build_upstream_headers(server_cfg, secrets, operator_user)
    sse_hdrs = {k: v for k, v in hdrs.items() if k.lower() != "content-type"}

    responses: Dict[Any, Dict[str, Any]] = {}
    post_endpoint_holder: List[str] = []
    ready_evt = threading.Event()
    done_evt = threading.Event()
    err_holder: List[str] = []

    def _reader():
        try:
            with httpx.Client(timeout=timeout, verify=False) as s_client:
                with s_client.stream("GET", sse_url, headers=sse_hdrs) as stream:
                    stream.raise_for_status()
                    cur_event = "message"
                    for raw_line in stream.iter_lines():
                        if done_evt.is_set():
                            break
                        line = raw_line.strip()
                        if not line or line.startswith(":"):
                            continue
                        if line.startswith("event:"):
                            cur_event = line[6:].strip()
                        elif line.startswith("data:"):
                            data_str = line[5:].strip()
                            if cur_event == "endpoint":
                                post_endpoint_holder.append(urljoin(sse_url, data_str))
                                ready_evt.set()
                            else:
                                try:
                                    msg = json.loads(data_str)
                                    if isinstance(msg, dict) and "id" in msg:
                                        responses[msg["id"]] = msg
                                        if msg["id"] == 2:
                                            done_evt.set()
                                            break
                                except Exception:
                                    pass
        except Exception as exc:
            err_holder.append(str(exc))
            ready_evt.set()
            done_evt.set()

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    if not ready_evt.wait(timeout=min(10.0, timeout)):
        done_evt.set()
        raise TimeoutError("连接上游 SSE MCP 超时（未收到 endpoint 事件）")
    if err_holder and not post_endpoint_holder:
        raise RuntimeError(f"连接上游 SSE MCP 失败: {err_holder[0]}")

    post_url = post_endpoint_holder[0]
    with httpx.Client(timeout=timeout, verify=False) as p_client:
        p_client.post(
            post_url,
            headers=hdrs,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "ai-ops-bastion-hub", "version": "1.4.0"},
                },
            },
        )
        p_client.post(post_url, headers=hdrs, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        p_client.post(post_url, headers=hdrs, json={"jsonrpc": "2.0", "id": 2, "method": method, "params": params})

    if not done_evt.wait(timeout=timeout):
        done_evt.set()
        raise TimeoutError("等待上游 SSE MCP 响应超时")

    rpc_msg = responses.get(2)
    if not rpc_msg:
        raise RuntimeError(err_holder[0] if err_holder else "上游 SSE MCP 未返回结果")
    if "error" in rpc_msg:
        err = rpc_msg["error"]
        raise RuntimeError(err.get("message") if isinstance(err, dict) else str(err))
    return rpc_msg.get("result") or {}


def _exchange_stdio_mcp(
    server_cfg: Dict[str, Any],
    secrets: Dict[str, Any],
    method: str,
    params: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    script_body = (server_cfg.get("hosted_script_content") or "").strip()
    cmd = (server_cfg.get("command") or "").strip()
    args_list = [str(x) for x in (server_cfg.get("args") or [])]

    if script_body:
        exe, script_args = _ensure_hosted_script_file(server_cfg["slug"], script_body, cmd)
        full_cmd = [exe, *script_args, *args_list]
    else:
        if not cmd:
            raise ValueError("Stdio 模式 MCP 缺少执行命令 (command) 或托管脚本内容")
        if cmd in ("python", "python3"):
            cmd = sys.executable
        full_cmd = [cmd, *args_list]

    env = os.environ.copy()
    # Strip Bastion's own master key from child MCP process environment for strict isolation!
    env.pop("BASTION_MASTER_KEY", None)
    env.pop("BASTION_ADMIN_PASSWORD", None)
    env["PYTHONIOENCODING"] = "utf-8"
    for ek, ev in (secrets.get("env") or {}).items():
        if ek and ev is not None:
            env[str(ek)] = str(ev)
    if operator_user:
        env["BASTION_OPERATOR_USER"] = str(operator_user.get("username") or "")
        env["BASTION_OPERATOR_DEPT"] = str(operator_user.get("dept_full_path") or operator_user.get("department") or "")
        env["BASTION_OPERATOR_EMAIL"] = str(operator_user.get("email") or "")

    timeout = float(server_cfg.get("timeout_sec") or 30)
    proc = subprocess.Popen(
        full_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        init_line = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "ai-ops-bastion-hub", "version": "1.4.0"},
                },
            },
            ensure_ascii=False,
        )
        notif_line = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}, ensure_ascii=False)
        req_line = json.dumps({"jsonrpc": "2.0", "id": 2, "method": method, "params": params}, ensure_ascii=False)

        payload_stdin = f"{init_line}\n{notif_line}\n{req_line}\n"
        stdout_data, stderr_data = proc.communicate(input=payload_stdin, timeout=timeout)

        target_msg: Optional[Dict[str, Any]] = None
        for line in (stdout_data or "").splitlines():
            s = line.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and obj.get("id") == 2:
                    target_msg = obj
                    break
            except Exception:
                continue

        if not target_msg:
            err_tail = (stderr_data or stdout_data or "").strip()[-400:]
            raise RuntimeError(f"本地 Stdio MCP 未返回有效 JSON-RPC 响应: {err_tail}")
        if "error" in target_msg:
            err = target_msg["error"]
            raise RuntimeError(err.get("message") if isinstance(err, dict) else str(err))
        return target_msg.get("result") or {}
    finally:
        if proc.poll() is None:
            proc.kill()


def invoke_upstream_mcp_rpc(
    server_cfg: Dict[str, Any],
    secrets: Dict[str, Any],
    method: str,
    params: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    transport = (server_cfg.get("transport_type") or "streamable_http").strip().lower()
    if transport == "stdio":
        return _exchange_stdio_mcp(server_cfg, secrets, method, params, operator_user=operator_user)
    if transport == "sse":
        return _exchange_sse_mcp(server_cfg, secrets, method, params, operator_user=operator_user)
    return _exchange_streamable_http(server_cfg, secrets, method, params, operator_user=operator_user)


def sync_imported_mcp_server_tools(server_id: int) -> Dict[str, Any]:
    """Probe upstream MCP server via `tools/list` and upsert discovered sub-tools while preserving existing policies!"""
    conn = get_conn()
    try:
        s_row = conn.execute("SELECT * FROM imported_mcp_servers WHERE id = ?", (server_id,)).fetchone()
        if not s_row:
            raise ValueError("自定义 MCP 服务不存在")
    finally:
        conn.close()

    raw_s = dict(s_row)
    sec = decrypt_credentials(raw_s.get("encrypted_secrets") or "") if raw_s.get("encrypted_secrets") else {}
    server_cfg = serialize_imported_server(s_row, include_tools=False)

    res = invoke_upstream_mcp_rpc(server_cfg, sec, "tools/list", {})
    discovered = res.get("tools") or []
    now = utc_now_iso()

    conn = get_conn()
    try:
        existing_rows = conn.execute(
            "SELECT * FROM imported_mcp_tools WHERE server_id = ?",
            (server_id,),
        ).fetchall()
        existing_by_orig = {r["orig_name"]: dict(r) for r in existing_rows}

        synced_names = []
        for t in discovered:
            orig_name = (t.get("name") or "").strip()
            if not orig_name:
                continue
            synced_names.append(orig_name)
            q_name = make_qualified_tool_name(server_cfg["slug"], orig_name)
            desc = (t.get("description") or "").strip()
            schema_json = json.dumps(t.get("inputSchema") or {"type": "object", "properties": {}}, ensure_ascii=False)

            if orig_name in existing_by_orig:
                conn.execute(
                    """
                    UPDATE imported_mcp_tools
                    SET description = ?, input_schema_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (desc or existing_by_orig[orig_name]["description"], schema_json, now, existing_by_orig[orig_name]["id"]),
                )
            else:
                # Infer conservative initial risk level from tool name keywords
                lower_n = orig_name.lower()
                inferred_risk = "L1"
                inferred_appr = 0
                if any(k in lower_n for k in ("create", "add", "update", "set", "modify", "reset", "delete", "remove", "disable", "write", "exec")):
                    inferred_risk = "L3"
                    inferred_appr = 1
                conn.execute(
                    """
                    INSERT INTO imported_mcp_tools (
                        server_id, server_slug, orig_name, qualified_name, description,
                        input_schema_json, risk_level, require_approval, param_rules_json,
                        enabled, call_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', 1, 0, ?)
                    """,
                    (
                        server_id,
                        server_cfg["slug"],
                        orig_name,
                        q_name,
                        desc,
                        schema_json,
                        inferred_risk,
                        inferred_appr,
                        now,
                    ),
                )

        conn.execute(
            "UPDATE imported_mcp_servers SET last_synced_at = ?, updated_at = ? WHERE id = ?",
            (now, now, server_id),
        )
        conn.commit()
    finally:
        conn.close()

    refreshed = get_imported_server_by_id(server_id)
    return {
        "synced_count": len(synced_names),
        "tool_names": synced_names,
        "server": refreshed,
    }


def get_imported_server_by_id(server_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM imported_mcp_servers WHERE id = ?", (server_id,)).fetchone()
        return serialize_imported_server(row, include_tools=True) if row else None
    finally:
        conn.close()


def call_imported_mcp_tool(
    qualified_name: str,
    arguments: Dict[str, Any],
    operator_user: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, int]:
    """
    Execute an imported MCP sub-tool on its upstream server and return `(success, text_output, duration_ms)`.
    """
    bundle = get_imported_tool_with_server(qualified_name)
    if not bundle:
        return False, f"未找到已导入的自定义 MCP 工具: {qualified_name}", 0
    tool_cfg, server_cfg, sec = bundle
    if not server_cfg["enabled"] or not tool_cfg["enabled"]:
        return False, f"自定义 MCP 工具 [{qualified_name}] 或所属服务已被管理员停用", 0

    clean_args = {k: v for k, v in (arguments or {}).items() if k not in ("operator_user", "conversation_id")}
    t0 = time.perf_counter()
    try:
        rpc_res = invoke_upstream_mcp_rpc(
            server_cfg,
            sec,
            "tools/call",
            {"name": tool_cfg["orig_name"], "arguments": clean_args},
            operator_user=operator_user,
        )
        ms = int((time.perf_counter() - t0) * 1000)
        is_err = bool(rpc_res.get("isError"))
        contents = rpc_res.get("content") or []
        parts: List[str] = []
        for c in contents:
            if isinstance(c, dict):
                if c.get("type") == "text":
                    parts.append(str(c.get("text") or ""))
                else:
                    parts.append(json.dumps(c, ensure_ascii=False))
            else:
                parts.append(str(c))
        out_text = "\n".join(parts) if parts else json.dumps(rpc_res, ensure_ascii=False)

        conn = get_conn()
        try:
            conn.execute(
                "UPDATE imported_mcp_tools SET call_count = call_count + 1 WHERE id = ?",
                (tool_cfg["id"],),
            )
            conn.commit()
        finally:
            conn.close()

        return (not is_err), out_text, ms
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        return False, f"调用上游自定义 MCP [{server_cfg['name']} -> {tool_cfg['orig_name']}] 失败: {exc}", ms


def import_mcp_servers_from_json(raw_json_str: str, auto_probe: bool = True) -> List[Dict[str, Any]]:
    """
    Parse standard Claude Desktop / Cursor / Cline `mcp.json` (`{"mcpServers": {...}}` or direct map)
    and create/update `imported_mcp_servers` with Fernet-encrypted headers & env vars.
    """
    doc = json.loads(raw_json_str)
    if not isinstance(doc, dict):
        raise ValueError("JSON 根节点必须为对象")
    servers_map = doc.get("mcpServers") if isinstance(doc.get("mcpServers"), dict) else doc
    if not servers_map:
        raise ValueError("未在 JSON 中找到有效的 mcpServers 配置项")

    now = utc_now_iso()
    imported_ids: List[int] = []

    for raw_key, cfg in servers_map.items():
        if not isinstance(cfg, dict):
            continue
        slug = normalize_mcp_slug(raw_key)
        disp_name = str(cfg.get("name") or raw_key).strip()
        desc = str(cfg.get("description") or f"从 mcp.json 导入 ({raw_key})").strip()

        url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
        cmd = str(cfg.get("command") or "").strip()
        args = [str(x) for x in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        explicit_type = str(cfg.get("type") or cfg.get("transport") or "").strip().lower()

        if cmd and not url:
            transport = "stdio"
        elif explicit_type == "sse" or url.lower().endswith("/sse"):
            transport = "sse"
        elif url:
            transport = "streamable_http"
        else:
            raise ValueError(f"MCP 配置项 [{raw_key}] 既无 url 也无 command")

        enc_sec = encrypt_credentials({"headers": headers, "env": env})
        conn = get_conn()
        try:
            ex = conn.execute("SELECT id FROM imported_mcp_servers WHERE slug = ?", (slug,)).fetchone()
            if ex:
                sid = ex["id"]
                conn.execute(
                    """
                    UPDATE imported_mcp_servers SET
                        name = ?, transport_type = ?, endpoint_url = ?, command = ?, args_json = ?,
                        encrypted_secrets = ?, description = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (disp_name, transport, url, cmd, json.dumps(args, ensure_ascii=False), enc_sec, desc, now, sid),
                )
            else:
                cur = conn.execute(
                    """
                    INSERT INTO imported_mcp_servers (
                        slug, name, transport_type, endpoint_url, command, args_json,
                        hosted_script_content, encrypted_secrets, pass_user_header,
                        timeout_sec, enabled, description, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, '', ?, 1, 30, 1, ?, ?, ?)
                    """,
                    (slug, disp_name, transport, url, cmd, json.dumps(args, ensure_ascii=False), enc_sec, desc, now, now),
                )
                sid = int(cur.lastrowid)
            conn.commit()
            imported_ids.append(sid)
        finally:
            conn.close()

        if auto_probe:
            try:
                sync_imported_mcp_server_tools(sid)
            except Exception:
                pass

    return [get_imported_server_by_id(sid) for sid in imported_ids if get_imported_server_by_id(sid)]
