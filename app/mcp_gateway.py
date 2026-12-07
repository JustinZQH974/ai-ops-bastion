"""Standard MCP Gateway with AD/Feishu User-to-Asset/MCP Matching, Dynamic MFA & Session Replay."""

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from app.ai_defense import (
    freeze_compromised_agent,
    get_ai_defense_settings,
    inspect_prompt_injection,
    is_within_change_window,
    record_agent_security_violation,
    sanitize_indirect_prompt_injection,
)
from app.auth import extract_agent_from_request
from app.config import APP_NAME, APP_VERSION
from app.connectors import get_connector
from app.database import (
    agent_can_access_asset,
    agent_can_use_mcp_tool,
    append_session_event,
    authenticate_agent_token,
    close_mcp_session,
    ensure_mcp_session,
    get_asset_with_decrypted_creds,
    get_conn,
    record_audit_log,
    serialize_asset,
    update_mcp_session_client_info,
    utc_now_iso,
)
from app.file_transfer import (
    classify_file_transfer,
    decode_file_payload,
    execute_file_transfer,
    record_file_transfer_ledger,
)
from app.guardrail import get_danger_guard_settings, send_feishu_danger_alert
from app.iam import (
    compute_effective_user_grants,
    get_directory_user_by_id,
    resolve_directory_user,
    resolve_directory_user_with_reason,
    user_can_access_asset,
    user_can_use_mcp_tool,
    verify_ad_employee_credentials,
)
from app.jit_service import find_active_jit_grant, record_config_snapshot
from app.lateral_guard import inspect_lateral_movement
from app.mcp_hub import (
    call_imported_mcp_tool,
    get_imported_tool_with_server,
    list_active_imported_tools_for_gateway,
    validate_imported_tool_params,
)
from app.mfa import check_or_issue_mfa_challenge, verify_mfa_challenge_code
from app.policy import (
    RISK_LEVEL_ORDER,
    classify_api_call,
    classify_command,
    classify_sql_query,
    evaluate_policy,
    rate_limiter,
    redact_sensitive_output,
)
from app.rbac import get_security_policy

mcp_router = APIRouter(tags=["MCP Gateway"])

SSE_SESSIONS: Dict[str, Dict[str, Any]] = {}


MCP_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "bastion_list_assets",
        "description": "查询当前智能体与关联操作人员（AD/飞书用户）被授权访问的服务器、网络设备、安全设备、数据库、虚拟化及云平台资产清单。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "可选按资产类别过滤：linux, windows, database, network, security, cloud, virtualization",
                },
                "zone": {
                    "type": "string",
                    "description": "可选按安全域过滤",
                },
                "operator_user": {
                    "type": "string",
                    "description": "可选：当前发起请求的员工标识（AD域账号、企业邮箱或飞书 open_id），用于按人员匹配授权资产",
                },
            },
        },
    },
    {
        "name": "bastion_exec_command",
        "description": "通过运维堡垒机在授权的 SSH（Linux/交换机/防火墙）、WinRM（Windows Server）或 Telnet 设备上执行受控命令。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {
                    "type": "integer",
                    "description": "目标设备资产 ID",
                },
                "command": {
                    "type": "string",
                    "description": "待执行的单条诊断或运维命令",
                },
                "shell": {
                    "type": "string",
                    "description": "仅对 WinRM 生效：powershell（默认）或 cmd",
                    "enum": ["powershell", "cmd"],
                },
                "operator_user": {
                    "type": "string",
                    "description": "可选：当前操作员工标识（AD账号/邮箱/飞书open_id）",
                },
                "reason": {
                    "type": "string",
                    "description": "执行原因说明",
                },
            },
            "required": ["asset_id", "command"],
        },
    },
    {
        "name": "bastion_call_api",
        "description": "通过运维堡垒机调用已纳管的云平台、虚拟化平台或安全设备 REST API（底层凭据由网关代填）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {
                    "type": "integer",
                    "description": "目标 API 资产 ID（protocol 必须为 api）",
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                },
                "endpoint_path": {
                    "type": "string",
                    "description": "以 / 开头的 API 相对路径",
                },
                "query_params": {"type": "object"},
                "json_body": {"type": "object"},
                "operator_user": {
                    "type": "string",
                    "description": "可选：当前操作员工标识（AD账号/邮箱/飞书open_id）",
                },
                "reason": {"type": "string"},
            },
            "required": ["asset_id", "method", "endpoint_path"],
        },
    },
    {
        "name": "bastion_exec_sql",
        "description": "通过运维堡垒机在已授权的数据库资产（MySQL、PostgreSQL、SQL Server、Oracle）上执行受控 SQL 语句。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "integer", "description": "目标数据库资产 ID"},
                "sql": {"type": "string", "description": "单条 SQL 语句"},
                "database": {"type": "string", "description": "可选切换数据库名"},
                "max_rows": {"type": "integer", "description": "最大返回行数（默认 100，上限 500）"},
                "operator_user": {"type": "string", "description": "可选：当前操作员工标识"},
                "reason": {"type": "string"},
            },
            "required": ["asset_id", "sql"],
        },
    },
    {
        "name": "bastion_list_skills",
        "description": "获取集中管控平台内置及企业自定义的运维排障与安全变更 Skill（SOP）目录。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "operator_user": {"type": "string"},
            },
        },
    },
    {
        "name": "bastion_get_skill",
        "description": "根据 Skill 标识（slug）读取完整的运维排障 SOP 正文。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string"},
                "operator_user": {"type": "string"},
            },
            "required": ["slug"],
        },
    },
    {
        "name": "bastion_get_approval",
        "description": "查询已挂起的 L3 级变更审批单状态与执行结果。",
        "inputSchema": {
            "type": "object",
            "properties": {"approval_id": {"type": "integer"}},
            "required": ["approval_id"],
        },
    },
    {
        "name": "bastion_authenticate_user",
        "description": "绑定并核验当前对话操作人员的 AD 域或飞书企业身份，以便按该员工的授权档案解锁对应的 MCP 工具与设备访问权限。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {
                    "type": "string",
                    "description": "员工 AD 域账号、企业邮箱或飞书 open_id",
                },
                "ad_password": {
                    "type": "string",
                    "description": "可选：当该员工策略要求 AD 域口令实时核验时传入其域密码",
                },
            },
            "required": ["username"],
        },
    },
    {
        "name": "bastion_download_file",
        "description": "通过运维堡垒机受控读取/下载授权 SSH(SFTP) 或 WinRM 设备上的指定文件，全程计算 SHA-256 哈希并写入等保 2.0 不可篡改审计链。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "integer", "description": "目标设备资产 ID（支持 ssh / winrm）"},
                "remote_path": {"type": "string", "description": "远程设备目标文件绝对路径"},
                "operator_user": {"type": "string", "description": "可选：当前操作员工标识"},
                "conversation_id": {"type": "string", "description": "可选：当前智能体对话线程 ID"},
                "reason": {"type": "string", "description": "读取下载原因"},
            },
            "required": ["asset_id", "remote_path"],
        },
    },
    {
        "name": "bastion_upload_file",
        "description": "通过运维堡垒机向授权 SSH(SFTP) 或 WinRM 设备上传配置文件或脚本（默认属于 L3 高危变更，触发四眼复核审批并记录 SHA-256 哈希）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "integer", "description": "目标设备资产 ID（支持 ssh / winrm）"},
                "remote_path": {"type": "string", "description": "远程写入目标绝对路径"},
                "content": {"type": "string", "description": "文件内容（UTF-8 文本或 Base64 编码字符串）"},
                "encoding": {"type": "string", "enum": ["utf-8", "base64"], "description": "默认 utf-8"},
                "operator_user": {"type": "string", "description": "可选：当前操作员工标识"},
                "conversation_id": {"type": "string", "description": "可选：当前智能体对话线程 ID"},
                "reason": {"type": "string", "description": "上传变更原因"},
            },
            "required": ["asset_id", "remote_path", "content"],
        },
    },
    {
        "name": "bastion_report_context",
        "description": "上报智能体当前同一对话（Conversation）的用户原始提问、推理链摘要与回复上下文，纳入等保 2.0 哈希链全上下文审计。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string", "description": "智能体同一对话唯一标识"},
                "user_prompt": {"type": "string", "description": "用户原始提问内容"},
                "agent_reasoning": {"type": "string", "description": "可选：智能体推理与规划摘要"},
                "assistant_reply": {"type": "string", "description": "可选：智能体输出结论摘要"},
                "operator_user": {"type": "string", "description": "可选：当前对话用户标识"},
            },
            "required": ["conversation_id", "user_prompt"],
        },
    },
    {
        "name": "bastion_verify_mfa",
        "description": "完成飞书机器人动态验证码（MFA）二次认证。提交用户飞书收到的 6 位数字验证码以解锁当前会话。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "otp_code": {"type": "string", "description": "6 位数字动态验证码"},
                "challenge_id": {"type": "string", "description": "可选：MFA 挑战单号"},
            },
            "required": ["otp_code"],
        },
    },
]


def _extract_conversation_id(request: Request) -> str:
    return (
        request.headers.get("X-Conversation-Id", "").strip()
        or request.headers.get("X-Thread-Id", "").strip()
        or request.query_params.get("conversation_id", "").strip()
    )


def _mcp_text_result(text: str, is_error: bool = False) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _sanitize_json_obj(obj: Any) -> Any:
    try:
        s = json.dumps(obj, ensure_ascii=False)
        return json.loads(redact_sensitive_output(s))
    except Exception:
        return redact_sensitive_output(str(obj))


def _extract_user_hint_from_request(request: Request) -> str:
    return (
        request.headers.get("X-Bastion-User", "").strip()
        or request.headers.get("X-Feishu-Open-Id", "").strip()
        or request.query_params.get("user", "").strip()
    )


def _bind_session_user(session_id: str, dir_user: Dict[str, Any], verified: bool = False) -> None:
    if not session_id:
        return
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE mcp_sessions
            SET matched_user_id = ?, matched_username = ?, user_verified = CASE WHEN ? THEN 1 ELSE user_verified END
            WHERE session_id = ?
            """,
            (
                dir_user["id"],
                f"{dir_user['display_name']} ({dir_user['username']}/{dir_user['identity_source']})",
                1 if verified else 0,
                session_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _resolve_active_person(
    agent: Dict[str, Any],
    session_id: str,
    user_hint: str = "",
) -> Tuple[Optional[Dict[str, Any]], bool]:
    """
    Resolve the enterprise directory user (AD / Feishu / Manual) associated with this MCP call.
    Returns (dir_user_or_None, is_session_verified).
    """
    # 1. Fixed per-person agent token binding takes top priority
    if agent.get("bound_user_id"):
        u = get_directory_user_by_id(int(agent["bound_user_id"]))
        if u and session_id:
            _bind_session_user(session_id, u, verified=False)
        sess_verified = False
        if session_id:
            conn = get_conn()
            try:
                r = conn.execute("SELECT user_verified FROM mcp_sessions WHERE session_id = ?", (session_id,)).fetchone()
                sess_verified = bool(r and r["user_verified"])
            finally:
                conn.close()
        return u, sess_verified

    # 2. Explicit user_hint from header / query / tool argument
    sess_uid = None
    sess_verified = False
    if session_id:
        conn = get_conn()
        try:
            r = conn.execute(
                "SELECT matched_user_id, user_verified FROM mcp_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if r:
                sess_uid = r["matched_user_id"]
                sess_verified = bool(r["user_verified"])
        finally:
            conn.close()

    if user_hint:
        u = resolve_directory_user(user_hint)
        if u:
            if sess_uid != u["id"]:
                sess_verified = False
                if session_id:
                    conn = get_conn()
                    try:
                        conn.execute(
                            "UPDATE mcp_sessions SET matched_user_id = ?, matched_username = ?, user_verified = 0 WHERE session_id = ?",
                            (u["id"], f"{u['display_name']} ({u['username']}/{u['identity_source']})", session_id),
                        )
                        conn.commit()
                    finally:
                        conn.close()
            return u, sess_verified
        return None, False

    # 3. Previously bound user in current MCP session
    if sess_uid:
        u = get_directory_user_by_id(int(sess_uid))
        return u, sess_verified

    return None, False


def _effective_max_risk(agent_level: str, user_level: Optional[str]) -> str:
    if not user_level:
        return agent_level
    a_ord = RISK_LEVEL_ORDER.get(agent_level.upper(), 1)
    u_ord = RISK_LEVEL_ORDER.get(user_level.upper(), 1)
    min_ord = min(a_ord, u_ord)
    for k, v in RISK_LEVEL_ORDER.items():
        if v == min_ord:
            return k
    return "L1"


def _actor_audit_label(agent: Dict[str, Any], dir_user: Optional[Dict[str, Any]]) -> str:
    if dir_user:
        return f"{agent['name']} [用户:{dir_user['username']}]"
    return agent["name"]


_ASSET_TO_SKILL_CATEGORY: Dict[str, str] = {
    "linux": "linux",
    "windows": "windows",
    "network": "network",
    "security": "security",
    "database": "database",
    "cloud": "cloud",
    "virtualization": "cloud",
    "business_system": "cloud",
}


def _compute_scoped_skill_categories(
    agent: Dict[str, Any],
    dir_user: Optional[Dict[str, Any]] = None,
) -> Optional[Set[str]]:
    """
    When either the token (`agent`) or the employee (`dir_user`) is scoped to specific assets
    (not wildcard `*`), restrict visible Ops Skills (SOPs) to the categories of those accessible assets.
    Returns `None` only when both token and user have wildcard asset access.
    """
    agent_ids = agent.get("allowed_asset_ids")
    agent_zones = agent.get("allowed_zones")
    agent_wildcard = (agent_ids is None or "*" in agent_ids) and (agent_zones is None or "*" in agent_zones)

    user_wildcard = True
    if dir_user:
        from app.iam import compute_effective_user_grants

        eff = compute_effective_user_grants(dir_user)
        user_wildcard = ("*" in eff["effective_asset_ids"]) or ("*" in eff["effective_zones"])

    if agent_wildcard and user_wildcard:
        return None

    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM assets WHERE enabled = 1 AND is_honeypot = 0").fetchall()
    finally:
        conn.close()

    cats: Set[str] = set()
    for r in rows:
        a = serialize_asset(r, include_cred_meta=False)
        if not agent_can_access_asset(agent, a):
            continue
        if dir_user and not user_can_access_asset(dir_user, a):
            continue
        cat_raw = str(a.get("category") or "").strip().lower()
        proto_raw = str(a.get("protocol") or "").strip().lower()
        if proto_raw == "sql":
            cats.add("database")
        elif cat_raw in _ASSET_TO_SKILL_CATEGORY:
            cats.add(_ASSET_TO_SKILL_CATEGORY[cat_raw])
        elif cat_raw:
            cats.add(cat_raw)
    return cats


def _agent_allowed_skills(
    agent: Dict[str, Any],
    dir_user: Optional[Dict[str, Any]] = None,
    category_filter: Optional[str] = None,
) -> List[Dict[str, Any]]:
    raw_allowed_cats = agent.get("allowed_skill_categories")
    allowed_cats = ["*"] if raw_allowed_cats is None else raw_allowed_cats
    raw_user_cats = dir_user.get("allowed_skill_categories") if dir_user else ["*"]
    user_cats = ["*"] if raw_user_cats is None else raw_user_cats
    scoped_asset_cats = _compute_scoped_skill_categories(agent, dir_user=dir_user)

    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM skills WHERE enabled = 1 ORDER BY id ASC").fetchall()
        items = []
        for r in rows:
            d = dict(r)
            if "*" not in allowed_cats and d["category"] not in allowed_cats:
                continue
            if "*" not in user_cats and d["category"] not in user_cats:
                continue
            if scoped_asset_cats is not None and d["category"] not in scoped_asset_cats:
                continue
            if category_filter and d["category"].lower() != category_filter.lower():
                continue
            items.append(d)
        return items
    finally:
        conn.close()


def _create_approval_ticket(
    *,
    session_id: str,
    conversation_id: str = "",
    requester_username: str = "",
    agent_label: str,
    agent: Dict[str, Any],
    asset: Dict[str, Any],
    action_type: str,
    payload: Dict[str, Any],
    risk_level: str,
    reason: str,
) -> Tuple[int, bool]:
    sec_pol = get_security_policy()
    four_eyes = 1 if sec_pol.get("four_eyes_enabled", True) else 0
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO approvals (
                session_id, conversation_id, requester_username, four_eyes_required,
                agent_id, agent_name, asset_id, asset_name, protocol,
                action_type, payload_json, risk_level, reason, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                session_id or "",
                conversation_id or "",
                requester_username or "",
                four_eyes,
                agent["id"],
                agent_label,
                asset["id"],
                asset["name"],
                asset["protocol"],
                action_type,
                json.dumps(payload, ensure_ascii=False),
                risk_level,
                reason,
                utc_now_iso(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid), bool(four_eyes)
    finally:
        conn.close()


async def execute_mcp_tool(
    agent: Dict[str, Any],
    tool_name: str,
    arguments: Dict[str, Any],
    session_id: str = "",
    conversation_id: str = "",
    client_ip: str = "",
    user_agent: str = "",
    header_user_hint: str = "",
) -> Dict[str, Any]:
    """Core dispatcher enforcing Agent + Enterprise User (AD/Feishu) asset & MCP tool authorization."""
    req_json_str = redact_sensitive_output(json.dumps(arguments or {}, ensure_ascii=False))
    arg_user_hint = (arguments.get("operator_user") or "").strip()
    effective_hint = arg_user_hint or header_user_hint
    conv_id = (arguments.get("conversation_id") or conversation_id or "").strip()[:120]

    if conv_id and session_id:
        conn = get_conn()
        try:
            conn.execute(
                "UPDATE mcp_sessions SET conversation_id = ? WHERE session_id = ? AND (conversation_id IS NULL OR conversation_id = '')",
                (conv_id, session_id),
            )
            conn.commit()
        finally:
            conn.close()

    # 00A. Global Emergency Kill-Switch (Panic Lockdown)
    ai_def_cfg = get_ai_defense_settings(decrypt_secret=False)["config"]
    if ai_def_cfg.get("panic_kill_switch"):
        kill_msg = "【全局紧急熔断 Kill-Switch 已激活】管理员已暂停所有外部智能体 MCP 操作通道，待安全事件解除后恢复。"
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="kill_switch_block",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=kill_msg,
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=conv_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
            tool_name=tool_name,
            action_summary="全局紧急熔断开关 (Kill-Switch) 阻断",
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="blocked",
            status_code=503,
            output_excerpt=kill_msg,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(kill_msg, is_error=True)

    # 00B. AI Prompt Injection & Jailbreak Firewall on incoming tool arguments (built-in & imported MCP tools)
    inspect_blob = " \n ".join(
        str(v)
        for v in (arguments or {}).values()
        if isinstance(v, (str, int, float))
    )
    pi_hit = inspect_prompt_injection(inspect_blob)
    if pi_hit:
        _, pi_reason = pi_hit
        record_agent_security_violation(agent["id"], agent["name"], pi_reason)
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="prompt_firewall_block",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=pi_reason,
            payload_obj={"arguments": _sanitize_json_obj(arguments)},
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=conv_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
            tool_name=tool_name,
            action_summary=pi_reason,
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="blocked",
            status_code=403,
            output_excerpt=pi_reason,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(pi_reason, is_error=True)

    ok_rate, current_count = rate_limiter.check_and_record(
        agent["id"], int(agent.get("rate_limit_per_min") or 30)
    )
    if not ok_rate:
        msg = f"触发速率熔断保护：智能体 [{agent['name']}] 每分钟调用上限为 {agent['rate_limit_per_min']} 次（当前已达 {current_count} 次）"
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=msg,
            payload_obj={"decision": "rate_limited"},
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
            tool_name=tool_name,
            action_summary="速率限制熔断",
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="rate_limited",
            status_code=429,
            output_excerpt=msg,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(msg, is_error=True)

    # 0A. Explicit User Identity Binding & AD Credential Verification Tool
    if tool_name == "bastion_authenticate_user":
        uname = (arguments.get("username") or "").strip()
        ad_pw = arguments.get("ad_password") or ""

        target_person, match_err = resolve_directory_user_with_reason(uname)
        if not target_person:
            msg = f"人员匹配失败：{match_err}"
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                tool_name=tool_name,
                action_summary=f"人员身份匹配失败: {uname}",
                request_payload=json.dumps({"username": uname}),
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(msg, is_error=True)

        if target_person["verify_mode"] == "ad_password":
            if not ad_pw:
                return _mcp_text_result(
                    json.dumps(
                        {
                            "status": "AD_PASSWORD_REQUIRED",
                            "username": target_person["username"],
                            "message": f"员工 [{target_person['display_name']}] 策略要求核验 AD 域口令，请向用户获取域密码后调用 bastion_authenticate_user(username, ad_password)。",
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    is_error=True,
                )
            verified_u, err_msg = await asyncio.to_thread(verify_ad_employee_credentials, target_person["username"], ad_pw)
            if not verified_u:
                record_audit_log(
                    session_id=session_id,
                    agent_id=agent["id"],
                    agent_name=f"{agent['name']} [用户:{target_person['username']}]",
                    tool_name=tool_name,
                    action_summary="AD 员工口令核验未通过",
                    request_payload='{"username":"' + target_person["username"] + '","ad_password":"******"}',
                    risk_level="BLOCKED",
                    decision="unauthorized",
                    status_code=401,
                    output_excerpt=err_msg,
                    client_ip=client_ip,
                    user_agent=user_agent,
                )
                return _mcp_text_result(err_msg, is_error=True)
            _bind_session_user(session_id, verified_u, verified=True)
        else:
            _bind_session_user(session_id, target_person, verified=(target_person["verify_mode"] == "none"))

        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="user_match",
            method_or_tool=tool_name,
            risk_level="L1",
            summary=f"已绑定授权人员: {target_person['display_name']} ({target_person['username']} / 来源:{target_person['identity_source'].upper()})",
            payload_obj={
                "username": target_person["username"],
                "display_name": target_person["display_name"],
                "source": target_person["identity_source"],
                "allowed_mcp_tools": target_person["allowed_mcp_tools"],
                "max_risk_level": target_person["max_risk_level"],
            },
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=_actor_audit_label(agent, target_person),
            tool_name=tool_name,
            action_summary=f"人员身份绑定成功 ({target_person['identity_source'].upper()}:{target_person['username']})",
            request_payload=json.dumps({"username": uname}),
            risk_level="L1",
            decision="allowed",
            status_code=200,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(
            json.dumps(
                {
                    "status": "USER_BOUND",
                    "username": target_person["username"],
                    "display_name": target_person["display_name"],
                    "identity_source": target_person["identity_source"],
                    "max_risk_level": target_person["max_risk_level"],
                    "allowed_mcp_tools": target_person["allowed_mcp_tools"],
                    "message": f"已匹配并绑定授权人员 [{target_person['display_name']}]，后续调用将严格按该员工授权的 MCP 工具与资产范围放行。",
                },
                ensure_ascii=False,
                indent=2,
            )
        )

    # Resolve matched AD / Feishu employee for this invocation
    dir_user, is_user_verified = _resolve_active_person(agent, session_id, effective_hint)
    actor_label = _actor_audit_label(agent, dir_user)

    # 0B. MFA Verification Tool (exempt from MFA interception itself)
    if tool_name == "bastion_verify_mfa":
        otp_code = (arguments.get("otp_code") or "").strip()
        challenge_id = (arguments.get("challenge_id") or "").strip()
        verified_ok, verify_info = await asyncio.to_thread(
            verify_mfa_challenge_code,
            agent=agent,
            session_id=session_id,
            client_ip=client_ip,
            otp_code=otp_code,
            challenge_id=challenge_id,
        )
        if verified_ok and dir_user and session_id:
            _bind_session_user(session_id, dir_user, verified=True)

        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="mfa_verify",
            method_or_tool="bastion_verify_mfa",
            risk_level="L1" if verified_ok else "BLOCKED",
            summary=f"飞书动态码 MFA 二次认证{'通过' if verified_ok else '未通过'}: {verify_info.get('message', '')}",
            payload_obj={"challenge_id": verify_info.get("challenge_id", challenge_id), "status": verify_info.get("status")},
            is_blocked=(not verified_ok),
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name="bastion_verify_mfa",
            action_summary=f"提交飞书动态验证码二次认证 (单号: {verify_info.get('challenge_id', challenge_id or '-')})",
            request_payload='{"otp_code":"******"}',
            risk_level="L1" if verified_ok else "BLOCKED",
            decision="allowed" if verified_ok else "unauthorized",
            status_code=200 if verified_ok else 401,
            output_excerpt=verify_info.get("message", ""),
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(json.dumps(verify_info, ensure_ascii=False, indent=2), is_error=not verified_ok)

    # 0C. Enforce Mandatory Personnel Matching if Agent requires user match, has broken bound_user_id, or caller explicitly passed an unknown user hint
    if agent.get("bound_user_id") and not dir_user:
        return _mcp_text_result("拒绝访问：该智能体绑定的企业人员账号已被禁用或移除", is_error=True)

    if (agent.get("require_user_match") or effective_hint) and not dir_user:
        hint_reason = ""
        if effective_hint:
            _, hint_reason = resolve_directory_user_with_reason(effective_hint)
        deny_msg = (
            (
                f"人员匹配失败：{hint_reason}，拒绝访问任何 MCP 工具与资产。"
                if effective_hint
                else f"需要人员身份匹配：智能体 [{agent['name']}] 已开启【按人员授权匹配（AD/飞书）】策略，当前请求未携带操作人员身份。"
            )
            + " 请确认员工已在堡垒机完成资产/MCP授权绑定，并通过 X-Bastion-User 请求头、operator_user 参数或 bastion_authenticate_user 传入。"
        )
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=deny_msg,
            payload_obj={"user_hint": effective_hint, "require_user_match": True},
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"拒绝未匹配授权员工的 MCP 调用 ({effective_hint or '匿名'})",
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=403,
            output_excerpt=deny_msg,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(deny_msg, is_error=True)

    # Check for active Just-In-Time (JIT) Ephemeral Elevation Grant
    req_asset_id = int(arguments.get("asset_id") or 0) if arguments.get("asset_id") else None
    active_jit = find_active_jit_grant(
        agent_id=agent["id"],
        dir_username=dir_user["username"] if dir_user else "",
        asset_id=req_asset_id,
    )
    if active_jit:
        actor_label = f"{actor_label} [JIT:{active_jit['ticket_no']}]"

    # 0D. Enforce Token-Level Subset Scope + Per-User Allowed MCP Tool Scope & Identity Verification Mode
    is_agent_jit = bool(active_jit and active_jit.get("grantee_type") == "agent")
    if not agent_can_use_mcp_tool(agent, tool_name) and not is_agent_jit:
        msg = f"个人令牌范围收敛拦截：当前 MCP 令牌 [{agent['name']}] 未开放工具或所属资产 [{tool_name}]"
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=msg,
            payload_obj={"agent_allowed_mcp_tools": agent.get("allowed_mcp_tools"), "agent_allowed_asset_ids": agent.get("allowed_asset_ids")},
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"拦截超出个人令牌勾选子集的调用: {tool_name}",
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=403,
            output_excerpt=msg,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(msg, is_error=True)

    if dir_user:
        if not user_can_use_mcp_tool(dir_user, tool_name) and not active_jit:
            msg = (
                f"人员 MCP 工具越权拦截：员工 [{dir_user['display_name']} ({dir_user['username']})]"
                f" 未被授权使用工具 [{tool_name}]（其可用工具范围: {', '.join(dir_user['allowed_mcp_tools'])}）"
            )
            record_agent_security_violation(agent["id"], agent["name"], msg)
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=msg,
                payload_obj={"user": dir_user["username"], "allowed_mcp_tools": dir_user["allowed_mcp_tools"]},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                tool_name=tool_name,
                action_summary=f"拦截人员未授权 MCP 工具调用: {tool_name}",
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(msg, is_error=True)

        if dir_user.get("verify_mode") == "ad_password" and not is_user_verified:
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "USER_AUTH_REQUIRED",
                        "username": dir_user["username"],
                        "verify_mode": "ad_password",
                        "message": f"员工 [{dir_user['display_name']}] 需先完成 AD 域口令身份核验，请向用户询问域密码并调用 bastion_authenticate_user(username='{dir_user['username']}', ad_password=...) 解锁会话。",
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                is_error=True,
            )

    # Estimate risk level before MFA so hard-blocked commands fail immediately
    est_level = "L1"
    call_summary = tool_name
    if tool_name == "bastion_exec_command":
        cmd_preview = (arguments.get("command") or "").strip()
        call_summary = f"CLI: {cmd_preview[:140]}"
        aid = int(arguments.get("asset_id") or 0)
        fetched_pre = get_asset_with_decrypted_creds(aid)
        if fetched_pre:
            est_level, _ = classify_command(fetched_pre[0]["protocol"], cmd_preview)
            if est_level != "BLOCKED" and inspect_lateral_movement(
                action_type="command",
                protocol=fetched_pre[0]["protocol"],
                content=cmd_preview,
                current_asset=fetched_pre[0],
                agent=agent,
                dir_user=dir_user,
                record_hit=False,
            ):
                est_level = "BLOCKED"
    elif tool_name == "bastion_exec_sql":
        sql_preview = (arguments.get("sql") or "").strip()
        call_summary = f"SQL: {sql_preview[:140]}"
        est_level, _ = classify_sql_query(sql_preview)
        aid = int(arguments.get("asset_id") or 0)
        fetched_pre = get_asset_with_decrypted_creds(aid)
        if fetched_pre and est_level != "BLOCKED" and inspect_lateral_movement(
            action_type="sql",
            protocol="sql",
            content=sql_preview,
            current_asset=fetched_pre[0],
            agent=agent,
            dir_user=dir_user,
            record_hit=False,
        ):
            est_level = "BLOCKED"
    elif tool_name == "bastion_call_api":
        m_pre = (arguments.get("method") or "GET").upper().strip()
        p_pre = (arguments.get("endpoint_path") or "").strip()
        call_summary = f"API: {m_pre} {p_pre[:120]}"
        est_level, _ = classify_api_call(m_pre, p_pre)
    elif tool_name in ("bastion_upload_file", "bastion_download_file"):
        rp_pre = (arguments.get("remote_path") or "").strip()
        dir_pre = "upload" if tool_name == "bastion_upload_file" else "download"
        call_summary = f"FILE {dir_pre.upper()}: {rp_pre[:120]}"
        est_level, _ = classify_file_transfer(dir_pre, rp_pre)
    else:
        imp_pre = get_imported_tool_with_server(tool_name)
        if imp_pre:
            t_pre, s_pre, _ = imp_pre
            call_summary = f"MCP[{s_pre['name']}]: {t_pre['orig_name']}"
            est_level = t_pre["risk_level"]
            if not s_pre["enabled"] or not t_pre["enabled"] or validate_imported_tool_params(t_pre, arguments):
                est_level = "BLOCKED"

    # Build effective agent context for MFA (route 1-on-1 Feishu App Bot OTP by matched person's Name/Email/OpenID)
    mfa_agent_ctx = dict(agent)
    if dir_user and dir_user.get("verify_mode") == "feishu_otp":
        mfa_agent_ctx["mfa_policy"] = "always"

    if est_level != "BLOCKED":
        mfa_ok, mfa_challenge = await asyncio.to_thread(
            check_or_issue_mfa_challenge,
            agent=mfa_agent_ctx,
            session_id=session_id,
            client_ip=client_ip,
            tool_name=tool_name,
            action_summary=call_summary,
            estimated_risk_level=est_level,
            dir_user=dir_user,
        )
        if not mfa_ok and mfa_challenge:
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="mfa_challenge",
                method_or_tool=tool_name,
                risk_level="L2",
                summary=f"触发飞书动态 MFA 二次认证拦截 (单号: {mfa_challenge.get('challenge_id')})",
                payload_obj=mfa_challenge,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                tool_name=tool_name,
                action_summary=f"[待MFA验证] {call_summary}",
                request_payload=req_json_str,
                risk_level=est_level,
                decision="mfa_required",
                status_code=202,
                output_excerpt=mfa_challenge.get("message", ""),
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(mfa_challenge, ensure_ascii=False, indent=2),
                is_error=(mfa_challenge.get("status") == "MFA_DELIVERY_FAILED"),
            )

    user_eff_risk = compute_effective_user_grants(dir_user)["effective_max_risk_level"] if dir_user else None
    effective_max_risk = _effective_max_risk(agent["max_risk_level"], user_eff_risk)
    if active_jit:
        jit_lvl = active_jit["elevated_risk_level"]
        if RISK_LEVEL_ORDER.get(jit_lvl, 1) > RISK_LEVEL_ORDER.get(effective_max_risk, 1):
            effective_max_risk = jit_lvl

    def _sanitize_remote_output(raw_out: str, asset_label: str) -> str:
        cleaned, pi_hits = sanitize_indirect_prompt_injection(raw_out)
        if pi_hits:
            warn = f"检测到并剥离来自资产 [{asset_label}] 输出中的间接提示词注入载荷: {'; '.join(pi_hits)}"
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="indirect_prompt_sanitized",
                method_or_tool=tool_name,
                risk_level="L2",
                summary=warn,
                payload_obj={"hits": pi_hits},
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="context",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=asset_label,
                tool_name="indirect_prompt_firewall",
                action_summary=warn,
                risk_level="L2",
                decision="allowed",
                status_code=200,
                output_excerpt=warn,
                client_ip=client_ip,
                user_agent=user_agent,
            )
        return cleaned

    # 1. List authorized assets (filtered by BOTH agent scope AND matched user's granted assets!)
    if tool_name == "bastion_list_assets":
        cat_filter = (arguments.get("category") or "").strip().lower()
        zone_filter = (arguments.get("zone") or "").strip().lower()
        conn = get_conn()
        try:
            rows = conn.execute("SELECT * FROM assets WHERE enabled = 1 ORDER BY id ASC").fetchall()
            visible = []
            for r in rows:
                a = serialize_asset(r, include_cred_meta=False)
                jit_for_asset = find_active_jit_grant(
                    agent_id=agent["id"],
                    dir_username=dir_user["username"] if dir_user else "",
                    asset_id=a["id"],
                )
                if not agent_can_access_asset(agent, a):
                    if not (jit_for_asset and jit_for_asset.get("grantee_type") == "agent"):
                        continue
                if not jit_for_asset:
                    if dir_user and not user_can_access_asset(dir_user, a):
                        continue
                if cat_filter and a["category"].lower() != cat_filter:
                    continue
                if zone_filter and a["zone"].lower() != zone_filter:
                    continue
                item_info: Dict[str, Any] = {
                    "asset_id": a["id"],
                    "name": a["name"],
                    "category": a["category"],
                    "protocol": a["protocol"],
                    "host": a["host"],
                    "port": a["port"],
                    "zone": a["zone"],
                    "tags": a["tags"],
                    "description": a["description"],
                }
                if jit_for_asset:
                    item_info["jit_grant_ticket"] = jit_for_asset["ticket_no"]
                    item_info["jit_expires_at"] = jit_for_asset["expires_at"]
                if a["protocol"] == "sql":
                    ext = a.get("extra_config") or {}
                    item_info["db_engine"] = ext.get("db_engine", "postgresql")
                    if ext.get("database") or ext.get("service_name"):
                        item_info["database"] = ext.get("database") or ext.get("service_name")
                visible.append(item_info)
        finally:
            conn.close()

        resp_payload: Dict[str, Any] = {"authorized_assets": visible}
        if dir_user:
            resp_payload["matched_user"] = {
                "username": dir_user["username"],
                "display_name": dir_user["display_name"],
                "source": dir_user["identity_source"],
                "effective_max_risk_level": effective_max_risk,
            }
        out_str = json.dumps(resp_payload, ensure_ascii=False, indent=2)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"查询授权匹配资产列表 (返回 {len(visible)} 台)",
            request_payload=req_json_str,
            risk_level="L1",
            decision="allowed",
            status_code=200,
            output_excerpt=out_str[:1000],
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(out_str)

    # 2. List Skills
    if tool_name == "bastion_list_skills":
        skills = _agent_allowed_skills(agent, dir_user=dir_user, category_filter=arguments.get("category"))
        summary = [
            {"slug": s["slug"], "title": s["title"], "category": s["category"], "description": s["description"]}
            for s in skills
        ]
        out_str = json.dumps({"skills": summary}, ensure_ascii=False, indent=2)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"查询运维 Skill 列表 (返回 {len(summary)} 项)",
            request_payload=req_json_str,
            risk_level="L1",
            decision="allowed",
            status_code=200,
            output_excerpt=out_str[:1000],
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(out_str)

    # 3. Get Skill SOP content
    if tool_name == "bastion_get_skill":
        slug = (arguments.get("slug") or "").strip()
        skills = _agent_allowed_skills(agent, dir_user=dir_user)
        matched = next((s for s in skills if s["slug"] == slug), None)
        if not matched:
            return _mcp_text_result(f"未找到或无权访问该运维 Skill: {slug}", is_error=True)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"读取运维 Skill: {slug}",
            request_payload=req_json_str,
            risk_level="L1",
            decision="allowed",
            status_code=200,
            output_excerpt=matched["title"],
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(matched["content"])

    # 4. Query L3 Approval ticket
    if tool_name == "bastion_get_approval":
        approval_id = int(arguments.get("approval_id") or 0)
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM approvals WHERE id = ? AND agent_id = ?",
                (approval_id, agent["id"]),
            ).fetchone()
            if not row:
                return _mcp_text_result(f"未找到属于当前智能体的审批单 #{approval_id}", is_error=True)
            info = {
                "approval_id": row["id"],
                "asset_name": row["asset_name"],
                "action_type": row["action_type"],
                "risk_level": row["risk_level"],
                "status": row["status"],
                "four_eyes_required": bool(row["four_eyes_required"]),
                "first_reviewer": row["first_reviewer"],
                "first_review_note": row["first_review_note"],
                "second_reviewer": row["second_reviewer"],
                "second_review_note": row["second_review_note"],
                "reviewer": row["reviewer"],
                "review_note": row["review_note"],
                "execution_output": redact_sensitive_output(row["execution_output"] or ""),
                "created_at": row["created_at"],
                "reviewed_at": row["reviewed_at"],
            }
            out_str = json.dumps(info, ensure_ascii=False, indent=2)
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=row["asset_id"],
                asset_name=row["asset_name"],
                protocol=row["protocol"],
                tool_name=tool_name,
                action_summary=f"查询审批单 #{approval_id} 状态 ({row['status']})",
                request_payload=req_json_str,
                risk_level="L1",
                decision="allowed",
                status_code=200,
                output_excerpt=out_str[:1000],
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(out_str)
        finally:
            conn.close()

    # Helper to verify Honeypot Trap, Agent Scope, Matched Person Scope, JIT Grant & Change Window
    def _verify_asset_permission(target_asset: Dict[str, Any], action_text: str) -> Optional[str]:
        # Canary Honeypot Trap: touching a decoy asset immediately freezes compromised Agent Token!
        if target_asset.get("is_honeypot"):
            if ai_def_cfg.get("auto_freeze_on_honeypot", True):
                freeze_compromised_agent(
                    agent["id"], f"触碰高交互蜜罐诱捕资产 [{target_asset['name']}]，疑似智能体失控或遭提示词劫持"
                )
            return (
                f"【蜜罐诱捕告警 HONEYPOT_TRAP】检测到智能体 [{agent['name']}] 试图访问欺骗诱捕资产 [{target_asset['name']}]！"
                f" 已自动熔断并冻结当前 Agent Token，事件已记入等保 2.0 不可篡改哈希链。"
            )

        if not agent_can_access_asset(agent, target_asset):
            if not (active_jit and active_jit.get("grantee_type") == "agent"):
                record_agent_security_violation(agent["id"], agent["name"], f"越权探测资产 {target_asset['name']}")
                return f"拒绝访问：智能体 [{agent['name']}] 无权操作资产 [{target_asset['name']}]（安全域: {target_asset['zone']}）"
        if active_jit:
            return None
        if dir_user and not user_can_access_asset(dir_user, target_asset):
            record_agent_security_violation(agent["id"], agent["name"], f"员工越权探测资产 {target_asset['name']}")
            return (
                f"人员资产匹配越权拦截：员工 [{dir_user['display_name']} ({dir_user['username']})]"
                f" 未被授权访问资产 [{target_asset['name']}]（安全域: {target_asset['zone']}）"
            )
        return None

    def _check_change_window_for_l3(risk_lvl: str) -> Optional[str]:
        if risk_lvl != "L3":
            return None
        if active_jit and active_jit.get("bypass_change_window"):
            return None
        in_win, win_err = is_within_change_window()
        return None if in_win else win_err

    async def _enforce_lateral_guard(
        target_asset: Dict[str, Any],
        act_type: str,
        raw_text: str,
        act_summary: str,
        ev_cat: str = "command",
    ) -> Optional[Dict[str, Any]]:
        lm_hit = inspect_lateral_movement(
            action_type=act_type,
            protocol=target_asset["protocol"],
            content=raw_text,
            current_asset=target_asset,
            agent=agent,
            dir_user=dir_user,
            record_hit=True,
        )
        if not lm_hit:
            return None
        lm_reason = lm_hit["reason"]
        if lm_hit["rule_code"] == "LM-HONEYPOT-PIVOT" and ai_def_cfg.get("auto_freeze_on_honeypot", True):
            freeze_compromised_agent(agent["id"], lm_reason)
        else:
            record_agent_security_violation(agent["id"], agent["name"], lm_reason)

        await asyncio.to_thread(
            send_feishu_danger_alert,
            agent_name=actor_label,
            asset_name=target_asset["name"],
            protocol=target_asset["protocol"],
            action_text=act_summary[:300],
            block_reason=lm_reason,
        )
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="lateral_movement_block",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=lm_reason,
            payload_obj={
                "source_asset": target_asset["name"],
                "rule_code": lm_hit["rule_code"],
                "vector": lm_hit["vector"],
                "target": lm_hit["target"],
            },
            is_blocked=True,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=conv_id,
            event_category=ev_cat,
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_id=target_asset["id"],
            asset_name=target_asset["name"],
            protocol=target_asset["protocol"],
            tool_name=tool_name,
            action_summary=f"[横向移动拦截:{lm_hit['rule_code']}] {act_summary[:260]}",
            request_payload=req_json_str,
            risk_level="BLOCKED",
            decision="blocked",
            status_code=403,
            output_excerpt=lm_reason,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(lm_reason, is_error=True)

    # 5. Execute CLI Command (SSH / WinRM / Telnet)
    if tool_name == "bastion_exec_command":
        asset_id = int(arguments.get("asset_id") or 0)
        command = (arguments.get("command") or "").strip()
        shell = (arguments.get("shell") or "powershell").strip()
        user_reason = (arguments.get("reason") or "").strip()

        fetched = get_asset_with_decrypted_creds(asset_id)
        if not fetched:
            return _mcp_text_result(f"目标资产 ID={asset_id} 不存在", is_error=True)
        asset, creds = fetched

        perm_err = _verify_asset_permission(asset, command)
        if perm_err:
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=perm_err,
                payload_obj={"asset": asset["name"], "user": dir_user["username"] if dir_user else None, "command": command},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=perm_err,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(perm_err, is_error=True)

        if asset["protocol"] not in ("ssh", "winrm", "telnet"):
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，请使用匹配的专用工具",
                is_error=True,
            )

        lm_blocked = await _enforce_lateral_guard(asset, "command", command, command, "command")
        if lm_blocked:
            return lm_blocked

        classified_lvl, cls_reason = classify_command(asset["protocol"], command, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=effective_max_risk,
            require_l3_approval=agent["require_l3_approval"],
            classified_level=classified_lvl,
            reason=cls_reason,
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level=decision.risk_level,
            summary=f"[{asset['name']}] 策略判定: {decision.risk_level} — {decision.reason}",
            payload_obj={
                "asset": asset["name"],
                "matched_user": dir_user["username"] if dir_user else None,
                "command": command,
                "risk_level": decision.risk_level,
                "allowed": decision.allowed,
                "reason": decision.reason,
            },
            is_blocked=(not decision.allowed),
            is_approval=decision.requires_approval,
        )

        if not decision.allowed:
            record_agent_security_violation(agent["id"], agent["name"], decision.reason)
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=actor_label,
                    asset_name=asset["name"],
                    protocol=asset["protocol"],
                    action_text=command,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="blocked",
                status_code=403,
                output_excerpt=decision.reason,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(decision.reason, is_error=True)

        win_err = _check_change_window_for_l3(decision.risk_level)
        if win_err:
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt=win_err,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(win_err, is_error=True)

        exec_payload = {"command": command, "shell": shell}
        if decision.requires_approval:
            combined_reason = f"{decision.reason}" + (f" | 申请说明: {user_reason}" if user_reason else "")
            ticket_id, is_four_eyes = _create_approval_ticket(
                session_id=session_id,
                conversation_id=conv_id,
                requester_username=dir_user["username"] if dir_user else "",
                agent_label=actor_label,
                agent=agent,
                asset=asset,
                action_type="command",
                payload=exec_payload,
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="approval",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成{'四眼复核' if is_four_eyes else ''}审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "four_eyes_required": is_four_eyes,
                        "risk_level": decision.risk_level,
                        "message": f"该操作属于 L3 生产变更级指令，已生成{'双人四眼复核' if is_four_eyes else '人工'}审批单 #{ticket_id}。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector(asset["protocol"])
        res = await asyncio.to_thread(connector.execute, asset, creds, exec_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = _sanitize_remote_output(
            safe_out if not safe_err else f"{safe_out}\n[STDERR/ERROR]\n{safe_err}".strip(),
            asset["name"],
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_to_asset",
            event_type="connector_exec",
            method_or_tool=f"{asset['protocol'].upper()} -> {asset['name']}",
            risk_level=decision.risk_level,
            summary=f"目标设备执行完成 (退出码: {res.exit_code}, 耗时: {res.duration_ms}ms)",
            payload_obj={"asset": asset["name"], "command": command, "exit_code": res.exit_code, "output": combined[:8000]},
            duration_ms=res.duration_ms,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_id=asset["id"],
            asset_name=asset["name"],
            protocol=asset["protocol"],
            tool_name=tool_name,
            action_summary=command,
            request_payload=req_json_str,
            risk_level=decision.risk_level,
            decision="allowed",
            status_code=res.exit_code,
            output_excerpt=combined[:2000],
            duration_ms=res.duration_ms,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(
            f"[资产: {asset['name']} | 协议: {asset['protocol'].upper()} | 风险等级: {decision.risk_level} | 退出码: {res.exit_code} | 耗时: {res.duration_ms}ms]\n{combined}",
            is_error=not res.success,
        )

    # 6. Execute Cloud / Security Appliance REST API call
    if tool_name == "bastion_call_api":
        asset_id = int(arguments.get("asset_id") or 0)
        method = (arguments.get("method") or "GET").upper().strip()
        endpoint_path = (arguments.get("endpoint_path") or "").strip()
        query_params = arguments.get("query_params") or {}
        json_body = arguments.get("json_body")
        user_reason = (arguments.get("reason") or "").strip()

        fetched = get_asset_with_decrypted_creds(asset_id)
        if not fetched:
            return _mcp_text_result(f"目标资产 ID={asset_id} 不存在", is_error=True)
        asset, creds = fetched

        action_desc = f"{method} {endpoint_path}"
        perm_err = _verify_asset_permission(asset, action_desc)
        if perm_err:
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=perm_err,
                payload_obj={"asset": asset["name"], "api": action_desc},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=perm_err,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(perm_err, is_error=True)

        if asset["protocol"] != "api":
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，并非 api 资产",
                is_error=True,
            )

        classified_lvl, cls_reason = classify_api_call(method, endpoint_path, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=effective_max_risk,
            require_l3_approval=agent["require_l3_approval"],
            classified_level=classified_lvl,
            reason=cls_reason,
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level=decision.risk_level,
            summary=f"[{asset['name']}] API 策略判定: {decision.risk_level} — {decision.reason}",
            payload_obj={"asset": asset["name"], "api": action_desc, "risk_level": decision.risk_level, "reason": decision.reason},
            is_blocked=(not decision.allowed),
            is_approval=decision.requires_approval,
        )

        if not decision.allowed:
            record_agent_security_violation(agent["id"], agent["name"], decision.reason)
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=actor_label,
                    asset_name=asset["name"],
                    protocol="api",
                    action_text=action_desc,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="api",
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="blocked",
                status_code=403,
                output_excerpt=decision.reason,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(decision.reason, is_error=True)

        api_payload = {
            "method": method,
            "endpoint_path": endpoint_path,
            "query_params": query_params,
            "json_body": json_body,
        }
        if decision.requires_approval:
            combined_reason = f"{decision.reason}" + (f" | 申请说明: {user_reason}" if user_reason else "")
            ticket_id, is_four_eyes = _create_approval_ticket(
                session_id=session_id,
                conversation_id=conv_id,
                requester_username=dir_user["username"] if dir_user else "",
                agent_label=actor_label,
                agent=agent,
                asset=asset,
                action_type="api",
                payload=api_payload,
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="approval",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="api",
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成 API 变更{'四眼复核' if is_four_eyes else ''}审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "four_eyes_required": is_four_eyes,
                        "risk_level": decision.risk_level,
                        "message": f"该写操作 API 请求已转入运维堡垒机{'四眼复核' if is_four_eyes else '人工'}审批队列（审批单 #{ticket_id}）。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector("api")
        res = await asyncio.to_thread(connector.execute, asset, creds, api_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = _sanitize_remote_output(
            safe_out if not safe_err else f"{safe_out}\n{safe_err}".strip(),
            asset["name"],
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_to_asset",
            event_type="connector_exec",
            method_or_tool=f"API -> {asset['name']}",
            risk_level=decision.risk_level,
            summary=f"目标 API 响应完成 (状态码: {res.exit_code}, 耗时: {res.duration_ms}ms)",
            payload_obj={"asset": asset["name"], "api": action_desc, "status_code": res.exit_code, "output": combined[:8000]},
            duration_ms=res.duration_ms,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_id=asset["id"],
            asset_name=asset["name"],
            protocol="api",
            tool_name=tool_name,
            action_summary=action_desc,
            request_payload=req_json_str,
            risk_level=decision.risk_level,
            decision="allowed",
            status_code=res.exit_code,
            output_excerpt=combined[:2000],
            duration_ms=res.duration_ms,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(
            f"[资产: {asset['name']} | API {action_desc} | 风险等级: {decision.risk_level} | 耗时: {res.duration_ms}ms]\n{combined}",
            is_error=not res.success,
        )

    # 7. Execute SQL Database Query / DML (MySQL / PostgreSQL / SQL Server / Oracle)
    if tool_name == "bastion_exec_sql":
        asset_id = int(arguments.get("asset_id") or 0)
        sql = (arguments.get("sql") or "").strip()
        db_override = (arguments.get("database") or "").strip()
        max_rows = max(1, min(int(arguments.get("max_rows") or 100), 500))
        user_reason = (arguments.get("reason") or "").strip()

        fetched = get_asset_with_decrypted_creds(asset_id)
        if not fetched:
            return _mcp_text_result(f"目标资产 ID={asset_id} 不存在", is_error=True)
        asset, creds = fetched

        perm_err = _verify_asset_permission(asset, sql)
        if perm_err:
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=perm_err,
                payload_obj={"asset": asset["name"], "sql": sql[:500]},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=sql[:300],
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=perm_err,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(perm_err, is_error=True)

        if asset["protocol"] != "sql":
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，并非 sql 数据库资产",
                is_error=True,
            )

        lm_sql_blocked = await _enforce_lateral_guard(asset, "sql", sql, sql, "command")
        if lm_sql_blocked:
            return lm_sql_blocked

        classified_lvl, cls_reason = classify_sql_query(sql, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=effective_max_risk,
            require_l3_approval=agent["require_l3_approval"],
            classified_level=classified_lvl,
            reason=cls_reason,
        )

        engine_label = (asset.get("extra_config") or {}).get("db_engine", "sql").upper()
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level=decision.risk_level,
            summary=f"[{asset['name']} ({engine_label})] SQL 策略判定: {decision.risk_level} — {decision.reason}",
            payload_obj={"asset": asset["name"], "engine": engine_label, "sql": sql, "risk_level": decision.risk_level, "reason": decision.reason},
            is_blocked=(not decision.allowed),
            is_approval=decision.requires_approval,
        )

        if not decision.allowed:
            record_agent_security_violation(agent["id"], agent["name"], decision.reason)
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=actor_label,
                    asset_name=asset["name"],
                    protocol="sql",
                    action_text=sql,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="sql",
                tool_name=tool_name,
                action_summary=sql[:300],
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="blocked",
                status_code=403,
                output_excerpt=decision.reason,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(decision.reason, is_error=True)

        is_readonly = decision.risk_level in ("L1", "L2")
        sql_payload = {
            "sql": sql,
            "database": db_override,
            "max_rows": max_rows,
            "readonly": is_readonly,
        }

        if decision.requires_approval:
            combined_reason = f"{decision.reason}" + (f" | 申请说明: {user_reason}" if user_reason else "")
            ticket_id, is_four_eyes = _create_approval_ticket(
                session_id=session_id,
                conversation_id=conv_id,
                requester_username=dir_user["username"] if dir_user else "",
                agent_label=actor_label,
                agent=agent,
                asset=asset,
                action_type="sql",
                payload={**sql_payload, "readonly": False},
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="approval",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="sql",
                tool_name=tool_name,
                action_summary=sql[:300],
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成数据库 SQL 变更{'四眼复核' if is_four_eyes else ''}审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "four_eyes_required": is_four_eyes,
                        "risk_level": decision.risk_level,
                        "message": f"该数据库写操作已转入运维堡垒机{'四眼复核' if is_four_eyes else '人工'}审批队列（审批单 #{ticket_id}）。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector("sql")
        res = await asyncio.to_thread(connector.execute, asset, creds, sql_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = _sanitize_remote_output(
            safe_out if not safe_err else f"{safe_out}\n[SQL ERROR]\n{safe_err}".strip(),
            asset["name"],
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_to_asset",
            event_type="connector_exec",
            method_or_tool=f"{engine_label} -> {asset['name']}",
            risk_level=decision.risk_level,
            summary=f"数据库执行完成 (状态码: {res.exit_code}, 耗时: {res.duration_ms}ms)",
            payload_obj={"asset": asset["name"], "engine": engine_label, "sql": sql, "output": combined[:8000]},
            duration_ms=res.duration_ms,
        )
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_id=asset["id"],
            asset_name=asset["name"],
            protocol="sql",
            tool_name=tool_name,
            action_summary=sql[:300],
            request_payload=req_json_str,
            risk_level=decision.risk_level,
            decision="allowed",
            status_code=res.exit_code,
            output_excerpt=combined[:2000],
            duration_ms=res.duration_ms,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(
            f"[资产: {asset['name']} | 数据库: {engine_label} | 风险等级: {decision.risk_level} | 耗时: {res.duration_ms}ms]\n{combined}",
            is_error=not res.success,
        )

    # 8. Governed File Transfer (SFTP / WinRM Upload & Download with SHA-256 Hash Chain)
    if tool_name in ("bastion_upload_file", "bastion_download_file"):
        asset_id = int(arguments.get("asset_id") or 0)
        remote_path = (arguments.get("remote_path") or "").strip()
        direction = "upload" if tool_name == "bastion_upload_file" else "download"
        encoding = (arguments.get("encoding") or "utf-8").strip().lower()
        raw_content = arguments.get("content") or ""
        user_reason = (arguments.get("reason") or "").strip()

        fetched = get_asset_with_decrypted_creds(asset_id)
        if not fetched:
            return _mcp_text_result(f"目标资产 ID={asset_id} 不存在", is_error=True)
        asset, creds = fetched

        action_desc = f"[{direction.upper()}] {remote_path}"
        perm_err = _verify_asset_permission(asset, action_desc)
        if perm_err:
            record_file_transfer_ledger(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                matched_username=dir_user["username"] if dir_user else "",
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                direction=direction,
                remote_path=remote_path,
                file_size=0,
                sha256_hash="",
                status="unauthorized",
                client_ip=client_ip,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="file_transfer",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=json.dumps({"asset_id": asset_id, "remote_path": remote_path, "direction": direction}, ensure_ascii=False),
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=perm_err,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(perm_err, is_error=True)

        if asset["protocol"] not in ("ssh", "winrm"):
            return _mcp_text_result(f"协议 [{asset['protocol']}] 不支持文件传输（仅支持 ssh/SFTP 与 winrm）", is_error=True)

        pre_bytes = b""
        pre_sha256 = ""
        if direction == "upload":
            try:
                pre_bytes = decode_file_payload(raw_content, encoding)
                pre_sha256 = hashlib.sha256(pre_bytes).hexdigest()
            except Exception as exc:
                return _mcp_text_result(f"文件内容编码解析失败: {exc}", is_error=True)

            decoded_text_probe = pre_bytes.decode("utf-8", errors="ignore")
            lm_up_blocked = await _enforce_lateral_guard(
                asset, "file_upload", decoded_text_probe, f"{action_desc} (脚本内容检测)", "file_transfer"
            )
            if lm_up_blocked:
                record_file_transfer_ledger(
                    session_id=session_id,
                    conversation_id=conv_id,
                    agent_id=agent["id"],
                    agent_name=actor_label,
                    matched_username=dir_user["username"] if dir_user else "",
                    asset_id=asset["id"],
                    asset_name=asset["name"],
                    protocol=asset["protocol"],
                    direction=direction,
                    remote_path=remote_path,
                    file_size=len(pre_bytes),
                    sha256_hash=pre_sha256,
                    status="blocked",
                    client_ip=client_ip,
                )
                return lm_up_blocked

        classified_lvl, cls_reason = classify_file_transfer(direction, remote_path, len(pre_bytes))
        decision = evaluate_policy(
            agent_max_level=effective_max_risk,
            require_l3_approval=agent["require_l3_approval"],
            classified_level=classified_lvl,
            reason=cls_reason,
        )

        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level=decision.risk_level,
            summary=f"[{asset['name']}] 文件传输策略判定 ({direction}): {decision.risk_level} — {decision.reason}",
            payload_obj={"asset": asset["name"], "direction": direction, "remote_path": remote_path, "sha256": pre_sha256, "risk_level": decision.risk_level},
            is_blocked=(not decision.allowed),
            is_approval=decision.requires_approval,
        )

        safe_req_meta = json.dumps(
            {
                "asset_id": asset_id,
                "direction": direction,
                "remote_path": remote_path,
                "size_bytes": len(pre_bytes),
                "sha256": pre_sha256,
            },
            ensure_ascii=False,
        )

        if not decision.allowed:
            record_file_transfer_ledger(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                matched_username=dir_user["username"] if dir_user else "",
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                direction=direction,
                remote_path=remote_path,
                file_size=len(pre_bytes),
                sha256_hash=pre_sha256,
                status="blocked",
                client_ip=client_ip,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="file_transfer",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=f"{action_desc} (SHA256:{pre_sha256[:16]})",
                request_payload=safe_req_meta,
                risk_level=decision.risk_level,
                decision="blocked",
                status_code=403,
                output_excerpt=decision.reason,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(decision.reason, is_error=True)

        ft_payload = {
            "direction": direction,
            "remote_path": remote_path,
            "content": raw_content if direction == "upload" else "",
            "encoding": encoding,
            "sha256": pre_sha256,
            "size_bytes": len(pre_bytes),
        }

        if decision.requires_approval:
            combined_reason = f"{decision.reason} [SHA256={pre_sha256[:16]}...]" + (f" | 说明: {user_reason}" if user_reason else "")
            ticket_id, is_four_eyes = _create_approval_ticket(
                session_id=session_id,
                conversation_id=conv_id,
                requester_username=dir_user["username"] if dir_user else "",
                agent_label=actor_label,
                agent=agent,
                asset=asset,
                action_type="file_upload",
                payload=ft_payload,
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_file_transfer_ledger(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                matched_username=dir_user["username"] if dir_user else "",
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                direction=direction,
                remote_path=remote_path,
                file_size=len(pre_bytes),
                sha256_hash=pre_sha256,
                status="pending_approval",
                approval_id=ticket_id,
                client_ip=client_ip,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                event_category="file_transfer",
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=f"{action_desc} ({len(pre_bytes)}B, SHA256:{pre_sha256[:16]})",
                request_payload=safe_req_meta,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"文件上传已挂起转入{'四眼复核' if is_four_eyes else '人工'}审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "four_eyes_required": is_four_eyes,
                        "sha256": pre_sha256,
                        "risk_level": decision.risk_level,
                        "message": f"文件上传属于高危变更操作，已转入{'四眼复核' if is_four_eyes else '人工'}审批队列（工单 #{ticket_id}）。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        before_txt = ""
        if direction == "upload" and encoding == "utf-8":
            try:
                dl_pre, _, _ = await asyncio.to_thread(
                    execute_file_transfer,
                    asset,
                    creds,
                    {"direction": "download", "remote_path": remote_path},
                )
                if dl_pre.success and dl_pre.output.startswith("[文件:") and "\n" in dl_pre.output:
                    before_txt = dl_pre.output.split("\n", 1)[1]
            except Exception:
                before_txt = ""

        res, f_size, f_sha = await asyncio.to_thread(execute_file_transfer, asset, creds, ft_payload)
        if direction == "upload" and encoding == "utf-8" and res.success:
            record_config_snapshot(
                approval_id=None,
                session_id=session_id,
                asset_id=asset["id"],
                asset_name=asset["name"],
                target_path=remote_path,
                before_content=before_txt,
                after_content=raw_content,
            )
        safe_out = _sanitize_remote_output(
            redact_sensitive_output((res.output + ("\n" + res.error if res.error else "")).strip()),
            asset["name"],
        )
        record_file_transfer_ledger(
            session_id=session_id,
            conversation_id=conv_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            matched_username=dir_user["username"] if dir_user else "",
            asset_id=asset["id"],
            asset_name=asset["name"],
            protocol=asset["protocol"],
            direction=direction,
            remote_path=remote_path,
            file_size=f_size,
            sha256_hash=f_sha,
            status="completed" if res.success else "failed",
            client_ip=client_ip,
        )
        append_session_event(
            session_id=session_id,
            direction="bastion_to_asset",
            event_type="file_transfer",
            method_or_tool=f"FILE {direction.upper()} -> {asset['name']}",
            risk_level=decision.risk_level,
            summary=f"文件传输完成: {remote_path} ({f_size} bytes, SHA256={f_sha[:16]}...)",
            payload_obj={"asset": asset["name"], "direction": direction, "remote_path": remote_path, "size": f_size, "sha256": f_sha, "output": safe_out[:4000]},
            duration_ms=res.duration_ms,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=conv_id,
            event_category="file_transfer",
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_id=asset["id"],
            asset_name=asset["name"],
            protocol=asset["protocol"],
            tool_name=tool_name,
            action_summary=f"{action_desc} ({f_size}B, SHA256:{f_sha[:16]})",
            request_payload=safe_req_meta,
            risk_level=decision.risk_level,
            decision="allowed",
            status_code=res.exit_code,
            output_excerpt=safe_out[:2000],
            duration_ms=res.duration_ms,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(safe_out, is_error=not res.success)

    # 9. Same-Conversation Full Context Reporting Tool
    if tool_name == "bastion_report_context":
        c_id = (arguments.get("conversation_id") or conv_id or f"conv_{session_id}").strip()[:120]
        u_prompt = redact_sensitive_output(arguments.get("user_prompt") or "")
        a_reason = redact_sensitive_output(arguments.get("agent_reasoning") or "")
        a_reply = redact_sensitive_output(arguments.get("assistant_reply") or "")

        ctx_obj = {
            "conversation_id": c_id,
            "user_prompt": u_prompt[:4000],
            "agent_reasoning": a_reason[:4000],
            "assistant_reply": a_reply[:4000],
        }
        if session_id:
            conn = get_conn()
            try:
                conn.execute(
                    "UPDATE mcp_sessions SET conversation_id = ?, context_summary = ? WHERE session_id = ?",
                    (c_id, u_prompt[:300], session_id),
                )
                conn.commit()
            finally:
                conn.close()

        append_session_event(
            session_id=session_id,
            direction="agent_to_bastion",
            event_type="conversation_context",
            method_or_tool=f"对话上下文 ({c_id})",
            risk_level="L1",
            summary=f"记录同一对话上下文: {u_prompt[:140]}",
            payload_obj=ctx_obj,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=c_id,
            event_category="context",
            agent_id=agent["id"],
            agent_name=actor_label,
            tool_name=tool_name,
            action_summary=f"[对话:{c_id}] 提问: {u_prompt[:220]}",
            request_payload=json.dumps(ctx_obj, ensure_ascii=False),
            risk_level="L1",
            decision="allowed",
            status_code=200,
            output_excerpt=(a_reply or a_reason)[:1000],
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(
            json.dumps({"status": "CONTEXT_RECORDED", "conversation_id": c_id, "session_id": session_id}, ensure_ascii=False)
        )

    # 8. Custom Imported MCP Tool Dispatch (Fine-Grained Sub-Tool Risk, Param ABAC & Four-Eyes Approval)
    imported_bundle = get_imported_tool_with_server(tool_name)
    if imported_bundle:
        t_cfg, s_cfg, _ = imported_bundle
        mcp_asset_label = f"MCP:{s_cfg['name']}"

        if not s_cfg["enabled"] or not t_cfg["enabled"]:
            dis_msg = f"拒绝调用：自定义 MCP 工具 [{tool_name}] 或所属服务 [{s_cfg['name']}] 已被管理员停用"
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=mcp_asset_label,
                protocol="mcp",
                tool_name=tool_name,
                action_summary=dis_msg,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt=dis_msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(dis_msg, is_error=True)

        # 8A. Parameter-Level ABAC Whitelist / Regex / Enum Guard
        param_hit = validate_imported_tool_params(t_cfg, arguments)
        if param_hit:
            p_code, p_reason = param_hit
            record_agent_security_violation(agent["id"], agent["name"], p_reason)
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="param_guard_block",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=f"[{p_code}] {p_reason}",
                payload_obj={"rule_code": p_code, "arguments": _sanitize_json_obj(arguments)},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=mcp_asset_label,
                protocol="mcp",
                tool_name=tool_name,
                action_summary=f"[{p_code}] {p_reason}",
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt=p_reason,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(f"[{p_code}] {p_reason}", is_error=True)

        # 8B. Global Lockdown Mode Check & Sub-Tool Risk Level Evaluation
        t_risk = (t_cfg.get("risk_level") or "L1").upper()
        dg_state = get_danger_guard_settings()
        if t_risk == "L3" and dg_state.get("enabled") and (dg_state.get("config") or {}).get("block_all_l3"):
            lk_msg = f"【重保封网高危自动拦截模式已开启】当前禁止执行 L3 级自定义 MCP 变更工具 [{tool_name}]"
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=mcp_asset_label,
                protocol="mcp",
                tool_name=tool_name,
                action_summary=lk_msg,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt=lk_msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(lk_msg, is_error=True)

        pol = evaluate_policy(
            agent_max_level=effective_max_risk,
            require_l3_approval=bool(agent.get("require_l3_approval") or t_cfg.get("require_approval")),
            classified_level=t_risk,
            reason=f"自定义 MCP [{s_cfg['name']} -> {t_cfg['orig_name']}]",
        )
        pol_msg = pol.reason
        needs_appr = bool(pol.requires_approval or t_cfg.get("require_approval"))
        if needs_appr and pol.allowed and not pol.requires_approval:
            pol_msg = f"该自定义 MCP 子工具 [{tool_name}] 被配置为强制人工审批复核"

        if not pol.allowed:
            record_agent_security_violation(agent["id"], agent["name"], pol_msg)
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=pol_msg,
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=mcp_asset_label,
                protocol="mcp",
                tool_name=tool_name,
                action_summary=pol_msg,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt=pol_msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(pol_msg, is_error=True)

        if t_risk == "L3" and not (active_jit and active_jit.get("bypass_change_window")):
            win_ok, win_msg = is_within_change_window()
            if not win_ok:
                record_audit_log(
                    session_id=session_id,
                    conversation_id=conv_id,
                    agent_id=agent["id"],
                    agent_name=actor_label,
                    asset_name=mcp_asset_label,
                    protocol="mcp",
                    tool_name=tool_name,
                    action_summary=win_msg,
                    request_payload=req_json_str,
                    risk_level="BLOCKED",
                    decision="blocked",
                    status_code=403,
                    output_excerpt=win_msg,
                    client_ip=client_ip,
                    user_agent=user_agent,
                )
                return _mcp_text_result(win_msg, is_error=True)

        clean_custom_args = {k: v for k, v in (arguments or {}).items() if k not in ("operator_user", "conversation_id")}
        if needs_appr:
            appr_id, four_eyes = _create_approval_ticket(
                session_id=session_id,
                conversation_id=conv_id,
                requester_username=dir_user["username"] if dir_user else "",
                agent_label=actor_label,
                agent=agent,
                asset={"id": 0, "name": mcp_asset_label, "protocol": "mcp"},
                action_type="imported_mcp_tool",
                payload={
                    "qualified_name": tool_name,
                    "orig_name": t_cfg["orig_name"],
                    "server_name": s_cfg["name"],
                    "arguments": clean_custom_args,
                    "operator_user": dir_user["username"] if dir_user else "",
                },
                risk_level=t_risk,
                reason=pol_msg,
            )
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level=t_risk,
                summary=f"自定义 MCP 变更挂起进入审批队列 (单号 #{appr_id})",
                payload_obj={"approval_id": appr_id, "four_eyes": four_eyes},
                is_approval=True,
            )
            record_audit_log(
                session_id=session_id,
                conversation_id=conv_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                asset_name=mcp_asset_label,
                protocol="mcp",
                tool_name=tool_name,
                action_summary=f"[待审批#{appr_id}] {s_cfg['name']}.{t_cfg['orig_name']}",
                request_payload=req_json_str,
                risk_level=t_risk,
                decision="pending_approval",
                status_code=202,
                output_excerpt=pol_msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": appr_id,
                        "four_eyes_required": four_eyes,
                        "tool": tool_name,
                        "message": f"自定义 MCP 高危/变更操作已挂起生成工单 #{appr_id}，待管理员审批通过后由堡垒机自动转发上游 MCP 执行。可调用 bastion_get_approval(approval_id={appr_id}) 查询执行结果。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        # Execute allowed imported MCP tool on upstream server
        ok_call, raw_out, dur_ms = await asyncio.to_thread(call_imported_mcp_tool, tool_name, arguments, dir_user)
        safe_out = _sanitize_remote_output(redact_sensitive_output(raw_out), mcp_asset_label)
        append_session_event(
            session_id=session_id,
            direction="bastion_to_target",
            event_type="target_execution",
            method_or_tool=tool_name,
            risk_level=t_risk,
            summary=f"转发调用自定义 MCP [{s_cfg['name']} -> {t_cfg['orig_name']}] ({'成功' if ok_call else '失败'}, {dur_ms}ms)",
            payload_obj={"output_preview": safe_out[:400]},
            duration_ms=dur_ms,
        )
        record_audit_log(
            session_id=session_id,
            conversation_id=conv_id,
            agent_id=agent["id"],
            agent_name=actor_label,
            asset_name=mcp_asset_label,
            protocol="mcp",
            tool_name=tool_name,
            action_summary=f"调用自定义 MCP [{s_cfg['name']}.{t_cfg['orig_name']}]",
            request_payload=req_json_str,
            risk_level=t_risk,
            decision="allowed",
            status_code=200 if ok_call else 502,
            output_excerpt=safe_out[:1000],
            duration_ms=dur_ms,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        return _mcp_text_result(safe_out, is_error=not ok_call)

    return _mcp_text_result(f"未知的 MCP 工具名称: {tool_name}", is_error=True)


async def handle_jsonrpc_message(
    msg: Dict[str, Any],
    agent: Dict[str, Any],
    session_id: str = "",
    conversation_id: str = "",
    client_ip: str = "",
    user_agent: str = "",
    header_user_hint: str = "",
) -> Optional[Dict[str, Any]]:
    """Process a single MCP JSON-RPC 2.0 request/notification with user-scoped tool filtering & recording."""
    t0 = time.perf_counter()
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    is_tool_call = method == "tools/call"
    tool_label = f"tools/call ({params.get('name', '')})" if is_tool_call else method

    append_session_event(
        session_id=session_id,
        direction="agent_to_bastion",
        event_type="rpc_request",
        method_or_tool=tool_label or "notification",
        risk_level="INFO",
        summary=f"智能体发送 MCP 报文: {tool_label}",
        payload_obj=_sanitize_json_obj(msg),
        is_tool_call=is_tool_call,
    )

    if req_id is None:
        return None

    dir_user, _ = _resolve_active_person(agent, session_id, header_user_hint)
    actor_label = _actor_audit_label(agent, dir_user)

    resp_obj: Dict[str, Any]
    try:
        if method == "initialize":
            client_proto = params.get("protocolVersion") or "2024-11-05"
            supported = {"2024-11-05", "2025-03-26"}
            negotiated = client_proto if client_proto in supported else "2024-11-05"
            c_info = params.get("clientInfo") or {}
            c_name = f"{c_info.get('name', '')} {c_info.get('version', '')}".strip() or user_agent[:80]
            update_mcp_session_client_info(session_id, c_name, negotiated)

            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=actor_label,
                tool_name="mcp_initialize",
                action_summary=f"MCP 协议握手成功 (客户端: {c_name or 'MCP-Client'}, 协议: {negotiated})",
                request_payload=json.dumps(_sanitize_json_obj(params), ensure_ascii=False),
                risk_level="L1",
                decision="allowed",
                status_code=200,
                output_excerpt=f"session_id={session_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )

            result = {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "ai-ops-bastion",
                    "title": APP_NAME,
                    "version": APP_VERSION,
                },
                "instructions": (
                    "您已接入 AI 运维堡垒机（AI Ops Bastion）。平台支持基于 AD / 飞书企业人员身份匹配授权访问的 MCP 工具与设备资产。"
                ),
            }
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": result}

        elif method == "ping":
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {}}

        elif method == "tools/list":
            # Dynamically merge built-in tools + active imported MCP sub-tools, filtered by user scope!
            imported_raw = list_active_imported_tools_for_gateway()
            imported_clean = [{k: v for k, v in ct.items() if k != "_bastion_meta"} for ct in imported_raw]
            all_tools = [*MCP_TOOLS_SCHEMA, *imported_clean]

            if dir_user:
                jit_rec = find_active_jit_grant(agent_id=agent["id"], dir_username=dir_user["username"])
                has_user_jit = jit_rec is not None
                has_agent_jit = bool(jit_rec and jit_rec.get("grantee_type") == "agent")

                conn = get_conn()
                try:
                    arows = conn.execute("SELECT * FROM assets WHERE enabled = 1").fetchall()
                    accessible_protos: Set[str] = set()
                    for ar in arows:
                        a = serialize_asset(ar, include_cred_meta=False)
                        if not agent_can_access_asset(agent, a):
                            if not has_agent_jit:
                                continue
                        jit_a = find_active_jit_grant(
                            agent_id=agent["id"], dir_username=dir_user["username"], asset_id=a["id"]
                        )
                        if not jit_a and not user_can_access_asset(dir_user, a):
                            continue
                        if a.get("protocol"):
                            accessible_protos.add(str(a["protocol"]).strip().lower())
                finally:
                    conn.close()

                filtered_tools = [
                    t
                    for t in all_tools
                    if (
                        has_agent_jit
                        or agent_can_use_mcp_tool(agent, t["name"], accessible_protocols=accessible_protos)
                    )
                    and (has_user_jit or user_can_use_mcp_tool(dir_user, t["name"]))
                ]
            elif agent.get("require_user_match") or header_user_hint:
                filtered_tools = [t for t in MCP_TOOLS_SCHEMA if t["name"] in ("bastion_authenticate_user", "bastion_verify_mfa")]
            else:
                filtered_tools = [t for t in all_tools if agent_can_use_mcp_tool(agent, t["name"])]
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": filtered_tools}}

        elif method == "tools/call":
            t_name = params.get("name", "")
            t_args = params.get("arguments") or {}
            tool_res = await execute_mcp_tool(
                agent,
                t_name,
                t_args,
                session_id=session_id,
                conversation_id=conversation_id,
                client_ip=client_ip,
                user_agent=user_agent,
                header_user_hint=header_user_hint,
            )
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": tool_res}

        elif method == "prompts/list":
            skills = _agent_allowed_skills(agent, dir_user=dir_user)
            prompts = [
                {"name": s["slug"], "description": f"[{s['category'].upper()}] {s['title']} — {s['description']}"}
                for s in skills
            ]
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": prompts}}

        elif method == "prompts/get":
            p_name = params.get("name", "")
            skills = _agent_allowed_skills(agent, dir_user=dir_user)
            matched = next((s for s in skills if s["slug"] == p_name), None)
            if not matched:
                resp_obj = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"未找到运维 Skill Prompt: {p_name}"}}
            else:
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "description": matched["title"],
                        "messages": [{"role": "user", "content": {"type": "text", "text": matched["content"]}}],
                    },
                }

        elif method == "resources/list":
            skills = _agent_allowed_skills(agent, dir_user=dir_user)
            resources = [
                {
                    "uri": "bastion://assets/authorized",
                    "name": "授权设备与数据库资产清单",
                    "mimeType": "application/json",
                    "description": "当前人员与智能体匹配授权可操作的设备与数据库列表",
                }
            ]
            for s in skills:
                resources.append(
                    {
                        "uri": f"bastion://skills/{s['slug']}",
                        "name": s["title"],
                        "mimeType": "text/markdown",
                        "description": s["description"],
                    }
                )
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}

        elif method == "resources/read":
            uri = params.get("uri", "")
            if uri == "bastion://assets/authorized":
                res = await execute_mcp_tool(
                    agent,
                    "bastion_list_assets",
                    {},
                    session_id=session_id,
                    client_ip=client_ip,
                    user_agent=user_agent,
                    header_user_hint=header_user_hint,
                )
                text_val = res["content"][0]["text"]
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": text_val}]},
                }
            elif uri.startswith("bastion://skills/"):
                slug = uri.replace("bastion://skills/", "", 1)
                skills = _agent_allowed_skills(agent, dir_user=dir_user)
                matched = next((s for s in skills if s["slug"] == slug), None)
                if matched:
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": matched["content"]}]},
                    }
                else:
                    resp_obj = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"未知的 Skill URI: {uri}"}}
            else:
                resp_obj = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"未知的 Resource URI: {uri}"}}
        else:
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"不支持的 MCP 方法: {method}"}}
    except Exception as exc:
        resp_obj = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"堡垒机内部处理异常: {exc}"}}

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    is_err = "error" in resp_obj or bool((resp_obj.get("result") or {}).get("isError"))
    append_session_event(
        session_id=session_id,
        direction="bastion_to_agent",
        event_type="rpc_response",
        method_or_tool=tool_label,
        risk_level="BLOCKED" if is_err else "INFO",
        summary=f"堡垒机返回响应: {tool_label} ({'异常/拦截' if is_err else '成功'}, {elapsed_ms}ms)",
        payload_obj=_sanitize_json_obj(resp_obj),
        duration_ms=elapsed_ms,
    )
    return resp_obj


@mcp_router.post("/mcp")
async def mcp_streamable_http(request: Request, agent: Dict[str, Any] = Depends(extract_agent_from_request)):
    """MCP Streamable HTTP JSON-RPC 2.0 endpoint with Mcp-Session-Id & X-Bastion-User tracking."""
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("User-Agent", "")
    header_sid = request.headers.get("Mcp-Session-Id", "").strip()
    user_hint = _extract_user_hint_from_request(request)
    conv_id = _extract_conversation_id(request)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}},
        )

    is_init = (isinstance(body, dict) and body.get("method") == "initialize") or (
        isinstance(body, list) and any(isinstance(x, dict) and x.get("method") == "initialize" for x in body)
    )

    session_id = ensure_mcp_session(
        session_id=header_sid or None,
        conversation_id=conv_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        transport="streamable_http",
        client_ip=client_ip,
        user_agent=user_agent,
        force_new=(is_init and not header_sid and not conv_id),
    )

    if is_init:
        append_session_event(
            session_id=session_id,
            direction="agent_to_bastion",
            event_type="conn_open",
            method_or_tool="POST /mcp",
            risk_level="INFO",
            summary=f"智能体 [{agent['name']}] 建立 Streamable HTTP MCP 会话",
            payload_obj={
                "agent": agent["name"],
                "conversation_id": conv_id or None,
                "user_hint": user_hint or None,
                "client_ip": client_ip,
                "user_agent": user_agent,
            },
        )

    resp_headers = {"Mcp-Session-Id": session_id}

    if isinstance(body, list):
        responses = []
        for item in body:
            if isinstance(item, dict):
                r = await handle_jsonrpc_message(
                    item,
                    agent,
                    session_id=session_id,
                    conversation_id=conv_id,
                    client_ip=client_ip,
                    user_agent=user_agent,
                    header_user_hint=user_hint,
                )
                if r is not None:
                    responses.append(r)
        if not responses:
            return Response(status_code=202, headers=resp_headers)
        return JSONResponse(content=responses, headers=resp_headers)

    if isinstance(body, dict):
        resp = await handle_jsonrpc_message(
            body,
            agent,
            session_id=session_id,
            conversation_id=conv_id,
            client_ip=client_ip,
            user_agent=user_agent,
            header_user_hint=user_hint,
        )
        if resp is None:
            return Response(status_code=202, headers=resp_headers)
        return JSONResponse(content=resp, headers=resp_headers)

    return JSONResponse(
        status_code=400,
        content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
    )


@mcp_router.get("/mcp/sse")
async def mcp_sse_connect(request: Request, agent: Dict[str, Any] = Depends(extract_agent_from_request)):
    """MCP HTTP+SSE transport stream endpoint."""
    session_id = f"sse_{uuid.uuid4().hex[:18]}"
    queue: asyncio.Queue = asyncio.Queue()
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("User-Agent", "")
    user_hint = _extract_user_hint_from_request(request)

    ensure_mcp_session(
        session_id=session_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        transport="sse",
        client_ip=client_ip,
        user_agent=user_agent,
        force_new=True,
    )
    if user_hint:
        _resolve_active_person(agent, session_id, user_hint)

    append_session_event(
        session_id=session_id,
        direction="agent_to_bastion",
        event_type="conn_open",
        method_or_tool="GET /mcp/sse",
        risk_level="INFO",
        summary=f"智能体 [{agent['name']}] 建立 SSE 实时长连接通道",
        payload_obj={"agent": agent["name"], "user_hint": user_hint or None, "client_ip": client_ip},
    )
    record_audit_log(
        session_id=session_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        tool_name="mcp_sse_connect",
        action_summary="建立 MCP SSE 长连接会话",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        output_excerpt=f"session_id={session_id}",
        client_ip=client_ip,
        user_agent=user_agent,
    )

    q_token = request.query_params.get("token", "").strip()
    SSE_SESSIONS[session_id] = {"queue": queue, "agent": agent, "token": q_token, "user_hint": user_hint}

    endpoint_url = f"/mcp/messages?session_id={session_id}"
    if q_token:
        endpoint_url += f"&token={q_token}"
    if user_hint:
        endpoint_url += f"&user={user_hint}"

    async def event_generator():
        try:
            yield f"event: endpoint\ndata: {endpoint_url}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            SSE_SESSIONS.pop(session_id, None)
            close_mcp_session(session_id, "SSE 客户端断开长连接")

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "Mcp-Session-Id": session_id,
        },
    )


@mcp_router.post("/mcp/messages")
async def mcp_sse_messages(request: Request):
    """Receive JSON-RPC messages for an active MCP SSE session."""
    session_id = request.query_params.get("session_id", "").strip()
    session = SSE_SESSIONS.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="MCP SSE 会话不存在或已断开")

    agent = session["agent"]
    fresh = authenticate_agent_token(
        request.query_params.get("token", "")
        or request.headers.get("X-MCP-Token", "")
        or (request.headers.get("Authorization", "")[7:] if request.headers.get("Authorization", "").lower().startswith("bearer ") else "")
    )
    if fresh:
        agent = fresh
    else:
        conn = get_conn()
        try:
            row = conn.execute("SELECT enabled FROM agents WHERE id = ?", (agent["id"],)).fetchone()
            if not row or not row["enabled"]:
                raise HTTPException(status_code=403, detail="该智能体已被管理员禁用")
        finally:
            conn.close()

    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("User-Agent", "")
    user_hint = _extract_user_hint_from_request(request) or session.get("user_hint", "")
    body = await request.json()
    if isinstance(body, dict):
        resp = await handle_jsonrpc_message(
            body, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent, header_user_hint=user_hint
        )
        if resp is not None:
            await session["queue"].put(resp)
    elif isinstance(body, list):
        for item in body:
            if isinstance(item, dict):
                resp = await handle_jsonrpc_message(
                    item, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent, header_user_hint=user_hint
                )
                if resp is not None:
                    await session["queue"].put(resp)

    return JSONResponse(status_code=202, content={"accepted": True})
