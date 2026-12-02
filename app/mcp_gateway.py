"""Standard MCP Gateway with full bidirectional protocol recording & session replay support."""

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from app.auth import extract_agent_from_request
from app.config import APP_NAME, APP_VERSION
from app.connectors import get_connector
from app.database import (
    agent_can_access_asset,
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
from app.guardrail import send_feishu_danger_alert
from app.mfa import check_or_issue_mfa_challenge, verify_mfa_challenge_code
from app.policy import (
    classify_api_call,
    classify_command,
    classify_sql_query,
    evaluate_policy,
    rate_limiter,
    redact_sensitive_output,
)

mcp_router = APIRouter(tags=["MCP Gateway"])

SSE_SESSIONS: Dict[str, Dict[str, Any]] = {}


MCP_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "bastion_list_assets",
        "description": "查询当前智能体被授权访问的服务器、网络设备、安全设备、数据库、虚拟化及云平台资产清单（不含底层登录凭据）。在执行命令、SQL 或调用 API 前请先调用此工具确认目标 asset_id 与协议类型。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "可选按资产类别过滤：linux, windows, database, network, security, cloud, virtualization",
                },
                "zone": {
                    "type": "string",
                    "description": "可选按安全域过滤（如 prod-core, dmz, office, cloud）",
                },
            },
        },
    },
    {
        "name": "bastion_exec_command",
        "description": "通过运维堡垒机在授权的 SSH（Linux/交换机/防火墙）、WinRM（Windows Server）或 Telnet 设备上执行受控命令。平台自动执行 L1/L2/L3 风险分级审查、高危拦截、L3 带外人工审批及输出敏感凭据脱敏。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {
                    "type": "integer",
                    "description": "目标设备资产 ID（由 bastion_list_assets 获取）",
                },
                "command": {
                    "type": "string",
                    "description": "待执行的单条诊断或运维命令（优先遵循对应运维 Skill SOP 使用只读命令）",
                },
                "shell": {
                    "type": "string",
                    "description": "仅对 WinRM 生效：powershell（默认）或 cmd",
                    "enum": ["powershell", "cmd"],
                },
                "reason": {
                    "type": "string",
                    "description": "执行该命令的排障或变更原因说明（将记录至审计日志与 L3 审批单）",
                },
            },
            "required": ["asset_id", "command"],
        },
    },
    {
        "name": "bastion_call_api",
        "description": "通过运维堡垒机调用已纳管的云平台、虚拟化平台或安全设备（防火墙/WAF/态势感知）REST API。底层 Token/AKSK 由堡垒机网关自动注入，智能体零密钥接触。",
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
                    "description": "HTTP 请求方法（GET 自动归为 L1 只读，写方法默认归为 L3 需审批）",
                },
                "endpoint_path": {
                    "type": "string",
                    "description": "以 / 开头的 API 相对路径，如 /api/v1/system/status",
                },
                "query_params": {
                    "type": "object",
                    "description": "可选 URL 查询参数字典",
                },
                "json_body": {
                    "type": "object",
                    "description": "可选 JSON 请求体（用于 POST/PUT/PATCH）",
                },
                "reason": {
                    "type": "string",
                    "description": "调用原因说明（用于审计和审批核验）",
                },
            },
            "required": ["asset_id", "method", "endpoint_path"],
        },
    },
    {
        "name": "bastion_exec_sql",
        "description": "通过运维堡垒机在已纳管的数据库资产（支持 MySQL、PostgreSQL、SQL Server、Oracle）上执行受控 SQL 语句。L1 只读查询强制启用只读事务保护、结果集行数上限与敏感列名自动掩码；DML/DDL 变更默认进入 L3 人工审批。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_id": {
                    "type": "integer",
                    "description": "目标数据库资产 ID（protocol 必须为 sql）",
                },
                "sql": {
                    "type": "string",
                    "description": "待执行的单条 SQL 语句（请根据目标资产 db_engine 方言编写，禁止分号堆叠多语句）",
                },
                "database": {
                    "type": "string",
                    "description": "可选覆盖默认连接的数据库名称 / Schema",
                },
                "max_rows": {
                    "type": "integer",
                    "description": "查询最大返回行数（默认 100，最大 500）",
                },
                "reason": {
                    "type": "string",
                    "description": "执行该 SQL 的排障或业务变更原因说明",
                },
            },
            "required": ["asset_id", "sql"],
        },
    },
    {
        "name": "bastion_list_skills",
        "description": "获取集中管控平台内置及企业自定义的运维排障与安全变更 Skill（标准作业程序 SOP）目录。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "可选分类过滤：linux, windows, database, network, security, cloud, general",
                }
            },
        },
    },
    {
        "name": "bastion_get_skill",
        "description": "根据 Skill 标识（slug）读取完整的运维排障 SOP 与安全红线规范正文。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {
                    "type": "string",
                    "description": "Skill 唯一标识，例如 linux-sys-diag、database-sql-diag",
                }
            },
            "required": ["slug"],
        },
    },
    {
        "name": "bastion_get_approval",
        "description": "查询已挂起的 L3 级变更审批单状态；若运维管理员已在堡垒机控制台批准并执行，将返回脱敏后的执行结果。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "approval_id": {
                    "type": "integer",
                    "description": "审批单 ID",
                }
            },
            "required": ["approval_id"],
        },
    },
    {
        "name": "bastion_verify_mfa",
        "description": "完成飞书机器人动态验证码（MFA）二次认证。当调用其他 MCP 工具收到 MFA_REQUIRED 提示时，请向对话用户询问其飞书机器人收到的 6 位数字动态验证码，并调用本工具完成授权验证。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "otp_code": {
                    "type": "string",
                    "description": "用户从飞书机器人收到的 6 位动态验证码",
                },
                "challenge_id": {
                    "type": "string",
                    "description": "可选：MFA 挑战单号（如 mfa_xxx，不填自动匹配最新待验证挑战单）",
                },
            },
            "required": ["otp_code"],
        },
    },
]


def _mcp_text_result(text: str, is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _sanitize_json_obj(obj: Any) -> Any:
    """Redact any accidental sensitive literals inside recorded JSON-RPC request/response frames."""
    try:
        s = json.dumps(obj, ensure_ascii=False)
        return json.loads(redact_sensitive_output(s))
    except Exception:
        return redact_sensitive_output(str(obj))


def _agent_allowed_skills(agent: Dict[str, Any], category_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    allowed_cats = agent.get("allowed_skill_categories") or ["*"]
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM skills WHERE enabled = 1 ORDER BY id ASC").fetchall()
        items = []
        for r in rows:
            d = dict(r)
            if "*" not in allowed_cats and d["category"] not in allowed_cats:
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
    agent: Dict[str, Any],
    asset: Dict[str, Any],
    action_type: str,
    payload: Dict[str, Any],
    risk_level: str,
    reason: str,
) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO approvals (
                session_id, agent_id, agent_name, asset_id, asset_name, protocol,
                action_type, payload_json, risk_level, reason, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                session_id or "",
                agent["id"],
                agent["name"],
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
        return int(cur.lastrowid)
    finally:
        conn.close()


async def execute_mcp_tool(
    agent: Dict[str, Any],
    tool_name: str,
    arguments: Dict[str, Any],
    session_id: str = "",
    client_ip: str = "",
    user_agent: str = "",
) -> Dict[str, Any]:
    """Core dispatcher for MCP tools with rate limiting, RBAC, 3-tier policy, session replay events, and audit logging."""
    req_json_str = redact_sensitive_output(json.dumps(arguments or {}, ensure_ascii=False))

    ok_rate, current_count = rate_limiter.check_and_record(
        agent["id"], int(agent.get("rate_limit_per_min") or 30)
    )
    if not ok_rate:
        msg = f"触发速率熔断保护：智能体 [{agent['name']}] 每分钟调用上限为 {agent['rate_limit_per_min']} 次（当前窗口已达 {current_count} 次）"
        append_session_event(
            session_id=session_id,
            direction="bastion_guardrail",
            event_type="policy_decision",
            method_or_tool=tool_name,
            risk_level="BLOCKED",
            summary=msg,
            payload_obj={"decision": "rate_limited", "limit_per_min": agent["rate_limit_per_min"]},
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

    # 0. MFA Verification Tool (exempt from MFA challenge interception itself)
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
            agent_name=agent["name"],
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

    # Estimate call risk level & summary ahead of MFA check (hard-blocked destructive actions fail fast without spamming OTP)
    est_level = "L1"
    call_summary = tool_name
    if tool_name == "bastion_exec_command":
        cmd_preview = (arguments.get("command") or "").strip()
        call_summary = f"CLI: {cmd_preview[:140]}"
        aid = int(arguments.get("asset_id") or 0)
        fetched_pre = get_asset_with_decrypted_creds(aid)
        if fetched_pre:
            est_level, _ = classify_command(fetched_pre[0]["protocol"], cmd_preview)
    elif tool_name == "bastion_exec_sql":
        sql_preview = (arguments.get("sql") or "").strip()
        call_summary = f"SQL: {sql_preview[:140]}"
        est_level, _ = classify_sql_query(sql_preview)
    elif tool_name == "bastion_call_api":
        m_pre = (arguments.get("method") or "GET").upper().strip()
        p_pre = (arguments.get("endpoint_path") or "").strip()
        call_summary = f"API: {m_pre} {p_pre[:120]}"
        est_level, _ = classify_api_call(m_pre, p_pre)

    # Enforce Dynamic Feishu Bot MFA Challenge if enabled and not hard-blocked
    if est_level != "BLOCKED":
        mfa_ok, mfa_challenge = await asyncio.to_thread(
            check_or_issue_mfa_challenge,
            agent=agent,
            session_id=session_id,
            client_ip=client_ip,
            tool_name=tool_name,
            action_summary=call_summary,
            estimated_risk_level=est_level,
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
                agent_name=agent["name"],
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

    # 1. List authorized assets
    if tool_name == "bastion_list_assets":
        cat_filter = (arguments.get("category") or "").strip().lower()
        zone_filter = (arguments.get("zone") or "").strip().lower()
        conn = get_conn()
        try:
            rows = conn.execute("SELECT * FROM assets WHERE enabled = 1 ORDER BY id ASC").fetchall()
            visible = []
            for r in rows:
                a = serialize_asset(r, include_cred_meta=False)
                if not agent_can_access_asset(agent, a):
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
                if a["protocol"] == "sql":
                    ext = a.get("extra_config") or {}
                    item_info["db_engine"] = ext.get("db_engine", "postgresql")
                    if ext.get("database") or ext.get("service_name"):
                        item_info["database"] = ext.get("database") or ext.get("service_name")
                visible.append(item_info)
        finally:
            conn.close()

        out_str = json.dumps({"authorized_assets": visible}, ensure_ascii=False, indent=2)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
            tool_name=tool_name,
            action_summary=f"查询授权资产列表 (返回 {len(visible)} 台)",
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
        skills = _agent_allowed_skills(agent, arguments.get("category"))
        summary = [
            {
                "slug": s["slug"],
                "title": s["title"],
                "category": s["category"],
                "description": s["description"],
            }
            for s in skills
        ]
        out_str = json.dumps({"skills": summary}, ensure_ascii=False, indent=2)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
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
        skills = _agent_allowed_skills(agent)
        matched = next((s for s in skills if s["slug"] == slug), None)
        if not matched:
            return _mcp_text_result(f"未找到或无权访问该运维 Skill: {slug}", is_error=True)
        record_audit_log(
            session_id=session_id,
            agent_id=agent["id"],
            agent_name=agent["name"],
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
                "risk_level": row["risk_level"],
                "status": row["status"],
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
                agent_name=agent["name"],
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

        if not agent_can_access_asset(agent, asset):
            msg = f"拒绝访问：智能体无权操作资产 [{asset['name']}]（安全域: {asset['zone']}）"
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=msg,
                payload_obj={"asset": asset["name"], "zone": asset["zone"], "command": command},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(msg, is_error=True)

        if asset["protocol"] not in ("ssh", "winrm", "telnet"):
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，请使用匹配的专用工具",
                is_error=True,
            )

        classified_lvl, cls_reason = classify_command(asset["protocol"], command, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=agent["max_risk_level"],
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
                "protocol": asset["protocol"],
                "command": command,
                "risk_level": decision.risk_level,
                "allowed": decision.allowed,
                "requires_approval": decision.requires_approval,
                "reason": decision.reason,
            },
            is_blocked=(not decision.allowed),
            is_approval=decision.requires_approval,
        )

        if not decision.allowed:
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=agent["name"],
                    asset_name=asset["name"],
                    protocol=asset["protocol"],
                    action_text=command,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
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

        exec_payload = {"command": command, "shell": shell}
        if decision.requires_approval:
            combined_reason = f"{decision.reason}" + (f" | 申请说明: {user_reason}" if user_reason else "")
            ticket_id = _create_approval_ticket(
                session_id=session_id,
                agent=agent,
                asset=asset,
                action_type="command",
                payload=exec_payload,
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=command,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "risk_level": decision.risk_level,
                        "message": f"该操作属于 L3 生产变更级指令，已被运维堡垒机挂起并生成人工审批单 #{ticket_id}。请通知运维管理员在堡垒机控制台确认放行后，使用 bastion_get_approval 查询结果。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector(asset["protocol"])
        res = await asyncio.to_thread(connector.execute, asset, creds, exec_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = safe_out if not safe_err else f"{safe_out}\n[STDERR/ERROR]\n{safe_err}".strip()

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
            agent_name=agent["name"],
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
        if not agent_can_access_asset(agent, asset):
            msg = f"拒绝访问：智能体无权调用资产 [{asset['name']}]"
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=msg,
                payload_obj={"asset": asset["name"], "api": action_desc},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(msg, is_error=True)

        if asset["protocol"] != "api":
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，并非 api 资产",
                is_error=True,
            )

        classified_lvl, cls_reason = classify_api_call(method, endpoint_path, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=agent["max_risk_level"],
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
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=agent["name"],
                    asset_name=asset["name"],
                    protocol="api",
                    action_text=action_desc,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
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
            ticket_id = _create_approval_ticket(
                session_id=session_id,
                agent=agent,
                asset=asset,
                action_type="api",
                payload=api_payload,
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="api",
                tool_name=tool_name,
                action_summary=action_desc,
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成 API 变更审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "risk_level": decision.risk_level,
                        "message": f"该写操作 API 请求已转入运维堡垒机人工审批队列（审批单 #{ticket_id}），待管理员批准执行后可通过 bastion_get_approval 查询结果。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector("api")
        res = await asyncio.to_thread(connector.execute, asset, creds, api_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = safe_out if not safe_err else f"{safe_out}\n{safe_err}".strip()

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
            agent_name=agent["name"],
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

        if not agent_can_access_asset(agent, asset):
            msg = f"拒绝访问：智能体无权操作数据库资产 [{asset['name']}]"
            append_session_event(
                session_id=session_id,
                direction="bastion_guardrail",
                event_type="policy_decision",
                method_or_tool=tool_name,
                risk_level="BLOCKED",
                summary=msg,
                payload_obj={"asset": asset["name"], "sql": sql[:500]},
                is_blocked=True,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol=asset["protocol"],
                tool_name=tool_name,
                action_summary=sql[:300],
                request_payload=req_json_str,
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=403,
                output_excerpt=msg,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(msg, is_error=True)

        if asset["protocol"] != "sql":
            return _mcp_text_result(
                f"协议不匹配：资产 [{asset['name']}] 协议为 {asset['protocol']}，并非 sql 数据库资产",
                is_error=True,
            )

        classified_lvl, cls_reason = classify_sql_query(sql, record_hit=True)
        decision = evaluate_policy(
            agent_max_level=agent["max_risk_level"],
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
            if decision.risk_level == "BLOCKED":
                await asyncio.to_thread(
                    send_feishu_danger_alert,
                    agent_name=agent["name"],
                    asset_name=asset["name"],
                    protocol="sql",
                    action_text=sql,
                    block_reason=decision.reason,
                )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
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
            ticket_id = _create_approval_ticket(
                session_id=session_id,
                agent=agent,
                asset=asset,
                action_type="sql",
                payload={**sql_payload, "readonly": False},
                risk_level=decision.risk_level,
                reason=combined_reason,
            )
            record_audit_log(
                session_id=session_id,
                agent_id=agent["id"],
                agent_name=agent["name"],
                asset_id=asset["id"],
                asset_name=asset["name"],
                protocol="sql",
                tool_name=tool_name,
                action_summary=sql[:300],
                request_payload=req_json_str,
                risk_level=decision.risk_level,
                decision="pending_approval",
                status_code=202,
                output_excerpt=f"已生成数据库 SQL 变更审批单 #{ticket_id}",
                client_ip=client_ip,
                user_agent=user_agent,
            )
            return _mcp_text_result(
                json.dumps(
                    {
                        "status": "PENDING_APPROVAL",
                        "approval_id": ticket_id,
                        "risk_level": decision.risk_level,
                        "message": f"该数据库写操作已转入运维堡垒机人工审批队列（审批单 #{ticket_id}），待 DBA / 管理员核验放行后可通过 bastion_get_approval 获取执行结果。",
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )

        connector = get_connector("sql")
        res = await asyncio.to_thread(connector.execute, asset, creds, sql_payload)
        safe_out = redact_sensitive_output(res.output)
        safe_err = redact_sensitive_output(res.error)
        combined = safe_out if not safe_err else f"{safe_out}\n[SQL ERROR]\n{safe_err}".strip()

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
            agent_name=agent["name"],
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

    return _mcp_text_result(f"未知的 MCP 工具名称: {tool_name}", is_error=True)


async def handle_jsonrpc_message(
    msg: Dict[str, Any],
    agent: Dict[str, Any],
    session_id: str = "",
    client_ip: str = "",
    user_agent: str = "",
) -> Optional[Dict[str, Any]]:
    """Process a single MCP JSON-RPC 2.0 request/notification with full bidirectional frame recording."""
    t0 = time.perf_counter()
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    is_tool_call = method == "tools/call"
    tool_label = f"tools/call ({params.get('name', '')})" if is_tool_call else method

    # Record inbound Agent -> Bastion JSON-RPC frame (including notifications)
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

    # JSON-RPC Notifications have no id and expect no response object
    if req_id is None:
        return None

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
                agent_name=agent["name"],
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
                    "您已接入 AI 运维堡垒机（AI Ops Bastion）。请先使用 bastion_list_assets 查看授权资产，"
                    "并参考 bastion_list_skills / bastion_get_skill 中的标准运维 SOP 执行只读诊断；"
                    "所有交互报文均已纳入堡垒机实时审计与会话回放。"
                ),
            }
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": result}

        elif method == "ping":
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {}}

        elif method == "tools/list":
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS_SCHEMA}}

        elif method == "tools/call":
            t_name = params.get("name", "")
            t_args = params.get("arguments") or {}
            tool_res = await execute_mcp_tool(
                agent,
                t_name,
                t_args,
                session_id=session_id,
                client_ip=client_ip,
                user_agent=user_agent,
            )
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": tool_res}

        elif method == "prompts/list":
            skills = _agent_allowed_skills(agent)
            prompts = [
                {
                    "name": s["slug"],
                    "description": f"[{s['category'].upper()}] {s['title']} — {s['description']}",
                }
                for s in skills
            ]
            resp_obj = {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": prompts}}

        elif method == "prompts/get":
            p_name = params.get("name", "")
            skills = _agent_allowed_skills(agent)
            matched = next((s for s in skills if s["slug"] == p_name), None)
            if not matched:
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"未找到运维 Skill Prompt: {p_name}"},
                }
            else:
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "description": matched["title"],
                        "messages": [
                            {
                                "role": "user",
                                "content": {"type": "text", "text": matched["content"]},
                            }
                        ],
                    },
                }

        elif method == "resources/list":
            skills = _agent_allowed_skills(agent)
            resources = [
                {
                    "uri": "bastion://assets/authorized",
                    "name": "授权设备与数据库资产清单",
                    "mimeType": "application/json",
                    "description": "当前智能体可操作的受控设备、数据库与云平台列表",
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
                )
                text_val = res["content"][0]["text"]
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": text_val}]},
                }
            elif uri.startswith("bastion://skills/"):
                slug = uri.replace("bastion://skills/", "", 1)
                skills = _agent_allowed_skills(agent)
                matched = next((s for s in skills if s["slug"] == slug), None)
                if matched:
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": matched["content"]}]},
                    }
                else:
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"未知的 Skill URI: {uri}"},
                    }
            else:
                resp_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"未知的 Resource URI: {uri}"},
                }
        else:
            resp_obj = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"不支持的 MCP 方法: {method}"},
            }
    except Exception as exc:
        resp_obj = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": f"堡垒机内部处理异常: {exc}"},
        }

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
    """MCP Streamable HTTP JSON-RPC 2.0 endpoint with Mcp-Session-Id tracking."""
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("User-Agent", "")
    header_sid = request.headers.get("Mcp-Session-Id", "").strip()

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
        agent_id=agent["id"],
        agent_name=agent["name"],
        transport="streamable_http",
        client_ip=client_ip,
        user_agent=user_agent,
        force_new=(is_init and not header_sid),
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
                "max_risk_level": agent["max_risk_level"],
                "allowed_zones": agent["allowed_zones"],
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
                    item, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent
                )
                if r is not None:
                    responses.append(r)
        if not responses:
            return Response(status_code=202, headers=resp_headers)
        return JSONResponse(content=responses, headers=resp_headers)

    if isinstance(body, dict):
        resp = await handle_jsonrpc_message(
            body, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent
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
    """MCP HTTP+SSE transport stream endpoint with full lifecycle recording."""
    session_id = f"sse_{uuid.uuid4().hex[:18]}"
    queue: asyncio.Queue = asyncio.Queue()
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("User-Agent", "")

    ensure_mcp_session(
        session_id=session_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        transport="sse",
        client_ip=client_ip,
        user_agent=user_agent,
        force_new=True,
    )
    append_session_event(
        session_id=session_id,
        direction="agent_to_bastion",
        event_type="conn_open",
        method_or_tool="GET /mcp/sse",
        risk_level="INFO",
        summary=f"智能体 [{agent['name']}] 建立 SSE 实时长连接通道",
        payload_obj={
            "agent": agent["name"],
            "max_risk_level": agent["max_risk_level"],
            "allowed_zones": agent["allowed_zones"],
            "client_ip": client_ip,
            "user_agent": user_agent,
        },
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
    SSE_SESSIONS[session_id] = {"queue": queue, "agent": agent, "token": q_token}

    endpoint_url = f"/mcp/messages?session_id={session_id}"
    if q_token:
        endpoint_url += f"&token={q_token}"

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
    body = await request.json()
    if isinstance(body, dict):
        resp = await handle_jsonrpc_message(
            body, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent
        )
        if resp is not None:
            await session["queue"].put(resp)
    elif isinstance(body, list):
        for item in body:
            if isinstance(item, dict):
                resp = await handle_jsonrpc_message(
                    item, agent, session_id=session_id, client_ip=client_ip, user_agent=user_agent
                )
                if resp is not None:
                    await session["queue"].put(resp)

    return JSONResponse(status_code=202, content={"accepted": True})
