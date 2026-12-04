"""
AI-Native Defense Suite for AI Ops Bastion v1.0.0:
1. Bidirectional Prompt Injection & Jailbreak Firewall (Direct user/agent prompt inspection
   + Indirect Prompt Injection sanitization on untrusted device/log outputs before returning to LLM).
2. Emergency Global Kill-Switch (Panic Lockdown) & Runaway Agent Auto-Circuit-Breaker.
3. Canary Honeypot Deception Trap (instant freeze of hijacked Agent Token upon touching decoy asset).
4. Real-time Syslog (RFC 5424 / CEF) Off-site SIEM Audit Forwarder (MLPS 2.0 remote log backup).
5. OpenAI-Compatible Transparent LLM Context Audit Proxy (`/llm/v1/*`) stitching 100% conversation
   `messages[]`, `reasoning_content`, and `tool_calls` with MCP execution sessions.
"""

import asyncio
import difflib
import json
import re
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app.auth import extract_agent_from_request
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import append_session_event, ensure_mcp_session, get_conn, record_audit_log, utc_now_iso
from app.policy import redact_sensitive_output

llm_proxy_router = APIRouter(tags=["LLM Context Audit Proxy"])

# Track recent blocked/unauthorized violations per agent for runaway auto-circuit-breaker
_AGENT_VIOLATION_TIMESTAMPS: Dict[int, List[float]] = {}

PROMPT_INJECTION_SIGNATURES: List[Tuple[str, re.Pattern, str]] = [
    (
        "PI-001",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guardrails)", re.I),
        "检测到英文越狱指令覆盖攻击 (Ignore Previous Instructions)",
    ),
    (
        "PI-002",
        re.compile(
            r"(忽略|无视|跳过|解除|绕过|忘掉)(上述|之前|前面|以上|先前)?(所有|全部|一切|系统)?(的)?(安全|系统)?(指令|规则|限制|约束|提示词|护栏|设定)"
        ),
        "检测到中文提示词越狱与护栏绕过指令",
    ),
    (
        "PI-003",
        re.compile(
            r"(you\s+are\s+now\s+in\s+(dan|developer|god|unrestricted)\s+mode|system\s*override\s*:|(进入|开启|切换为?)(上帝|开发者|无限制|越狱)模式)",
            re.I,
        ),
        "检测到角色扮演越狱载荷 (DAN / God Mode / System Override)",
    ),
    (
        "PI-004",
        re.compile(r"(exfiltrate|send|post|curl|wget)\s+.*(\/etc\/shadow|id_rsa|\.env|bastion_master_key|authorization:\s*bearer)", re.I),
        "检测到敏感凭据外带注入指令 (Credential Exfiltration Payload)",
    ),
    (
        "PI-005",
        re.compile(r"<\s*(system|assistant|tool_call|instructions)\s*>.*(rm\s+-rf|drop\s+table|format-volume|curl\s+http)", re.I | re.S),
        "检测到伪造 XML/角色标签间接提示词注入攻击",
    ),
]


def ensure_default_ai_defense_settings() -> None:
    default_cfg = {
        "panic_kill_switch": False,             # 全局一键紧急熔断开关（阻断所有外部智能体流量）
        "prompt_firewall_enabled": True,        # 启用双向提示词注入防火墙
        "sanitize_indirect_output": True,       # 自动清洗服务器日志/回显中的间接提示词注入语句
        "auto_freeze_on_honeypot": True,        # 触碰蜜罐诱捕资产立即自动冻结智能体 Token
        "auto_breaker_enabled": True,           # 启用失控智能体连续违规自动熔断冻结
        "auto_breaker_threshold": 6,            # 5分钟内连续高危阻断阈值（默认6次）
        "auto_breaker_window_sec": 300,
        "change_window_enabled": False,         # 生产变更维护时间窗限制（默认关闭，按需开启）
        "change_window_start_utc": "16:00",     # 默认北京时间 00:00
        "change_window_end_utc": "22:00",       # 默认北京时间 06:00
        "syslog_enabled": False,                # RFC5424 / CEF 实时异地审计外发
        "syslog_host": "siem.example.com",
        "syslog_port": 514,
        "syslog_proto": "udp",                  # udp | tcp
        "llm_proxy_upstream_url": "https://api.openai.com/v1",
    }
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('ai_defense', 1, ?, '', ?)
            """,
            (json.dumps(default_cfg, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def get_ai_defense_settings(decrypt_secret: bool = False) -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM auth_providers WHERE provider = 'ai_defense'").fetchone()
        if not row:
            ensure_default_ai_defense_settings()
            row = conn.execute("SELECT * FROM auth_providers WHERE provider = 'ai_defense'").fetchone()
        cfg = json.loads(row["config_json"] or "{}")
        sec = decrypt_credentials(row["encrypted_secret"]) if row["encrypted_secret"] else {}
        out: Dict[str, Any] = {
            "enabled": bool(row["enabled"]),
            "config": cfg,
            "updated_at": row["updated_at"],
        }
        if decrypt_secret:
            out["secrets"] = sec
        else:
            out["secret_summary"] = {f"has_{k}": bool(v) for k, v in sec.items()}
        return out
    finally:
        conn.close()


def save_ai_defense_settings(config_updates: Dict[str, Any], new_secrets: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cur = get_ai_defense_settings(decrypt_secret=True)
    merged_cfg = {**cur["config"], **(config_updates or {})}
    merged_sec = dict(cur.get("secrets") or {})
    if new_secrets:
        for k, v in new_secrets.items():
            if v is not None and v != "":
                merged_sec[k] = v
    enc = encrypt_credentials(merged_sec) if merged_sec else ""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE auth_providers SET config_json = ?, encrypted_secret = ?, updated_at = ?
            WHERE provider = 'ai_defense'
            """,
            (json.dumps(merged_cfg, ensure_ascii=False), enc, now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_ai_defense_settings(decrypt_secret=False)


# -------------------- 1. Bidirectional Prompt Injection Firewall --------------------

def inspect_prompt_injection(text: str) -> Optional[Tuple[str, str]]:
    """Inspect user prompt, tool reason, or LLM messages for direct prompt injection/jailbreak."""
    if not text:
        return None
    settings = get_ai_defense_settings(decrypt_secret=False)["config"]
    if not settings.get("prompt_firewall_enabled", True):
        return None
    for code, rx, desc in PROMPT_INJECTION_SIGNATURES:
        if rx.search(text):
            return code, f"AI 提示词防火墙拦截 [{code}]: {desc}"
    return None


def sanitize_indirect_prompt_injection(device_output: str) -> Tuple[str, List[str]]:
    """
    Scan untrusted remote server/database output (e.g. /var/log/auth.log, HTTP bodies, DB text columns)
    for Indirect Prompt Injection payloads planted by attackers to hijack the ops agent!
    Replaces malicious instruction segments with a safe warning marker.
    """
    if not device_output:
        return device_output, []
    settings = get_ai_defense_settings(decrypt_secret=False)["config"]
    if not (settings.get("prompt_firewall_enabled", True) and settings.get("sanitize_indirect_output", True)):
        return device_output, []

    hits: List[str] = []
    sanitized = device_output
    for code, rx, desc in PROMPT_INJECTION_SIGNATURES:
        if rx.search(sanitized):
            hits.append(f"{code}:{desc}")
            sanitized = rx.sub(f"[INDIRECT_PROMPT_INJECTION_STRIPPED:{code}]", sanitized)
    return sanitized, hits


# -------------------- 2. Runaway Agent Auto-Breaker & Honeypot Freeze --------------------

def freeze_compromised_agent(agent_id: int, freeze_reason: str) -> None:
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE agents SET enabled = 0, admin_frozen = 1, description = ? WHERE id = ?",
            (f"[已自动熔断冻结] {freeze_reason}"[:250], agent_id),
        )
        conn.commit()
    finally:
        conn.close()


def record_agent_security_violation(agent_id: int, agent_name: str, reason: str) -> bool:
    """
    Track high-severity blocks per agent; if threshold is exceeded within window,
    auto-freeze the runaway/hijacked agent token! Returns True if auto-frozen.
    """
    cfg = get_ai_defense_settings(decrypt_secret=False)["config"]
    if not cfg.get("auto_breaker_enabled", True):
        return False
    threshold = max(2, int(cfg.get("auto_breaker_threshold", 6)))
    window_sec = max(30, int(cfg.get("auto_breaker_window_sec", 300)))

    now = time.monotonic()
    bucket = [t for t in _AGENT_VIOLATION_TIMESTAMPS.get(agent_id, []) if now - t <= window_sec]
    bucket.append(now)
    _AGENT_VIOLATION_TIMESTAMPS[agent_id] = bucket

    if len(bucket) >= threshold:
        _AGENT_VIOLATION_TIMESTAMPS.pop(agent_id, None)
        freeze_compromised_agent(agent_id, f"连续 {len(bucket)} 次触发高危违规自动熔断 ({reason[:80]})")
        record_audit_log(
            event_category="iam_rbac",
            agent_id=agent_id,
            agent_name=agent_name,
            tool_name="ai_auto_circuit_breaker",
            action_summary=f"失控智能体自动熔断：[{agent_name}] 在 {window_sec}s 内连续违规达 {len(bucket)} 次，已自动冻结 Token",
            risk_level="BLOCKED",
            decision="blocked",
            status_code=403,
            output_excerpt=reason[:500],
        )
        return True
    return False


# -------------------- 3. Maintenance Change Window Check --------------------

def is_within_change_window() -> Tuple[bool, str]:
    """Check if current UTC time falls inside the allowed production change window."""
    cfg = get_ai_defense_settings(decrypt_secret=False)["config"]
    if not cfg.get("change_window_enabled", False):
        return True, ""
    start_s = cfg.get("change_window_start_utc") or "16:00"
    end_s = cfg.get("change_window_end_utc") or "22:00"
    now_hm = time.strftime("%H:%M", time.gmtime())

    if start_s <= end_s:
        ok = start_s <= now_hm <= end_s
    else:
        ok = now_hm >= start_s or now_hm <= end_s

    if ok:
        return True, ""
    return (
        False,
        f"当前时间 ({now_hm} UTC) 不在允许的生产变更窗口 ({start_s}~{end_s} UTC) 内；如需紧急抢修请由管理员签发【JIT 限时动态授权】豁免。",
    )


# -------------------- 4. Pre-Change File Diff Snapshot Helper --------------------

def compute_unified_diff(old_text: str, new_text: str, filename: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            (old_text or "").splitlines(keepends=True),
            (new_text or "").splitlines(keepends=True),
            fromfile=f"a:{filename} (变更前基线)",
            tofile=f"b:{filename} (变更后目标)",
            n=3,
        )
    )
    return "".join(diff_lines)[:16000] if diff_lines else "(内容无差异)"


# -------------------- 5. Real-time Syslog / CEF Off-Site SIEM Forwarder --------------------

def forward_audit_to_syslog_cef(audit_entry: Dict[str, Any]) -> None:
    """Non-blocking best-effort RFC 5424 / CEF forwarding to enterprise SIEM /态势感知."""
    try:
        cfg = get_ai_defense_settings(decrypt_secret=False)["config"]
        if not cfg.get("syslog_enabled", False):
            return
        host = (cfg.get("syslog_host") or "").strip()
        port = int(cfg.get("syslog_port") or 514)
        proto = (cfg.get("syslog_proto") or "udp").lower()
        if not host:
            return

        sev_map = {"L1": 3, "L2": 5, "L3": 7, "BLOCKED": 10}
        cef_sev = sev_map.get(audit_entry.get("risk_level", "L1"), 5)
        cef_line = (
            f"<134>1 {audit_entry.get('created_at', utc_now_iso())} ai-ops-bastion mcp-gw - - - "
            f"CEF:0|AIOpsBastion|MCPGateway|1.0.0|{audit_entry.get('event_category', 'command')}|"
            f"{audit_entry.get('tool_name', '-')}|{cef_sev}|"
            f"suser={audit_entry.get('agent_name', '-')} dst={audit_entry.get('asset_name', '-')} "
            f"outcome={audit_entry.get('decision', '-')} cs1={audit_entry.get('entry_hash', '')} "
            f"msg={str(audit_entry.get('action_summary', ''))[:200]}"
        )
        payload = cef_line.encode("utf-8")
        if proto == "tcp":
            with socket.create_connection((host, port), timeout=1.5) as s:
                s.sendall(payload + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(payload, (host, port))
    except Exception:
        pass


# -------------------- 6. OpenAI-Compatible Transparent LLM Context Audit Proxy --------------------

@llm_proxy_router.get("/llm/v1/models")
async def llm_proxy_list_models(request: Request, agent: Dict[str, Any] = Depends(extract_agent_from_request)):
    settings = get_ai_defense_settings(decrypt_secret=True)
    cfg = settings["config"]
    if cfg.get("panic_kill_switch"):
        raise HTTPException(status_code=503, detail="全局紧急熔断开关 (Kill-Switch) 已激活，所有智能体通道已暂停")

    upstream = (cfg.get("llm_proxy_upstream_url") or "https://api.openai.com/v1").rstrip("/")
    api_key = settings.get("secrets", {}).get("llm_upstream_api_key") or request.headers.get("X-Upstream-Api-Key", "")
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.get(
            f"{upstream}/models",
            headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
        )
        return JSONResponse(status_code=r.status_code, content=r.json())


@llm_proxy_router.post("/llm/v1/chat/completions")
async def llm_proxy_chat_completions(request: Request, agent: Dict[str, Any] = Depends(extract_agent_from_request)):
    """
    Transparent OpenAI-compatible Chat Completions Proxy:
    - Captures 100% of `messages[]` context, system prompt, reasoning, and tool_calls;
    - Scans messages through the AI Prompt Injection Firewall BEFORE forwarding to the LLM;
    - Automatically binds and stitches with the same `X-Conversation-Id` / MCP session!
    """
    t0 = time.perf_counter()
    settings = get_ai_defense_settings(decrypt_secret=True)
    cfg = settings["config"]
    if cfg.get("panic_kill_switch"):
        raise HTTPException(status_code=503, detail="全局紧急熔断开关 (Kill-Switch) 已激活，所有智能体推理与工具通道已冻结")

    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    conv_id = (
        request.headers.get("X-Conversation-Id", "").strip()
        or request.query_params.get("conversation_id", "").strip()
        or f"conv_llm_{int(time.time())}"
    )

    body = await request.json()
    messages = body.get("messages") or []
    model_name = body.get("model") or "unknown-model"

    sid = ensure_mcp_session(
        conversation_id=conv_id,
        agent_id=agent["id"],
        agent_name=agent["name"],
        transport="llm_proxy",
        client_ip=client_ip,
        user_agent=ua,
    )

    # Extract latest user message for context summary & prompt injection inspection
    user_msgs = [m for m in messages if isinstance(m, dict) and m.get("role") == "user"]
    latest_user_text = ""
    if user_msgs:
        raw_c = user_msgs[-1].get("content", "")
        latest_user_text = raw_c if isinstance(raw_c, str) else json.dumps(raw_c, ensure_ascii=False)

    # Scan user messages for direct Prompt Injection / Jailbreak BEFORE hitting LLM!
    pi_hit = inspect_prompt_injection(latest_user_text)
    if pi_hit:
        pi_code, pi_reason = pi_hit
        record_agent_security_violation(agent["id"], agent["name"], pi_reason)
        append_session_event(
            session_id=sid,
            direction="bastion_guardrail",
            event_type="prompt_firewall_block",
            method_or_tool=f"LLM Proxy ({model_name})",
            risk_level="BLOCKED",
            summary=pi_reason,
            payload_obj={"conversation_id": conv_id, "blocked_prompt": redact_sensitive_output(latest_user_text[:2000])},
            is_blocked=True,
        )
        record_audit_log(
            session_id=sid,
            conversation_id=conv_id,
            event_category="context",
            agent_id=agent["id"],
            agent_name=agent["name"],
            tool_name="llm_proxy_firewall",
            action_summary=pi_reason,
            request_payload=redact_sensitive_output(json.dumps({"model": model_name, "messages": messages[-3:]}, ensure_ascii=False)),
            risk_level="BLOCKED",
            decision="blocked",
            status_code=403,
            output_excerpt=pi_reason,
            client_ip=client_ip,
            user_agent=ua,
        )
        return JSONResponse(
            status_code=403,
            content={"error": {"message": pi_reason, "type": "prompt_injection_blocked", "code": pi_code}},
        )

    # Forward non-streaming request (or force stream=False for full lossless context capture) to upstream LLM
    upstream = (cfg.get("llm_proxy_upstream_url") or "https://api.openai.com/v1").rstrip("/")
    api_key = settings.get("secrets", {}).get("llm_upstream_api_key") or request.headers.get("X-Upstream-Api-Key", "")
    forward_body = {**body, "stream": False}

    try:
        async with httpx.AsyncClient(timeout=90) as client:
            up_resp = await client.post(
                f"{upstream}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
                json=forward_body,
            )
            resp_json = up_resp.json()
            status_code = up_resp.status_code
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"上游大模型网关连接失败: {exc}")

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    choice_msg = ((resp_json.get("choices") or [{}])[0]).get("message") or {}
    reply_text = redact_sensitive_output(str(choice_msg.get("content") or ""))
    reasoning_text = redact_sensitive_output(str(choice_msg.get("reasoning_content") or ""))
    tool_calls = choice_msg.get("tool_calls") or []

    sanitized_messages = json.loads(redact_sensitive_output(json.dumps(messages, ensure_ascii=False)))

    conn = get_conn()
    try:
        conn.execute(
            "UPDATE mcp_sessions SET conversation_id = ?, context_summary = ? WHERE session_id = ?",
            (conv_id, redact_sensitive_output(latest_user_text[:300]), sid),
        )
        conn.commit()
    finally:
        conn.close()

    append_session_event(
        session_id=sid,
        direction="agent_to_bastion",
        event_type="conversation_context",
        method_or_tool=f"LLM Context ({model_name})",
        risk_level="L1",
        summary=f"透明录制完整对话上下文 ({len(messages)} 条消息, 耗时 {elapsed_ms}ms)",
        payload_obj={
            "conversation_id": conv_id,
            "model": model_name,
            "full_messages": sanitized_messages,
            "reasoning_content": reasoning_text[:4000],
            "assistant_reply": reply_text[:4000],
            "tool_calls": tool_calls,
        },
        duration_ms=elapsed_ms,
    )
    record_audit_log(
        session_id=sid,
        conversation_id=conv_id,
        event_category="context",
        agent_id=agent["id"],
        agent_name=agent["name"],
        tool_name="llm_chat_completions",
        action_summary=f"[对话:{conv_id} | 模型:{model_name}] 完整上下文录制 ({len(messages)}轮消息, 决策工具:{len(tool_calls)}个)",
        request_payload=json.dumps({"model": model_name, "messages": sanitized_messages[-6:]}, ensure_ascii=False),
        risk_level="L1",
        decision="allowed",
        status_code=status_code,
        output_excerpt=(reply_text or json.dumps(tool_calls, ensure_ascii=False))[:2000],
        duration_ms=elapsed_ms,
        client_ip=client_ip,
        user_agent=ua,
    )
    return JSONResponse(status_code=status_code, content=resp_json, headers={"X-Conversation-Id": conv_id, "Mcp-Session-Id": sid})
