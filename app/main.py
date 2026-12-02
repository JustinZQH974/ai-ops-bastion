"""Main FastAPI application for AI Ops Bastion — Multi-Auth IAM + Control Plane + MCP Gateway."""

import asyncio
import csv
import html
import io
import json
import os
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import create_user_jwt, require_admin, require_operator, require_viewer
from app.config import APP_DESCRIPTION, APP_NAME, APP_TAG, APP_VERSION
from app.connectors import CONNECTORS, get_connector
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import (
    append_session_event,
    generate_agent_token,
    get_asset_with_decrypted_creds,
    get_conn,
    hash_agent_token,
    init_db,
    record_audit_log,
    serialize_agent,
    serialize_asset,
    utc_now_iso,
)
from app.iam import (
    VALID_ROLES,
    authenticate_ad_user,
    authenticate_feishu_callback,
    authenticate_local_user,
    build_feishu_authorize_url,
    ensure_default_admin_and_providers,
    get_provider_settings,
    hash_user_password,
    serialize_user,
    test_ad_connection,
    update_provider_settings,
    verify_user_password,
)
from app.guardrail import (
    ensure_default_danger_guard,
    get_danger_guard_settings,
    list_danger_rules,
    save_danger_guard_settings,
    validate_rule_pattern,
)
from app.mcp_gateway import mcp_router
from app.mfa import (
    ensure_default_mfa_provider,
    get_mfa_settings,
    revoke_all_active_mfa_grants,
    save_mfa_settings,
    send_feishu_mfa_notification,
)
from app.policy import classify_api_call, classify_command, redact_sensitive_output


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_default_admin_and_providers()
    ensure_default_mfa_provider()
    ensure_default_danger_guard()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=APP_DESCRIPTION,
    lifespan=lifespan,
)

app.include_router(mcp_router)


# -------------------- Pydantic Request Schemas --------------------

class LoginRequest(BaseModel):
    username: str
    password: str
    auth_source: str = Field(default="local", pattern="^(local|ad)$")


class PasswordChangeRequest(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=6, max_length=128)


class LocalUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    display_name: str = ""
    email: str = ""
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="operator", pattern="^(admin|operator|auditor)$")
    enabled: bool = True


class UserUpdateRequest(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = Field(default=None, pattern="^(admin|operator|auditor)$")
    enabled: Optional[bool] = None


class ProviderUpdateRequest(BaseModel):
    enabled: bool = False
    config: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, Any] = Field(default_factory=dict)


class AdTestRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)
    bind_password: Optional[str] = None


class MfaTestRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, Any] = Field(default_factory=dict)
    recipient: str = ""


class AssetCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    category: str = Field(default="linux")
    protocol: str = Field(...)
    host: str = Field(..., min_length=1)
    port: int = Field(default=22, ge=1, le=65535)
    zone: str = Field(default="default")
    credentials: Dict[str, Any] = Field(default_factory=dict)
    extra_config: Dict[str, Any] = Field(default_factory=dict)
    tags: str = ""
    description: str = ""
    enabled: bool = True


class AssetUpdateRequest(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    protocol: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    zone: Optional[str] = None
    credentials: Optional[Dict[str, Any]] = None
    extra_config: Optional[Dict[str, Any]] = None
    tags: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    max_risk_level: str = Field(default="L1", pattern="^(L1|L2|L3)$")
    require_l3_approval: bool = True
    mfa_policy: str = Field(default="inherit", pattern="^(inherit|always|disabled)$")
    mfa_recipient: str = ""
    allowed_zones: List[str] = Field(default_factory=lambda: ["*"])
    allowed_asset_ids: List[Any] = Field(default_factory=lambda: ["*"])
    allowed_skill_categories: List[str] = Field(default_factory=lambda: ["*"])
    rate_limit_per_min: int = Field(default=30, ge=1, le=600)
    description: str = ""
    enabled: bool = True


class AgentUpdateRequest(BaseModel):
    name: Optional[str] = None
    max_risk_level: Optional[str] = Field(default=None, pattern="^(L1|L2|L3)$")
    require_l3_approval: Optional[bool] = None
    mfa_policy: Optional[str] = Field(default=None, pattern="^(inherit|always|disabled)$")
    mfa_recipient: Optional[str] = None
    allowed_zones: Optional[List[str]] = None
    allowed_asset_ids: Optional[List[Any]] = None
    allowed_skill_categories: Optional[List[str]] = None
    rate_limit_per_min: Optional[int] = Field(default=None, ge=1, le=600)
    description: Optional[str] = None
    enabled: Optional[bool] = None


class SkillUpsertRequest(BaseModel):
    slug: str = Field(..., min_length=2, max_length=80)
    title: str = Field(..., min_length=2, max_length=150)
    category: str = Field(default="general")
    description: str = ""
    content: str = Field(..., min_length=5)
    enabled: bool = True


class ApprovalReviewRequest(BaseModel):
    action: str = Field(..., pattern="^(approve|reject)$")
    review_note: str = ""


class PolicySimulateRequest(BaseModel):
    protocol: str = "ssh"
    action_type: str = "command"
    command: str = ""
    method: str = "GET"
    endpoint_path: str = "/"


class DangerGuardSettingsRequest(BaseModel):
    enabled: bool = True
    config: Dict[str, Any] = Field(default_factory=dict)


class DangerRuleCreateRequest(BaseModel):
    rule_code: str = Field(..., min_length=2, max_length=40)
    name: str = Field(..., min_length=2, max_length=120)
    scope_protocol: str = Field(default="*", pattern="^(\\*|ssh|winrm|telnet|sql|api)$")
    match_type: str = Field(default="regex", pattern="^(regex|keyword)$")
    pattern: str = Field(..., min_length=1, max_length=1000)
    severity: str = Field(default="critical", pattern="^(critical|high)$")
    action: str = Field(default="block", pattern="^(block|force_approval)$")
    reason: str = Field(..., min_length=2, max_length=300)
    enabled: bool = True


class DangerRuleUpdateRequest(BaseModel):
    name: Optional[str] = None
    scope_protocol: Optional[str] = Field(default=None, pattern="^(\\*|ssh|winrm|telnet|sql|api)$")
    match_type: Optional[str] = Field(default=None, pattern="^(regex|keyword)$")
    pattern: Optional[str] = None
    severity: Optional[str] = Field(default=None, pattern="^(critical|high)$")
    action: Optional[str] = Field(default=None, pattern="^(block|force_approval)$")
    reason: Optional[str] = None
    enabled: Optional[bool] = None


# -------------------- Public Health & Multi-Provider Auth Endpoints --------------------

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "name": APP_NAME,
        "version": APP_VERSION,
        "tag": APP_TAG,
        "protocols": list(CONNECTORS.keys()),
        "auth_providers": ["local", "ad", "feishu"],
        "mcp_endpoints": {
            "streamable_http": "/mcp",
            "sse": "/mcp/sse",
        },
    }


@app.get("/api/auth/providers")
def public_auth_providers():
    ad_cfg = get_provider_settings("ad", decrypt_secret=False)
    fs_cfg = get_provider_settings("feishu", decrypt_secret=False)
    return {
        "local": {"enabled": True, "label": "自建本地账号"},
        "ad": {"enabled": ad_cfg["enabled"], "label": "AD 域账号 (LDAP)"},
        "feishu": {"enabled": fs_cfg["enabled"], "label": "飞书企业单点登录"},
    }


@app.post("/api/auth/login")
def console_login(req: LoginRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    source = (req.auth_source or "local").lower()

    if source == "ad":
        user, err = authenticate_ad_user(req.username, req.password)
    else:
        user, err = authenticate_local_user(req.username, req.password)

    if not user:
        record_audit_log(
            agent_id=None,
            agent_name=f"控制台登录失败 ({source}:{req.username[:32]})",
            tool_name=f"console_login_{source}",
            action_summary=f"前端用户认证失败 [{source.upper()}]: {err}",
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=401,
            output_excerpt=err,
            client_ip=client_ip,
            user_agent=ua,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=err)

    token = create_user_jwt(user)
    record_audit_log(
        agent_id=None,
        agent_name=f"用户:{user['username']} ({source.upper()})",
        tool_name=f"console_login_{source}",
        action_summary=f"控制台登录成功 (角色: {user['role']}, 来源: {source.upper()})",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=client_ip,
        user_agent=ua,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "display_name": user["display_name"],
        "auth_source": user["auth_source"],
        "role": user["role"],
        "version": APP_TAG,
    }


@app.get("/api/auth/me")
def get_current_user_profile(current_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (current_user["uid"],)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        return serialize_user(row)
    finally:
        conn.close()


@app.post("/api/auth/change-password")
def change_own_password(req: PasswordChangeRequest, current_user: Dict[str, Any] = Depends(require_viewer)):
    if current_user.get("auth_source") != "local":
        raise HTTPException(status_code=400, detail="AD 域用户与飞书用户请在对应企业身份平台修改密码")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (current_user["uid"],)).fetchone()
        if not row or not verify_user_password(req.old_password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="原密码验证不正确")
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (hash_user_password(req.new_password), utc_now_iso(), current_user["uid"]),
        )
        conn.commit()
        return {"updated": True}
    finally:
        conn.close()


@app.get("/api/auth/feishu/authorize-url")
def feishu_authorize_url(request: Request):
    origin = f"{request.url.scheme}://{request.url.netloc}"
    url, err = build_feishu_authorize_url(origin)
    if not url:
        raise HTTPException(status_code=400, detail=err)
    return {"authorize_url": url}


@app.get("/api/auth/feishu/callback")
def feishu_oauth_callback(
    request: Request,
    code: str = Query(default=""),
    state: str = Query(default=""),
):
    origin = f"{request.url.scheme}://{request.url.netloc}"
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")

    user, err = authenticate_feishu_callback(code=code, state=state, origin_base_url=origin)
    if not user:
        record_audit_log(
            agent_id=None,
            agent_name="飞书SSO回调失败",
            tool_name="console_login_feishu",
            action_summary=f"飞书单点登录失败: {err}",
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=401,
            output_excerpt=err,
            client_ip=client_ip,
            user_agent=ua,
        )
        safe_err = html.escape(err)
        return HTMLResponse(
            status_code=401,
            content=f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>飞书登录失败</title></head>
            <body style="background:#0b1120;color:#f1f5f9;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
            <div style="background:#111827;border:1px solid #334155;padding:32px;border-radius:12px;max-width:440px;text-align:center;">
              <h3 style="color:#f87171;margin-top:0;">飞书单点登录未通过</h3>
              <p style="color:#94a3b8;font-size:14px;">{safe_err}</p>
              <a href="/" style="display:inline-block;margin-top:16px;padding:9px 20px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:7px;">返回登录页</a>
            </div></body></html>""",
        )

    jwt_token = create_user_jwt(user)
    record_audit_log(
        agent_id=None,
        agent_name=f"用户:{user['display_name']} (FEISHU)",
        tool_name="console_login_feishu",
        action_summary=f"飞书 SSO 登录成功 (账号: {user['username']}, 角色: {user['role']})",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=client_ip,
        user_agent=ua,
    )
    token_js = json.dumps(jwt_token)
    return HTMLResponse(
        content=f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>正在进入管控台...</title></head>
        <body style="background:#0b1120;color:#94a3b8;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
        <script>
          localStorage.setItem("bastion_jwt", {token_js});
          window.location.replace("/");
        </script>
        正在完成飞书身份同步，即将跳转至 AI Ops Bastion 管控台...
        </body></html>"""
    )


# -------------------- IAM Users & Auth Provider Management (Admin Only) --------------------

@app.get("/api/iam/providers")
def admin_get_auth_providers(_admin: Dict[str, Any] = Depends(require_admin)):
    return {
        "ad": get_provider_settings("ad", decrypt_secret=False),
        "feishu": get_provider_settings("feishu", decrypt_secret=False),
        "mcp_mfa": get_mfa_settings(decrypt_secret=False),
    }


@app.put("/api/iam/providers/{provider}")
def admin_update_auth_provider(
    provider: str,
    req: ProviderUpdateRequest,
    _admin: Dict[str, Any] = Depends(require_admin),
):
    p = provider.lower().strip()
    if p == "mcp_mfa":
        return save_mfa_settings(req.enabled, req.config, req.secrets)
    if p not in ("ad", "feishu"):
        raise HTTPException(status_code=400, detail="不支持的认证提供方类型")
    return update_provider_settings(p, req.enabled, req.config, req.secrets)


@app.post("/api/iam/providers/ad/test")
async def admin_test_ad_provider(req: AdTestRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    return await asyncio.to_thread(test_ad_connection, req.config, req.bind_password)


@app.post("/api/iam/providers/mcp_mfa/test")
async def admin_test_mcp_mfa_bot(req: MfaTestRequest, admin: Dict[str, Any] = Depends(require_admin)):
    ok, msg = await asyncio.to_thread(
        send_feishu_mfa_notification,
        otp_code="886699",
        challenge_id="mfa_test_demo",
        agent_name=f"管理员连通测试 ({admin.get('sub', 'admin')})",
        tool_name="bastion_exec_command",
        action_summary="飞书机器人动态验证码推送连通性测试（此验证码仅用于测试验证）",
        recipient_override=req.recipient,
        cfg_override=req.config,
        sec_override=req.secrets,
    )
    return {"success": ok, "message": msg}


@app.post("/api/iam/providers/mcp_mfa/revoke-sessions")
def admin_revoke_mfa_sessions(_admin: Dict[str, Any] = Depends(require_admin)):
    cleared = revoke_all_active_mfa_grants()
    return {"revoked_count": cleared}


@app.get("/api/iam/users")
def admin_list_users(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
        return [serialize_user(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/iam/users", status_code=201)
def admin_create_local_user(req: LocalUserCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    now = utc_now_iso()
    uname = req.username.strip()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO users (
                username, display_name, email, auth_source, external_id,
                password_hash, role, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, 'local', '', ?, ?, ?, ?, ?)
            """,
            (
                uname,
                req.display_name.strip() or uname,
                req.email.strip(),
                hash_user_password(req.password),
                req.role,
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_user(created)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"本地用户名 [{uname}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/iam/users/{user_id}")
def admin_update_user(user_id: int, req: UserUpdateRequest, admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        target = dict(row)

        new_role = req.role if req.role is not None else target["role"]
        new_enabled = (1 if req.enabled else 0) if req.enabled is not None else target["enabled"]

        # Prevent locking out the last active admin account
        if target["role"] == "admin" and (new_role != "admin" or new_enabled == 0):
            active_admins = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?",
                (user_id,),
            ).fetchone()["c"]
            if active_admins == 0:
                raise HTTPException(status_code=400, detail="禁止降级或禁用系统唯一的启用状态管理员账号")

        pw_hash = target["password_hash"]
        if req.password and target["auth_source"] == "local":
            pw_hash = hash_user_password(req.password)

        conn.execute(
            """
            UPDATE users SET
                display_name = ?, email = ?, password_hash = ?, role = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.display_name.strip() if req.display_name is not None else target["display_name"],
                req.email.strip() if req.email is not None else target["email"],
                pw_hash,
                new_role,
                new_enabled,
                utc_now_iso(),
                user_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return serialize_user(updated)
    finally:
        conn.close()


@app.delete("/api/iam/users/{user_id}")
def admin_delete_user(user_id: int, admin: Dict[str, Any] = Depends(require_admin)):
    if admin.get("uid") == user_id:
        raise HTTPException(status_code=400, detail="不能删除当前正在登录的管理员自身账号")
    conn = get_conn()
    try:
        row = conn.execute("SELECT role, enabled FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        if row["role"] == "admin" and row["enabled"]:
            other_admins = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?",
                (user_id,),
            ).fetchone()["c"]
            if other_admins == 0:
                raise HTTPException(status_code=400, detail="禁止删除系统最后一个启用管理员")
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        return {"deleted": True, "id": user_id}
    finally:
        conn.close()


# -------------------- Dashboard & Policy Simulator --------------------

@app.get("/api/dashboard/stats")
def dashboard_stats(_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        total_assets = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
        proto_rows = conn.execute("SELECT protocol, COUNT(*) AS c FROM assets GROUP BY protocol").fetchall()
        cat_rows = conn.execute("SELECT category, COUNT(*) AS c FROM assets GROUP BY category").fetchall()
        total_agents = conn.execute("SELECT COUNT(*) AS c FROM agents WHERE enabled = 1").fetchone()["c"]
        total_skills = conn.execute("SELECT COUNT(*) AS c FROM skills WHERE enabled = 1").fetchone()["c"]
        pending_approvals = conn.execute("SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'").fetchone()["c"]
        total_audits = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
        total_sessions = conn.execute("SELECT COUNT(*) AS c FROM mcp_sessions").fetchone()["c"]
        blocked_audits = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE decision IN ('blocked', 'unauthorized', 'rate_limited')"
        ).fetchone()["c"]
        recent_logs = [
            dict(r)
            for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 10").fetchall()
        ]
        return {
            "version": APP_TAG,
            "mcp_mfa_enabled": get_mfa_settings(decrypt_secret=False)["enabled"],
            "danger_guard_enabled": get_danger_guard_settings()["enabled"],
            "assets_total": total_assets,
            "by_protocol": {r["protocol"]: r["c"] for r in proto_rows},
            "by_category": {r["category"]: r["c"] for r in cat_rows},
            "active_agents": total_agents,
            "active_skills": total_skills,
            "pending_approvals": pending_approvals,
            "total_calls": total_audits,
            "mcp_sessions_total": total_sessions,
            "blocked_calls": blocked_audits,
            "recent_logs": recent_logs,
        }
    finally:
        conn.close()


@app.get("/api/dashboard/analytics")
def dashboard_analytics(_user: Dict[str, Any] = Depends(require_viewer)):
    """Comprehensive telemetry & visual chart dataset for the Executive Operations Dashboard."""
    now_dt = datetime.now(timezone.utc)
    hours_buckets = [
        (now_dt - timedelta(hours=i)).strftime("%Y-%m-%dT%H")
        for i in range(11, -1, -1)
    ]
    cutoff_iso = hours_buckets[0] + ":00:00Z"

    dg = get_danger_guard_settings()
    mfa = get_mfa_settings(decrypt_secret=False)
    ad = get_provider_settings("ad", decrypt_secret=False)
    fs = get_provider_settings("feishu", decrypt_secret=False)

    conn = get_conn()
    try:
        total_assets = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
        enabled_assets = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE enabled = 1").fetchone()["c"]
        active_agents = conn.execute("SELECT COUNT(*) AS c FROM agents WHERE enabled = 1").fetchone()["c"]
        active_skills = conn.execute("SELECT COUNT(*) AS c FROM skills WHERE enabled = 1").fetchone()["c"]
        total_users = conn.execute("SELECT COUNT(*) AS c FROM users WHERE enabled = 1").fetchone()["c"]
        pending_approvals = conn.execute("SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'").fetchone()["c"]
        total_sessions = conn.execute("SELECT COUNT(*) AS c FROM mcp_sessions").fetchone()["c"]
        total_calls = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
        blocked_calls = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE decision IN ('blocked', 'unauthorized', 'rate_limited')"
        ).fetchone()["c"]
        enabled_rules = conn.execute("SELECT COUNT(*) AS c FROM danger_rules WHERE enabled = 1").fetchone()["c"]

        proto_map = {p: 0 for p in ("ssh", "winrm", "sql", "api", "telnet")}
        for r in conn.execute("SELECT protocol, COUNT(*) AS c FROM assets GROUP BY protocol").fetchall():
            proto_map[r["protocol"]] = r["c"]

        cat_map = {
            r["category"]: r["c"]
            for r in conn.execute("SELECT category, COUNT(*) AS c FROM assets GROUP BY category").fetchall()
        }

        risk_map = {"L1": 0, "L2": 0, "L3": 0, "BLOCKED": 0}
        for r in conn.execute("SELECT risk_level, COUNT(*) AS c FROM audit_logs GROUP BY risk_level").fetchall():
            if r["risk_level"] in risk_map:
                risk_map[r["risk_level"]] = r["c"]

        decision_map = {
            r["decision"]: r["c"]
            for r in conn.execute("SELECT decision, COUNT(*) AS c FROM audit_logs GROUP BY decision").fetchall()
        }

        # 12-hour time-series aggregation
        trend_raw = conn.execute(
            """
            SELECT substr(created_at, 1, 13) AS hr,
                   SUM(CASE WHEN decision IN ('allowed', 'approved_exec') THEN 1 ELSE 0 END) AS ok_cnt,
                   SUM(CASE WHEN decision IN ('blocked', 'unauthorized', 'rate_limited') THEN 1 ELSE 0 END) AS blk_cnt,
                   COUNT(*) AS total_cnt
            FROM audit_logs
            WHERE created_at >= ?
            GROUP BY substr(created_at, 1, 13)
            """,
            (cutoff_iso,),
        ).fetchall()
        by_hr = {r["hr"]: r for r in trend_raw}
        hourly_trend = []
        for hb in hours_buckets:
            row_h = by_hr.get(hb)
            hourly_trend.append({
                "hour": hb[-2:] + ":00",
                "full_hour": hb + ":00Z",
                "allowed": int(row_h["ok_cnt"]) if row_h else 0,
                "blocked": int(row_h["blk_cnt"]) if row_h else 0,
                "total": int(row_h["total_cnt"]) if row_h else 0,
            })

        top_agents = [
            dict(r)
            for r in conn.execute(
                """
                SELECT agent_name,
                       COUNT(*) AS call_count,
                       SUM(CASE WHEN decision IN ('blocked', 'unauthorized', 'rate_limited') THEN 1 ELSE 0 END) AS block_count
                FROM audit_logs
                GROUP BY agent_name
                ORDER BY call_count DESC
                LIMIT 5
                """
            ).fetchall()
        ]

        top_rules = [
            dict(r)
            for r in conn.execute(
                """
                SELECT rule_code, name, scope_protocol, severity, hit_count, enabled
                FROM danger_rules
                ORDER BY hit_count DESC, id ASC
                LIMIT 6
                """
            ).fetchall()
        ]

        recent_logs = [
            dict(r)
            for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 8").fetchall()
        ]

        block_rate = round((blocked_calls / total_calls * 100.0), 1) if total_calls > 0 else 0.0

        return {
            "version": APP_TAG,
            "generated_at": utc_now_iso(),
            "kpis": {
                "assets_total": total_assets,
                "assets_enabled": enabled_assets,
                "active_agents": active_agents,
                "active_skills": active_skills,
                "active_users": total_users,
                "mcp_sessions": total_sessions,
                "total_calls": total_calls,
                "blocked_calls": blocked_calls,
                "block_rate_pct": block_rate,
                "pending_approvals": pending_approvals,
                "enabled_danger_rules": enabled_rules,
            },
            "posture": {
                "danger_guard_enabled": dg["enabled"],
                "block_all_l3": bool(dg["config"].get("block_all_l3")),
                "mcp_mfa_enabled": mfa["enabled"],
                "ad_sso_enabled": ad["enabled"],
                "feishu_sso_enabled": fs["enabled"],
            },
            "hourly_trend": hourly_trend,
            "by_protocol": proto_map,
            "by_category": cat_map,
            "by_risk_level": risk_map,
            "by_decision": decision_map,
            "top_agents": top_agents,
            "top_rules": top_rules,
            "recent_logs": recent_logs,
        }
    finally:
        conn.close()


@app.post("/api/policy/simulate")
def simulate_policy(req: PolicySimulateRequest, _user: Dict[str, Any] = Depends(require_viewer)):
    if req.action_type == "api" or req.protocol.lower() == "api":
        lvl, reason = classify_api_call(req.method, req.endpoint_path)
    else:
        lvl, reason = classify_command(req.protocol, req.command)
    return {"risk_level": lvl, "reason": reason}


# -------------------- Assets Management --------------------

@app.get("/api/assets")
def list_assets(_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        return [serialize_asset(r, include_cred_meta=True) for r in rows]
    finally:
        conn.close()


@app.post("/api/assets", status_code=201)
def create_asset(req: AssetCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    proto = req.protocol.lower().strip()
    if proto not in CONNECTORS:
        raise HTTPException(status_code=400, detail=f"不支持的协议: {proto}")
    enc_creds = encrypt_credentials(req.credentials)
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO assets (
                name, category, protocol, host, port, zone,
                encrypted_credentials, extra_config, tags, description, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                req.category.strip(),
                proto,
                req.host.strip(),
                req.port,
                req.zone.strip() or "default",
                enc_creds,
                json.dumps(req.extra_config or {}, ensure_ascii=False),
                req.tags.strip(),
                req.description.strip(),
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_asset(row)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"资产名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/assets/{asset_id}")
def update_asset(asset_id: int, req: AssetUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="资产不存在")
        current = dict(row)

        existing_creds = decrypt_credentials(current["encrypted_credentials"])
        if req.credentials is not None:
            for k, v in req.credentials.items():
                if v != "" and v is not None:
                    existing_creds[k] = v
        new_enc = encrypt_credentials(existing_creds)

        new_proto = (req.protocol or current["protocol"]).lower().strip()
        if new_proto not in CONNECTORS:
            raise HTTPException(status_code=400, detail=f"不支持的协议: {new_proto}")

        new_extra = json.dumps(req.extra_config, ensure_ascii=False) if req.extra_config is not None else current["extra_config"]
        conn.execute(
            """
            UPDATE assets SET
                name = ?, category = ?, protocol = ?, host = ?, port = ?, zone = ?,
                encrypted_credentials = ?, extra_config = ?, tags = ?, description = ?,
                enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                (req.name if req.name is not None else current["name"]).strip(),
                (req.category if req.category is not None else current["category"]).strip(),
                new_proto,
                (req.host if req.host is not None else current["host"]).strip(),
                req.port if req.port is not None else current["port"],
                (req.zone if req.zone is not None else current["zone"]).strip(),
                new_enc,
                new_extra,
                req.tags if req.tags is not None else current["tags"],
                req.description if req.description is not None else current["description"],
                (1 if req.enabled else 0) if req.enabled is not None else current["enabled"],
                utc_now_iso(),
                asset_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        return serialize_asset(updated)
    finally:
        conn.close()


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="资产不存在")
        return {"deleted": True, "id": asset_id}
    finally:
        conn.close()


@app.post("/api/assets/{asset_id}/test")
async def test_asset_connectivity(asset_id: int, _op: Dict[str, Any] = Depends(require_operator)):
    fetched = get_asset_with_decrypted_creds(asset_id)
    if not fetched:
        raise HTTPException(status_code=404, detail="资产不存在")
    asset, creds = fetched
    connector = get_connector(asset["protocol"])
    res = await asyncio.to_thread(connector.test_connection, asset, creds)
    return {
        "success": res.success,
        "exit_code": res.exit_code,
        "output": redact_sensitive_output(res.output),
        "error": redact_sensitive_output(res.error),
        "duration_ms": res.duration_ms,
    }


# -------------------- Agents (MCP Clients) Management --------------------

@app.get("/api/agents")
def list_agents(_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM agents ORDER BY id DESC").fetchall()
        return [serialize_agent(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/agents", status_code=201)
def create_agent(req: AgentCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO agents (
                name, token_hash, token_prefix, max_risk_level, require_l3_approval,
                mfa_policy, mfa_recipient, allowed_zones, allowed_asset_ids,
                allowed_skill_categories, rate_limit_per_min, enabled, description, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                th,
                prefix,
                req.max_risk_level,
                1 if req.require_l3_approval else 0,
                req.mfa_policy,
                req.mfa_recipient.strip(),
                json.dumps(req.allowed_zones or ["*"], ensure_ascii=False),
                json.dumps(req.allowed_asset_ids or ["*"], ensure_ascii=False),
                json.dumps(req.allowed_skill_categories or ["*"], ensure_ascii=False),
                req.rate_limit_per_min,
                1 if req.enabled else 0,
                req.description.strip(),
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (cur.lastrowid,)).fetchone()
        data = serialize_agent(row)
        data["plain_token"] = raw_token
        return data
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"智能体名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/agents/{agent_id}")
def update_agent(agent_id: int, req: AgentUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="智能体不存在")
        c = dict(row)
        conn.execute(
            """
            UPDATE agents SET
                name = ?, max_risk_level = ?, require_l3_approval = ?,
                mfa_policy = ?, mfa_recipient = ?,
                allowed_zones = ?, allowed_asset_ids = ?, allowed_skill_categories = ?,
                rate_limit_per_min = ?, enabled = ?, description = ?
            WHERE id = ?
            """,
            (
                (req.name if req.name is not None else c["name"]).strip(),
                req.max_risk_level if req.max_risk_level is not None else c["max_risk_level"],
                (1 if req.require_l3_approval else 0) if req.require_l3_approval is not None else c["require_l3_approval"],
                req.mfa_policy if req.mfa_policy is not None else c.get("mfa_policy", "inherit"),
                req.mfa_recipient.strip() if req.mfa_recipient is not None else c.get("mfa_recipient", ""),
                json.dumps(req.allowed_zones, ensure_ascii=False) if req.allowed_zones is not None else c["allowed_zones"],
                json.dumps(req.allowed_asset_ids, ensure_ascii=False) if req.allowed_asset_ids is not None else c["allowed_asset_ids"],
                json.dumps(req.allowed_skill_categories, ensure_ascii=False) if req.allowed_skill_categories is not None else c["allowed_skill_categories"],
                req.rate_limit_per_min if req.rate_limit_per_min is not None else c["rate_limit_per_min"],
                (1 if req.enabled else 0) if req.enabled is not None else c["enabled"],
                req.description if req.description is not None else c["description"],
                agent_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        return serialize_agent(updated)
    finally:
        conn.close()


@app.post("/api/agents/{agent_id}/rotate-token")
def rotate_agent_token(agent_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."
    conn = get_conn()
    try:
        cur = conn.execute(
            "UPDATE agents SET token_hash = ?, token_prefix = ? WHERE id = ?",
            (th, prefix, agent_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="智能体不存在")
        return {"id": agent_id, "token_prefix": prefix, "plain_token": raw_token}
    finally:
        conn.close()


@app.delete("/api/agents/{agent_id}")
def delete_agent(agent_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="智能体不存在")
        return {"deleted": True, "id": agent_id}
    finally:
        conn.close()


# -------------------- Skills Management --------------------

@app.get("/api/skills")
def list_skills(_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM skills ORDER BY id ASC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out
    finally:
        conn.close()


@app.post("/api/skills", status_code=201)
def create_skill(req: SkillUpsertRequest, _op: Dict[str, Any] = Depends(require_operator)):
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO skills (slug, title, category, description, content, enabled, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.slug.strip(),
                req.title.strip(),
                req.category.strip(),
                req.description.strip(),
                req.content,
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (cur.lastrowid,)).fetchone()
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"Skill 标识 [{req.slug}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/skills/{skill_id}")
def update_skill(skill_id: int, req: SkillUpsertRequest, _op: Dict[str, Any] = Depends(require_operator)):
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            UPDATE skills SET slug = ?, title = ?, category = ?, description = ?, content = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.slug.strip(),
                req.title.strip(),
                req.category.strip(),
                req.description.strip(),
                req.content,
                1 if req.enabled else 0,
                utc_now_iso(),
                skill_id,
            ),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Skill 不存在")
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d
    finally:
        conn.close()


@app.delete("/api/skills/{skill_id}")
def delete_skill(skill_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM skills WHERE id = ?", (skill_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Skill 不存在")
        return {"deleted": True, "id": skill_id}
    finally:
        conn.close()


# -------------------- L3 Out-of-Band Approvals --------------------

@app.get("/api/approvals")
def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    conn = get_conn()
    try:
        if status_filter:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY id DESC LIMIT 100",
                (status_filter,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT 100").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            try:
                d["payload"] = json.loads(d.pop("payload_json", "{}"))
            except Exception:
                d["payload"] = {}
            result.append(d)
        return result
    finally:
        conn.close()


@app.post("/api/approvals/{approval_id}/review")
async def review_approval(
    approval_id: int,
    req: ApprovalReviewRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审批单不存在")
        ticket = dict(row)
        if ticket["status"] != "pending":
            raise HTTPException(status_code=400, detail=f"该审批单已处于 [{ticket['status']}] 状态，不可重复审批")
    finally:
        conn.close()

    reviewer = f"{operator.get('sub', 'admin')} ({operator.get('auth_source', 'local')})"
    now = utc_now_iso()
    sess_id = ticket.get("session_id") or ""

    if req.action == "reject":
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE approvals SET status = 'rejected', reviewer = ?, review_note = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (reviewer, req.review_note or "审批人驳回变更请求", now, approval_id),
            )
            conn.commit()
        finally:
            conn.close()

        if sess_id:
            append_session_event(
                session_id=sess_id,
                direction="admin_review",
                event_type="human_approval",
                method_or_tool=f"Approval #{approval_id}",
                risk_level="BLOCKED",
                summary=f"审批人 [{reviewer}] 驳回 L3 变更工单 #{approval_id}",
                payload_obj={"approval_id": approval_id, "reviewer": reviewer, "action": "reject", "note": req.review_note},
                is_blocked=True,
            )

        record_audit_log(
            session_id=sess_id,
            agent_id=ticket["agent_id"],
            agent_name=ticket["agent_name"],
            asset_id=ticket["asset_id"],
            asset_name=ticket["asset_name"],
            protocol=ticket["protocol"],
            tool_name="approval_review",
            action_summary=f"驳回审批单 #{approval_id} (by {reviewer})",
            risk_level=ticket["risk_level"],
            decision="blocked",
            status_code=403,
            output_excerpt=req.review_note or "Rejected",
        )
        return {"id": approval_id, "status": "rejected"}

    fetched = get_asset_with_decrypted_creds(ticket["asset_id"])
    if not fetched:
        raise HTTPException(status_code=404, detail="关联的目标资产已被删除，无法执行")
    asset, creds = fetched
    payload = json.loads(ticket["payload_json"])
    connector = get_connector(asset["protocol"])
    exec_res = await asyncio.to_thread(connector.execute, asset, creds, payload)
    sanitized_out = redact_sensitive_output(
        (exec_res.output + ("\n" + exec_res.error if exec_res.error else "")).strip()
    )
    final_status = "executed" if exec_res.success else "failed"

    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE approvals SET
                status = ?, reviewer = ?, review_note = ?, execution_output = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (final_status, reviewer, req.review_note or "批准并由堡垒机代执行", sanitized_out, now, approval_id),
        )
        conn.commit()
    finally:
        conn.close()

    if sess_id:
        append_session_event(
            session_id=sess_id,
            direction="admin_review",
            event_type="human_approval",
            method_or_tool=f"Approval #{approval_id} -> {asset['name']}",
            risk_level="L3",
            summary=f"审批人 [{reviewer}] 批准并代执行工单 #{approval_id} ({final_status}, {exec_res.duration_ms}ms)",
            payload_obj={
                "approval_id": approval_id,
                "reviewer": reviewer,
                "status": final_status,
                "payload": payload,
                "execution_output": sanitized_out[:8000],
            },
            duration_ms=exec_res.duration_ms,
        )

    record_audit_log(
        session_id=sess_id,
        agent_id=ticket["agent_id"],
        agent_name=ticket["agent_name"],
        asset_id=asset["id"],
        asset_name=asset["name"],
        protocol=asset["protocol"],
        tool_name="approval_execute",
        action_summary=f"批准执行审批单 #{approval_id} (by {reviewer}): {json.dumps(payload, ensure_ascii=False)[:180]}",
        request_payload=json.dumps(payload, ensure_ascii=False),
        risk_level="L3",
        decision="approved_exec",
        status_code=exec_res.exit_code,
        output_excerpt=sanitized_out[:2000],
        duration_ms=exec_res.duration_ms,
    )
    return {
        "id": approval_id,
        "status": final_status,
        "exit_code": exec_res.exit_code,
        "execution_output": sanitized_out,
        "duration_ms": exec_res.duration_ms,
    }


# -------------------- MCP Sessions & Audit Replay --------------------

@app.get("/api/mcp-sessions")
def list_mcp_sessions(
    limit: int = Query(default=100, ge=1, le=500),
    agent_name: Optional[str] = Query(default=None),
    transport: Optional[str] = Query(default=None),
    has_blocked: Optional[bool] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    clauses: List[str] = []
    params: List[Any] = []
    if agent_name:
        clauses.append("agent_name LIKE ?")
        params.append(f"%{agent_name.strip()}%")
    if transport:
        clauses.append("transport = ?")
        params.append(transport.strip())
    if has_blocked is True:
        clauses.append("blocked_count > 0")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = get_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM mcp_sessions {where_sql} ORDER BY started_epoch_ms DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/mcp-sessions/{session_id}/replay")
def get_mcp_session_replay(session_id: str, _user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        s_row = conn.execute("SELECT * FROM mcp_sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not s_row:
            raise HTTPException(status_code=404, detail="MCP 会话记录不存在")
        e_rows = conn.execute(
            "SELECT * FROM mcp_session_events WHERE session_id = ? ORDER BY seq_no ASC",
            (session_id,),
        ).fetchall()
        events = []
        for r in e_rows:
            d = dict(r)
            raw_p = d.pop("payload_json", "")
            if raw_p:
                try:
                    d["payload"] = json.loads(raw_p)
                except Exception:
                    d["payload"] = raw_p
            else:
                d["payload"] = None
            events.append(d)
        total_span_ms = events[-1]["offset_ms"] if events else 0
        return {
            "session": dict(s_row),
            "total_duration_ms": total_span_ms,
            "event_count": len(events),
            "events": events,
        }
    finally:
        conn.close()


# -------------------- Audit Logs & Compliance Export --------------------

@app.get("/api/audit-logs")
def list_audit_logs(
    limit: int = Query(default=150, ge=1, le=1000),
    decision: Optional[str] = Query(default=None),
    agent_name: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    clauses: List[str] = []
    params: List[Any] = []
    if decision:
        clauses.append("decision = ?")
        params.append(decision.strip())
    if agent_name:
        clauses.append("agent_name LIKE ?")
        params.append(f"%{agent_name.strip()}%")
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id.strip())
    if keyword:
        kw = f"%{keyword.strip()}%"
        clauses.append("(action_summary LIKE ? OR asset_name LIKE ? OR tool_name LIKE ?)")
        params.extend([kw, kw, kw])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = get_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/audit-logs/export/csv")
def export_audit_logs_csv(
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    conn = get_conn()
    try:
        if decision:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE decision = ? ORDER BY id DESC LIMIT ?",
                (decision, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow([
            "ID", "CreatedAt(UTC)", "SessionID", "AgentOrUser", "ClientIP",
            "AssetName", "Protocol", "ToolName", "RiskLevel", "Decision",
            "StatusCode", "DurationMs", "ActionSummary", "OutputExcerpt",
        ])
        for r in rows:
            writer.writerow([
                r["id"], r["created_at"], r["session_id"], r["agent_name"], r["client_ip"],
                r["asset_name"], r["protocol"], r["tool_name"], r["risk_level"], r["decision"],
                r["status_code"], r["duration_ms"], r["action_summary"], r["output_excerpt"],
            ])
        csv_bytes = buf.getvalue().encode("utf-8")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="bastion_mcp_audit_logs.csv"'},
        )
    finally:
        conn.close()


@app.get("/api/audit-logs/{log_id}")
def get_audit_log_detail(log_id: int, _user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM audit_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审计记录不存在")
        return dict(row)
    finally:
        conn.close()


# -------------------- High-Risk Operation Interceptor (Danger Guardrails) --------------------

@app.get("/api/guardrails/settings")
def get_guardrail_overview(_user: Dict[str, Any] = Depends(require_viewer)):
    settings = get_danger_guard_settings()
    rules = list_danger_rules()
    return {
        "enabled": settings["enabled"],
        "config": settings["config"],
        "updated_at": settings.get("updated_at"),
        "stats": {
            "total_rules": len(rules),
            "enabled_rules": sum(1 for r in rules if r["enabled"]),
            "builtin_rules": sum(1 for r in rules if r["builtin"]),
            "custom_rules": sum(1 for r in rules if not r["builtin"]),
            "total_hits": sum(int(r["hit_count"]) for r in rules),
        },
    }


@app.put("/api/guardrails/settings")
def update_guardrail_settings(req: DangerGuardSettingsRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    return save_danger_guard_settings(req.enabled, req.config)


@app.get("/api/guardrails/rules")
def get_guardrail_rules(
    protocol: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    return list_danger_rules(protocol)


@app.post("/api/guardrails/rules", status_code=201)
def create_guardrail_rule(req: DangerRuleCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    try:
        validate_rule_pattern(req.match_type, req.pattern)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = utc_now_iso()
    code = req.rule_code.strip().upper()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO danger_rules (
                rule_code, name, scope_protocol, match_type, pattern,
                severity, action, reason, builtin, enabled, hit_count, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
            """,
            (
                code,
                req.name.strip(),
                req.scope_protocol,
                req.match_type,
                req.pattern,
                req.severity,
                req.action,
                req.reason.strip(),
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM danger_rules WHERE id = ?", (cur.lastrowid,)).fetchone()
        d = dict(row)
        d["builtin"] = bool(d["builtin"])
        d["enabled"] = bool(d["enabled"])
        return d
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"规则编码 [{code}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/guardrails/rules/{rule_id}")
def update_guardrail_rule(rule_id: int, req: DangerRuleUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM danger_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="拦截规则不存在")
        c = dict(row)

        new_mtype = req.match_type if req.match_type is not None else c["match_type"]
        new_pat = req.pattern if req.pattern is not None else c["pattern"]
        try:
            validate_rule_pattern(new_mtype, new_pat)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        conn.execute(
            """
            UPDATE danger_rules SET
                name = ?, scope_protocol = ?, match_type = ?, pattern = ?,
                severity = ?, action = ?, reason = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.name.strip() if req.name is not None else c["name"],
                req.scope_protocol if req.scope_protocol is not None else c["scope_protocol"],
                new_mtype,
                new_pat,
                req.severity if req.severity is not None else c["severity"],
                req.action if req.action is not None else c["action"],
                req.reason.strip() if req.reason is not None else c["reason"],
                (1 if req.enabled else 0) if req.enabled is not None else c["enabled"],
                utc_now_iso(),
                rule_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM danger_rules WHERE id = ?", (rule_id,)).fetchone()
        d = dict(updated)
        d["builtin"] = bool(d["builtin"])
        d["enabled"] = bool(d["enabled"])
        return d
    finally:
        conn.close()


@app.delete("/api/guardrails/rules/{rule_id}")
def delete_guardrail_rule(rule_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT builtin FROM danger_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="拦截规则不存在")
        if row["builtin"]:
            raise HTTPException(status_code=400, detail="系统预置核心拦截规则不可删除，您可将其设为【禁用】")
        conn.execute("DELETE FROM danger_rules WHERE id = ?", (rule_id,))
        conn.commit()
        return {"deleted": True, "id": rule_id}
    finally:
        conn.close()


# -------------------- Static Web Console --------------------

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def serve_console():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))
