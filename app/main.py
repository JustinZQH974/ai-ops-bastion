"""Main FastAPI application for AI Ops Bastion — Local Console Auth + AD/Feishu User-Asset/MCP Matching + MCP Gateway."""

import asyncio
import csv
import io
import json
import os
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.ai_defense import (
    ensure_default_ai_defense_settings,
    get_ai_defense_settings,
    llm_proxy_router,
    sanitize_indirect_prompt_injection,
    save_ai_defense_settings,
)
from app.connectors.base import ExecutionResult
from app.audit_chain import verify_audit_hash_chain
from app.auth import (
    create_totp_preauth_jwt,
    create_user_jwt,
    require_admin,
    require_operator,
    require_perm,
    require_viewer,
    verify_totp_preauth_jwt,
)
from app.config import APP_DESCRIPTION, APP_NAME, APP_TAG, APP_VERSION, RELEASE_NOTES
from app.connectors import CONNECTORS, get_connector
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import (
    append_session_event,
    classify_asset_group,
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
from app.file_transfer import execute_file_transfer, record_file_transfer_ledger
from app.iam import (
    authenticate_local_user,
    build_directory_org_tree,
    compute_effective_user_grants,
    ensure_default_admin_and_providers,
    ensure_manual_department_hierarchy,
    get_active_directory_sources,
    get_department_grant,
    get_descendant_dept_keys,
    get_directory_user_by_id,
    get_provider_settings,
    purge_directory_source_data,
    hash_user_password,
    resolve_directory_user,
    serialize_directory_user,
    serialize_user,
    sync_ad_directory_users,
    test_ad_connection,
    update_department_grant,
    update_provider_settings,
    verify_ad_employee_credentials,
    verify_user_password,
)
from app.guardrail import (
    ensure_default_danger_guard,
    get_danger_guard_settings,
    list_danger_rules,
    save_danger_guard_settings,
    validate_rule_pattern,
)
from app.jit_service import (
    create_jit_grant,
    list_config_snapshots,
    list_jit_grants,
    record_config_snapshot,
    revoke_jit_grant,
)
from app.lateral_guard import (
    ensure_default_lateral_guard,
    get_lateral_guard_settings,
    inspect_lateral_movement,
    save_lateral_guard_settings,
)
from app.mcp_gateway import mcp_router
from app.mcp_hub import (
    call_imported_mcp_tool,
    get_imported_server_by_id,
    import_mcp_servers_from_json,
    list_imported_mcp_servers,
    make_qualified_tool_name,
    normalize_mcp_slug,
    serialize_imported_tool,
    sync_imported_mcp_server_tools,
    validate_imported_tool_params,
)
from app.portal import portal_router
from app.mfa import (
    batch_bind_directory_users_feishu_open_id,
    ensure_default_mfa_provider,
    get_feishu_contact_index_stats,
    get_mfa_settings,
    issue_admin_login_feishu_code,
    revoke_all_active_mfa_grants,
    save_mfa_settings,
    send_feishu_mfa_notification,
    sync_feishu_bot_contacts,
    verify_admin_login_feishu_code,
)
from app.policy import classify_api_call, classify_command, redact_sensitive_output
from app.rbac import (
    PERMISSION_CATALOG,
    VALID_PERMISSION_CODES,
    build_totp_uri,
    decrypt_user_totp_secret,
    encrypt_user_totp_secret,
    ensure_default_rbac_and_policies,
    generate_totp_secret,
    get_security_policy,
    has_permission,
    list_rbac_roles,
    role_exists,
    save_security_policy,
    serialize_rbac_role,
    verify_totp_code,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_default_rbac_and_policies()
    ensure_default_admin_and_providers()
    ensure_default_mfa_provider()
    ensure_default_danger_guard()
    ensure_default_ai_defense_settings()
    ensure_default_lateral_guard()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=APP_DESCRIPTION,
    lifespan=lifespan,
)

app.include_router(mcp_router)
app.include_router(llm_proxy_router)
app.include_router(portal_router)


# -------------------- Pydantic Request Schemas --------------------

class LoginRequest(BaseModel):
    username: str
    password: str
    auth_source: Optional[str] = "local"
    totp_code: Optional[str] = ""


class TotpVerifyLoginRequest(BaseModel):
    preauth_token: str
    totp_code: str = Field(..., min_length=6, max_length=6)


class PreauthResendRequest(BaseModel):
    preauth_token: str


class OwnFeishuMfaBindRequest(BaseModel):
    enabled: bool = True
    feishu_target_name: str = ""
    password: str = ""


class TotpEnableRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=6)


class TotpDisableRequest(BaseModel):
    password: str


class RbacRoleCreateRequest(BaseModel):
    role_code: str = Field(..., min_length=2, max_length=40, pattern="^[a-zA-Z0-9_-]+$")
    name: str = Field(..., min_length=2, max_length=80)
    description: str = ""
    permissions: List[str] = Field(default_factory=list)


class RbacRoleUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None


class SecurityPolicyRequest(BaseModel):
    four_eyes_enabled: bool = True
    enforce_console_totp: bool = False
    audit_retention_days: int = Field(default=180, ge=180, le=3650)


class AdEmployeeVerifyRequest(BaseModel):
    username: str
    password: str


class DirectoryUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=80)
    display_name: str = ""
    email: str = ""
    department: str = ""
    identity_source: str = Field(default="ad", pattern="^(ad|feishu|manual)$")
    external_id: str = ""
    feishu_open_id: str = ""
    verify_mode: str = Field(default="none", pattern="^(none|ad_password|feishu_otp)$")
    max_risk_level: str = Field(default="L1", pattern="^(L1|L2|L3)$")
    allowed_mcp_tools: List[str] = Field(
        default_factory=lambda: ["bastion_list_assets", "bastion_list_skills", "bastion_get_skill"]
    )
    allowed_zones: List[str] = Field(default_factory=list)
    allowed_asset_ids: List[Any] = Field(default_factory=list)
    allowed_skill_categories: List[str] = Field(default_factory=lambda: ["*"])
    enabled: bool = True


class DirectoryUserUpdateRequest(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    department: Optional[str] = None
    identity_source: Optional[str] = Field(default=None, pattern="^(ad|feishu|manual)$")
    external_id: Optional[str] = None
    feishu_open_id: Optional[str] = None
    verify_mode: Optional[str] = Field(default=None, pattern="^(none|ad_password|feishu_otp)$")
    max_risk_level: Optional[str] = Field(default=None, pattern="^(L1|L2|L3)$")
    allowed_mcp_tools: Optional[List[str]] = None
    allowed_zones: Optional[List[str]] = None
    allowed_asset_ids: Optional[List[Any]] = None
    allowed_skill_categories: Optional[List[str]] = None
    enabled: Optional[bool] = None


class PasswordChangeRequest(BaseModel):
    old_password: str
    new_password: str = Field(..., min_length=6, max_length=128)


class LocalUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    display_name: str = ""
    email: str = ""
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="operator", min_length=2, max_length=40)
    mfa_mode: str = Field(default="none", pattern="^(none|feishu_bot|totp)$")
    feishu_target_name: str = ""
    feishu_open_id: str = ""
    enabled: bool = True


class UserUpdateRequest(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = Field(default=None, min_length=2, max_length=40)
    mfa_mode: Optional[str] = Field(default=None, pattern="^(none|feishu_bot|totp)$")
    feishu_target_name: Optional[str] = None
    feishu_open_id: Optional[str] = None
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
    host: str = Field(default="")
    port: int = Field(default=22, ge=1, le=65535)
    zone: str = Field(default="default")
    credentials: Dict[str, Any] = Field(default_factory=dict)
    extra_config: Dict[str, Any] = Field(default_factory=dict)
    tags: str = ""
    description: str = ""
    is_honeypot: bool = False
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
    is_honeypot: Optional[bool] = None
    enabled: Optional[bool] = None


class AssetBatchImportRequest(BaseModel):
    content: str = ""
    items: Optional[List[Dict[str, Any]]] = None
    format: str = Field(default="auto", pattern="^(auto|csv|json)$")
    conflict_mode: str = Field(default="skip", pattern="^(skip|update|error)$")
    dry_run: bool = False


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    max_risk_level: str = Field(default="L1", pattern="^(L1|L2|L3)$")
    require_l3_approval: bool = True
    mfa_policy: str = Field(default="inherit", pattern="^(inherit|always|disabled)$")
    mfa_recipient: str = ""
    bound_user_id: Optional[int] = None
    require_user_match: bool = False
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
    bound_user_id: Optional[int] = None
    require_user_match: Optional[bool] = None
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


class AiDefenseSettingsRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)
    secrets: Dict[str, Any] = Field(default_factory=dict)


class KillSwitchToggleRequest(BaseModel):
    active: bool
    reason: str = ""


class JitGrantCreateRequest(BaseModel):
    ticket_no: str = Field(default="", max_length=80)
    grantee_type: str = Field(default="user", pattern="^(user|agent)$")
    grantee_ident: str = Field(..., min_length=1, max_length=100)
    asset_ids: List[Any] = Field(default_factory=lambda: ["*"])
    elevated_risk_level: str = Field(default="L2", pattern="^(L1|L2|L3)$")
    duration_minutes: int = Field(default=30, ge=1, le=1440)
    bypass_change_window: bool = False
    reason: str = Field(..., min_length=2, max_length=300)


class LateralGuardSettingsRequest(BaseModel):
    enabled: bool = True
    config: Dict[str, Any] = Field(default_factory=dict)


class LateralSimulateRequest(BaseModel):
    source_asset_id: int
    agent_id: Optional[int] = None
    operator_user: str = ""
    command: str = ""


# -------------------- Public Health & Console Local Auth Endpoints --------------------

GRANTABLE_MCP_TOOLS = [
    {"name": "bastion_list_assets", "label": "资产查询 (bastion_list_assets)", "desc": "查看该员工被授权的设备与数据库资产列表"},
    {"name": "bastion_exec_command", "label": "远程命令执行 (bastion_exec_command)", "desc": "在授权 SSH / WinRM / Telnet 设备上执行命令"},
    {"name": "bastion_exec_sql", "label": "数据库 SQL 执行 (bastion_exec_sql)", "desc": "在授权 MySQL / PG / SQL Server / Oracle 上执行 SQL"},
    {"name": "bastion_call_api", "label": "云与安全 API 调用 (bastion_call_api)", "desc": "调用已授权的云平台、虚拟化或安全设备 REST API"},
    {"name": "bastion_download_file", "label": "受控文件下载 (bastion_download_file)", "desc": "从授权 SSH(SFTP)/WinRM 设备读取文件并记录 SHA-256"},
    {"name": "bastion_upload_file", "label": "受控文件上传 (bastion_upload_file)", "desc": "向授权设备上传文件（触发四眼复核并记录 SHA-256）"},
    {"name": "bastion_list_skills", "label": "运维 Skill 目录 (bastion_list_skills)", "desc": "查询企业内置与自定义排障 SOP 目录"},
    {"name": "bastion_get_skill", "label": "读取 Skill 正文 (bastion_get_skill)", "desc": "获取指定运维 SOP 的详细指导手册"},
]


@app.get("/api/health")
def health_check():
    pol = get_security_policy()
    ai_def = get_ai_defense_settings(decrypt_secret=False)["config"]
    lg = get_lateral_guard_settings()
    return {
        "status": "healthy",
        "name": APP_NAME,
        "version": APP_VERSION,
        "tag": APP_TAG,
        "protocols": list(CONNECTORS.keys()),
        "console_auth": "local_rbac_with_totp_mfa",
        "directory_sources": ["ad", "feishu", "manual"],
        "mlps_20_audit_chain": True,
        "four_eyes_approval": pol["four_eyes_enabled"],
        "lateral_movement_guard": lg["enabled"],
        "ai_native_defense": {
            "prompt_firewall": bool(ai_def.get("prompt_firewall_enabled", True)),
            "indirect_output_sanitizer": bool(ai_def.get("sanitize_indirect_output", True)),
            "lateral_movement_guard": lg["enabled"],
            "panic_kill_switch": bool(ai_def.get("panic_kill_switch", False)),
            "llm_context_proxy": "/llm/v1/chat/completions",
        },
        "mcp_endpoints": {
            "streamable_http": "/mcp",
            "sse": "/mcp/sse",
        },
    }


@app.post("/api/auth/login")
def console_login(req: LoginRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    source = (req.auth_source or "local").strip().lower()

    if source != "local":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="平台管控台仅支持自建本地账号登录；AD 与飞书仅用于人员与资产/MCP授权匹配",
        )

    user, err = authenticate_local_user(req.username, req.password)
    if not user:
        record_audit_log(
            event_category="login",
            agent_id=None,
            agent_name=f"控制台登录失败 (local:{req.username[:32]})",
            tool_name="console_login_local",
            action_summary=f"平台自建账号认证失败: {err}",
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=401,
            output_excerpt=err,
            client_ip=client_ip,
            user_agent=ua,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=err)

    # Check if Multi-Factor Authentication (Feishu App Bot OTP or TOTP) is enabled for this console user
    mfa_mode = user.get("mfa_mode") or ("totp" if user.get("totp_enabled") else "none")
    inline_code = (req.totp_code or "").strip()

    if mfa_mode == "feishu_bot":
        if not inline_code:
            ok_send, send_msg = issue_admin_login_feishu_code(user)
            if not ok_send:
                record_audit_log(
                    event_category="login",
                    agent_id=None,
                    agent_name=f"用户:{user['username']} (LOCAL)",
                    tool_name="console_login_feishu_mfa_send",
                    action_summary=f"管理员登录飞书动态令牌推送失败: {send_msg}",
                    risk_level="L2",
                    decision="blocked",
                    status_code=502,
                    output_excerpt=send_msg,
                    client_ip=client_ip,
                    user_agent=ua,
                )
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"飞书动态令牌发送失败：{send_msg}")
            pre_tok = create_totp_preauth_jwt(user)
            record_audit_log(
                event_category="login",
                agent_id=None,
                agent_name=f"用户:{user['username']} (LOCAL)",
                tool_name="console_login_mfa_challenge",
                action_summary=f"一阶段密码校验通过，{send_msg} (角色: {user['role']})",
                risk_level="L1",
                decision="mfa_required",
                status_code=202,
                client_ip=client_ip,
                user_agent=ua,
            )
            return {
                "mfa_required": True,
                "mfa_type": "feishu_bot",
                "preauth_token": pre_tok,
                "username": user["username"],
                "delivery": send_msg,
                "message": f"{send_msg}，请输入飞书收到的 6 位动态令牌",
            }
        ok_v, err_v = verify_admin_login_feishu_code(user["id"], inline_code)
        if not ok_v:
            record_audit_log(
                event_category="login",
                agent_id=None,
                agent_name=f"用户:{user['username']} (LOCAL)",
                tool_name="console_feishu_mfa_verify",
                action_summary=f"控制台登录飞书动态令牌校验失败: {err_v}",
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=401,
                client_ip=client_ip,
                user_agent=ua,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=err_v)

    elif mfa_mode == "totp" or user.get("totp_enabled"):
        if not inline_code:
            pre_tok = create_totp_preauth_jwt(user)
            record_audit_log(
                event_category="login",
                agent_id=None,
                agent_name=f"用户:{user['username']} (LOCAL)",
                tool_name="console_login_mfa_challenge",
                action_summary=f"一阶段密码校验通过，等待 TOTP 双因子动态口令验证 (角色: {user['role']})",
                risk_level="L1",
                decision="mfa_required",
                status_code=202,
                client_ip=client_ip,
                user_agent=ua,
            )
            return {
                "mfa_required": True,
                "mfa_type": "totp",
                "preauth_token": pre_tok,
                "username": user["username"],
                "message": "该账号已开启多因素认证（TOTP），请输入身份验证器 6 位动态口令",
            }
        # Verify inline TOTP code
        conn = get_conn()
        try:
            u_row = conn.execute("SELECT totp_secret_enc FROM users WHERE id = ?", (user["id"],)).fetchone()
            totp_sec = decrypt_user_totp_secret(u_row["totp_secret_enc"] if u_row else "")
        finally:
            conn.close()
        if not verify_totp_code(totp_sec, inline_code):
            record_audit_log(
                event_category="login",
                agent_id=None,
                agent_name=f"用户:{user['username']} (LOCAL)",
                tool_name="console_totp_verify",
                action_summary="控制台登录 TOTP 双因子动态口令错误",
                risk_level="BLOCKED",
                decision="unauthorized",
                status_code=401,
                client_ip=client_ip,
                user_agent=ua,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="TOTP 6 位动态口令验证不正确")

    token = create_user_jwt(user)
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{user['username']} (LOCAL)",
        tool_name="console_login_local",
        action_summary=f"控制台登录成功 (角色: {user['role']}, MFA模式: {mfa_mode})",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=client_ip,
        user_agent=ua,
    )
    return {
        "mfa_required": False,
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "display_name": user["display_name"],
        "auth_source": "local",
        "role": user["role"],
        "permissions": user.get("permissions", []),
        "totp_enabled": user.get("totp_enabled", False),
        "mfa_mode": mfa_mode,
        "feishu_target_name": user.get("feishu_target_name", ""),
        "version": APP_TAG,
    }


@app.post("/api/auth/login/resend-feishu-mfa")
async def console_resend_feishu_login_mfa(req: PreauthResendRequest, request: Request):
    pre = verify_totp_preauth_jwt(req.preauth_token)
    uid = pre["uid"]
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ? AND enabled = 1", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="用户不存在或已被禁用")
        user = serialize_user(row)
    finally:
        conn.close()
    ok_send, send_msg = await asyncio.to_thread(issue_admin_login_feishu_code, user)
    if not ok_send:
        raise HTTPException(status_code=400, detail=f"飞书动态令牌重发失败：{send_msg}")
    return {"sent": True, "message": send_msg}


@app.post("/api/auth/login/verify-totp")
def console_verify_totp_login(req: TotpVerifyLoginRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    pre = verify_totp_preauth_jwt(req.preauth_token)
    uid = pre["uid"]

    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ? AND enabled = 1", (uid,)).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="用户不存在或已被禁用")
        user_info = serialize_user(row)
        mfa_mode = user_info.get("mfa_mode") or "none"

        if mfa_mode == "feishu_bot":
            ok_f, err_f = verify_admin_login_feishu_code(uid, req.totp_code)
            if not ok_f:
                record_audit_log(
                    event_category="login",
                    agent_id=None,
                    agent_name=f"用户:{row['username']} (LOCAL)",
                    tool_name="console_feishu_mfa_verify",
                    action_summary=f"控制台飞书动态令牌校验失败: {err_f}",
                    risk_level="BLOCKED",
                    decision="unauthorized",
                    status_code=401,
                    client_ip=client_ip,
                    user_agent=ua,
                )
                raise HTTPException(status_code=401, detail=err_f)
        else:
            totp_sec = decrypt_user_totp_secret(row["totp_secret_enc"])
            if not verify_totp_code(totp_sec, req.totp_code):
                record_audit_log(
                    event_category="login",
                    agent_id=None,
                    agent_name=f"用户:{row['username']} (LOCAL)",
                    tool_name="console_totp_verify",
                    action_summary="控制台 TOTP 双因子动态口令校验失败",
                    risk_level="BLOCKED",
                    decision="unauthorized",
                    status_code=401,
                    client_ip=client_ip,
                    user_agent=ua,
                )
                raise HTTPException(status_code=401, detail="6 位动态口令验证失败或已过期")

        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utc_now_iso(), uid))
        conn.commit()
        user = serialize_user(conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone())
    finally:
        conn.close()

    token = create_user_jwt(user)
    mfa_tag = "FEISHU_BOT" if user.get("mfa_mode") == "feishu_bot" else "TOTP"
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{user['username']} (LOCAL+{mfa_tag})",
        tool_name="console_mfa_verify",
        action_summary=f"控制台双因子 (密码 + {mfa_tag}) 登录成功 (角色: {user['role']})",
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
        "auth_source": "local",
        "role": user["role"],
        "permissions": user.get("permissions", []),
        "totp_enabled": user.get("totp_enabled", False),
        "mfa_mode": user.get("mfa_mode", "none"),
        "feishu_target_name": user.get("feishu_target_name", ""),
        "version": APP_TAG,
    }


@app.post("/api/auth/logout")
def console_logout(request: Request, current_user: Dict[str, Any] = Depends(require_viewer)):
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{current_user.get('sub')} ({current_user.get('role')})",
        tool_name="console_logout",
        action_summary="主动退出堡垒机 Web 管控台会话",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=client_ip,
        user_agent=ua,
    )
    return {"logged_out": True}


@app.post("/api/auth/totp/setup")
def setup_own_totp(current_user: Dict[str, Any] = Depends(require_viewer)):
    secret = generate_totp_secret()
    enc = encrypt_user_totp_secret(secret)
    uri = build_totp_uri(current_user["sub"], secret)
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE users SET totp_secret_enc = ?, totp_enabled = 0, updated_at = ? WHERE id = ?",
            (enc, utc_now_iso(), current_user["uid"]),
        )
        conn.commit()
    finally:
        conn.close()
    return {"secret": secret, "otpauth_uri": uri}


@app.post("/api/auth/totp/enable")
def enable_own_totp(req: TotpEnableRequest, request: Request, current_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT totp_secret_enc FROM users WHERE id = ?", (current_user["uid"],)).fetchone()
        secret = decrypt_user_totp_secret(row["totp_secret_enc"] if row else "")
        if not secret:
            raise HTTPException(status_code=400, detail="请先生成 TOTP 密钥")
        if not verify_totp_code(secret, req.totp_code):
            raise HTTPException(status_code=400, detail="6 位动态口令校验不通过，请核对验证器时间与验证码")
        conn.execute(
            "UPDATE users SET totp_enabled = 1, mfa_mode = 'totp', updated_at = ? WHERE id = ?",
            (utc_now_iso(), current_user["uid"]),
        )
        conn.commit()
    finally:
        conn.close()

    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{current_user['sub']}",
        tool_name="console_totp_enable",
        action_summary="绑定并启用控制台 TOTP 双因子认证",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
    )
    return {"totp_enabled": True, "mfa_mode": "totp"}


@app.post("/api/auth/totp/disable")
def disable_own_totp(req: TotpDisableRequest, request: Request, current_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (current_user["uid"],)).fetchone()
        if not row or not verify_user_password(req.password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="登录密码验证不正确，无法解绑双因子认证")
        conn.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret_enc = '', mfa_mode = 'none', feishu_open_id = '', updated_at = ? WHERE id = ?",
            (utc_now_iso(), current_user["uid"]),
        )
        conn.commit()
    finally:
        conn.close()

    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{current_user['sub']}",
        tool_name="console_totp_disable",
        action_summary="解绑控制台双因子认证",
        risk_level="L2",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
    )
    return {"totp_enabled": False, "mfa_mode": "none"}


@app.put("/api/auth/mfa/feishu-bind")
def update_own_feishu_mfa(req: OwnFeishuMfaBindRequest, request: Request, current_user: Dict[str, Any] = Depends(require_viewer)):
    target_name = (req.feishu_target_name or "").strip()
    if req.enabled and not target_name:
        raise HTTPException(status_code=400, detail="启用飞书动态令牌登录保护时，请填写您在飞书中的真实姓名或企业邮箱")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (current_user["uid"],)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        if not req.enabled and req.password:
            if not verify_user_password(req.password, row["password_hash"]):
                raise HTTPException(status_code=400, detail="登录密码验证不正确")
        new_mode = "feishu_bot" if req.enabled else "none"
        new_oid = row["feishu_open_id"] if (req.enabled and target_name == (row["feishu_target_name"] or "")) else ""
        conn.execute(
            """
            UPDATE users SET mfa_mode = ?, feishu_target_name = ?, feishu_open_id = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_mode, target_name, new_oid, utc_now_iso(), current_user["uid"]),
        )
        conn.commit()
        updated = serialize_user(conn.execute("SELECT * FROM users WHERE id = ?", (current_user["uid"],)).fetchone())
    finally:
        conn.close()

    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"用户:{current_user['sub']}",
        tool_name="console_feishu_mfa_bind",
        action_summary=f"{'启用' if req.enabled else '关闭'}管控台飞书机器人登录 MFA (关联姓名: {target_name or '-'})",
        risk_level="L2",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
    )
    return updated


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


# -------------------- Enterprise Personnel Directory & User-Asset/MCP Matching --------------------

@app.get("/api/directory/mcp-tools")
def list_grantable_mcp_tools(_user: Dict[str, Any] = Depends(require_viewer)):
    items: List[Dict[str, Any]] = [{**t, "source": "builtin"} for t in GRANTABLE_MCP_TOOLS]
    for srv in list_imported_mcp_servers(enabled_only=False):
        items.append(
            {
                "name": f"mcp_server:{srv['slug']}",
                "label": f"[导入MCP整包] {srv['name']} (全部子工具)",
                "desc": f"授权调用自定义 MCP [{srv['name']}] 下所有已启用的子工具",
                "source": "imported_server",
                "server_slug": srv["slug"],
            }
        )
        for tl in srv.get("tools") or []:
            items.append(
                {
                    "name": tl["qualified_name"],
                    "label": f"[{srv['name']} · {tl['risk_level']}] {tl['orig_name']}",
                    "desc": tl["description"] or f"子工具标识: {tl['qualified_name']}",
                    "source": "imported_tool",
                    "server_slug": srv["slug"],
                    "risk_level": tl["risk_level"],
                }
            )
    return items


class DepartmentGrantUpdateRequest(BaseModel):
    identity_source: str = Field(..., pattern="^(ad|feishu|manual)$")
    dept_key: str = Field(..., min_length=1, max_length=300)
    allowed_mcp_tools: List[str] = Field(default_factory=list)
    allowed_asset_ids: List[Any] = Field(default_factory=list)
    allowed_zones: List[str] = Field(default_factory=list)
    max_risk_level: str = Field(default="", pattern="^(|L1|L2|L3)$")


@app.get("/api/directory/departments/grant")
def api_get_department_grant(
    source: str = Query(...),
    dept_key: str = Query(...),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    d = get_department_grant(source, dept_key)
    if not d:
        raise HTTPException(status_code=404, detail="未找到该组织部门节点")
    return d


@app.put("/api/directory/departments/grant")
def api_update_department_grant(
    req: DepartmentGrantUpdateRequest,
    actor: Dict[str, Any] = Depends(require_perm("directory:write", "iam:manage")),
):
    try:
        updated = update_department_grant(
            identity_source=req.identity_source,
            dept_key=req.dept_key,
            allowed_mcp_tools=req.allowed_mcp_tools,
            allowed_asset_ids=req.allowed_asset_ids,
            allowed_zones=req.allowed_zones,
            max_risk_level=req.max_risk_level,
        )
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="department_grant_update",
            action_summary=f"配置部门级批量继承授权 [{updated['full_path']}] (MCP工具={len(req.allowed_mcp_tools)}项, 资产={len(req.allowed_asset_ids)}项, 等级={req.max_risk_level or '不限'})",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/directory/org-tree")
def get_directory_org_tree(
    source: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    return build_directory_org_tree(source)


@app.get("/api/directory/users")
def list_directory_users(
    source: Optional[str] = Query(default=None),
    dept_key: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    only_granted: bool = Query(default=False),
    page: Optional[int] = Query(default=None, ge=1),
    page_size: int = Query(default=50, ge=10, le=500),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    active_sources = sorted(get_active_directory_sources())
    clauses: List[str] = []
    params: List[Any] = []
    large_sub_key_set: Optional[set] = None

    if source:
        src_req = source.strip().lower()
        if src_req not in active_sources:
            if page is not None:
                return {"items": [], "total": 0, "page": page, "page_size": page_size, "total_pages": 1}
            return []
        clauses.append("identity_source = ?")
        params.append(src_req)
    else:
        ph = ",".join("?" for _ in active_sources)
        clauses.append(f"identity_source IN ({ph})")
        params.extend(active_sources)
    if dept_key:
        dk_clean = dept_key.strip()
        if dk_clean.endswith(":root"):
            root_src = dk_clean.split(":", 1)[0].lower()
            clauses.append("identity_source = ?")
            params.append(root_src)
        else:
            sub_keys = get_descendant_dept_keys(dk_clean, source)
            if sub_keys and len(sub_keys) <= 400:
                placeholders = ",".join("?" for _ in sub_keys)
                clauses.append(f"dept_key IN ({placeholders})")
                params.extend(sub_keys)
            elif sub_keys:
                large_sub_key_set = set(sub_keys)
            else:
                clauses.append("dept_key = ?")
                params.append(dk_clean)
    if keyword:
        kw = f"%{keyword.strip()}%"
        clauses.append("(username LIKE ? OR display_name LIKE ? OR email LIKE ? OR department LIKE ? OR dept_full_path LIKE ?)")
        params.extend([kw, kw, kw, kw, kw])
    if only_granted:
        clauses.append(
            "(allowed_asset_ids != '[]' OR allowed_zones != '[]' OR max_risk_level != 'L1' "
            "OR (allowed_mcp_tools NOT IN ('[]', '[\"bastion_list_assets\",\"bastion_list_skills\",\"bastion_get_skill\"]')))"
        )

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = get_conn()
    try:
        if page is not None and large_sub_key_set is None:
            total_cnt = conn.execute(
                f"SELECT COUNT(*) AS c FROM directory_users {where_sql}",
                tuple(params),
            ).fetchone()["c"]
            offset = (page - 1) * page_size
            rows = conn.execute(
                f"SELECT * FROM directory_users {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                (*params, page_size, offset),
            ).fetchall()
            return {
                "items": [serialize_directory_user(r) for r in rows],
                "total": total_cnt,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, (total_cnt + page_size - 1) // page_size),
            }

        rows = conn.execute(
            f"SELECT * FROM directory_users {where_sql} ORDER BY id DESC",
            tuple(params),
        ).fetchall()
        if large_sub_key_set is not None:
            rows = [r for r in rows if (r["dept_key"] or "") in large_sub_key_set]

        if page is not None:
            total_cnt = len(rows)
            offset = (page - 1) * page_size
            sliced = rows[offset : offset + page_size]
            return {
                "items": [serialize_directory_user(r) for r in sliced],
                "total": total_cnt,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, (total_cnt + page_size - 1) // page_size),
            }

        return [serialize_directory_user(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/directory/users", status_code=201)
def create_directory_user(
    req: DirectoryUserCreateRequest,
    admin: Dict[str, Any] = Depends(require_perm("directory:write", "iam:manage")),
):
    now = utc_now_iso()
    uname = req.username.strip()
    src = req.identity_source.strip().lower()
    dept_clean = req.department.strip()
    dk, dfp = ensure_manual_department_hierarchy(src, dept_clean)
    leaf_dept_label = dept_clean.split("/")[-1].strip() if dept_clean else dfp
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO directory_users (
                username, display_name, email, department, dept_key, dept_full_path, identity_source,
                external_id, feishu_open_id, verify_mode, max_risk_level,
                allowed_mcp_tools, allowed_zones, allowed_asset_ids, allowed_skill_categories,
                enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uname,
                req.display_name.strip() or uname,
                req.email.strip(),
                leaf_dept_label,
                dk,
                dfp,
                src,
                req.external_id.strip(),
                req.feishu_open_id.strip(),
                req.verify_mode,
                req.max_risk_level,
                json.dumps(req.allowed_mcp_tools or [], ensure_ascii=False),
                json.dumps(req.allowed_zones or [], ensure_ascii=False),
                json.dumps(req.allowed_asset_ids or [], ensure_ascii=False),
                json.dumps(req.allowed_skill_categories or ["*"], ensure_ascii=False),
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        created = conn.execute("SELECT * FROM directory_users WHERE id = ?", (cur.lastrowid,)).fetchone()
        record_audit_log(
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="directory_user_create",
            action_summary=f"新增人员与资产/MCP授权档案 [{src.upper()}:{uname}] (部门: {dfp})",
            risk_level="L1",
            decision="allowed",
            status_code=201,
        )
        return serialize_directory_user(created)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"该身份源 ({src.upper()}) 下员工账号 [{uname}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/directory/users/{person_id}")
def update_directory_user(
    person_id: int,
    req: DirectoryUserUpdateRequest,
    admin: Dict[str, Any] = Depends(require_perm("directory:write", "iam:manage")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM directory_users WHERE id = ?", (person_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="授权人员记录不存在")
        c = dict(row)
        new_src = req.identity_source if req.identity_source is not None else c["identity_source"]
        new_dept = req.department.strip() if req.department is not None else c["department"]
        new_dk = c.get("dept_key") or ""
        new_dfp = c.get("dept_full_path") or ""
        if new_src == "ad" and new_dk.startswith(("ad:ou:", "ad:root")):
            # Preserve real AD OU hierarchy binding when editing an AD employee's asset grants
            new_dept = c["department"]
        elif req.department is not None or not new_dk:
            new_dk, new_dfp = ensure_manual_department_hierarchy(new_src, new_dept)

        conn.execute(
            """
            UPDATE directory_users SET
                display_name = ?, email = ?, department = ?, dept_key = ?, dept_full_path = ?, identity_source = ?,
                external_id = ?, feishu_open_id = ?, verify_mode = ?, max_risk_level = ?,
                allowed_mcp_tools = ?, allowed_zones = ?, allowed_asset_ids = ?,
                allowed_skill_categories = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.display_name.strip() if req.display_name is not None else c["display_name"],
                req.email.strip() if req.email is not None else c["email"],
                new_dept,
                new_dk,
                new_dfp,
                new_src,
                req.external_id.strip() if req.external_id is not None else c["external_id"],
                req.feishu_open_id.strip() if req.feishu_open_id is not None else c["feishu_open_id"],
                req.verify_mode if req.verify_mode is not None else c["verify_mode"],
                req.max_risk_level if req.max_risk_level is not None else c["max_risk_level"],
                json.dumps(req.allowed_mcp_tools, ensure_ascii=False) if req.allowed_mcp_tools is not None else c["allowed_mcp_tools"],
                json.dumps(req.allowed_zones, ensure_ascii=False) if req.allowed_zones is not None else c["allowed_zones"],
                json.dumps(req.allowed_asset_ids, ensure_ascii=False) if req.allowed_asset_ids is not None else c["allowed_asset_ids"],
                json.dumps(req.allowed_skill_categories, ensure_ascii=False) if req.allowed_skill_categories is not None else c["allowed_skill_categories"],
                (1 if req.enabled else 0) if req.enabled is not None else c["enabled"],
                utc_now_iso(),
                person_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM directory_users WHERE id = ?", (person_id,)).fetchone()
        record_audit_log(
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="directory_user_grant",
            action_summary=f"更新员工 [{c['username']}] 的授权 MCP 工具与设备匹配范围",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return serialize_directory_user(updated)
    finally:
        conn.close()


@app.delete("/api/directory/users/{person_id}")
def delete_directory_user(person_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM directory_users WHERE id = ?", (person_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="授权人员记录不存在")
        return {"deleted": True, "id": person_id}
    finally:
        conn.close()


@app.post("/api/directory/sync/ad")
async def admin_sync_ad_directory(admin: Dict[str, Any] = Depends(require_admin)):
    try:
        res = await asyncio.to_thread(sync_ad_directory_users)
        record_audit_log(
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="directory_sync_ad",
            action_summary=f"从 AD 域同步组织架构与人员完成：组织节点 {res.get('departments_synced', 0)} 个，员工 {res['synced_total']} 人（新增 {res['created']}，更新 {res['updated']}）",
            risk_level="L1",
            decision="allowed",
            status_code=200,
        )
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/directory/verify-ad")
async def admin_verify_ad_employee(
    req: AdEmployeeVerifyRequest,
    admin: Dict[str, Any] = Depends(require_perm("directory:write", "iam:manage")),
):
    matched, err = await asyncio.to_thread(verify_ad_employee_credentials, req.username, req.password)
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"管理员:{admin.get('sub', 'admin')}",
        tool_name="directory_verify_ad_user",
        action_summary=f"在线核验 LDAP/AD 员工凭据 [{req.username}]: {'通过' if matched else err}",
        risk_level="L1" if matched else "BLOCKED",
        decision="allowed" if matched else "unauthorized",
        status_code=200 if matched else 401,
    )
    if not matched:
        raise HTTPException(status_code=400, detail=err)
    return {"verified": True, "directory_user": matched}


# -------------------- Custom RBAC Roles & Security Policies --------------------

@app.get("/api/rbac/permissions")
def get_rbac_permission_catalog(_user: Dict[str, Any] = Depends(require_viewer)):
    return PERMISSION_CATALOG


@app.get("/api/rbac/roles")
def get_all_rbac_roles(_user: Dict[str, Any] = Depends(require_viewer)):
    return list_rbac_roles()


@app.post("/api/rbac/roles", status_code=201)
def create_custom_rbac_role(req: RbacRoleCreateRequest, admin: Dict[str, Any] = Depends(require_admin)):
    code = req.role_code.strip().lower()
    invalid = [p for p in req.permissions if p not in VALID_PERMISSION_CODES]
    if invalid:
        raise HTTPException(status_code=400, detail=f"包含未知的权限标识: {invalid}")
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO rbac_roles (role_code, name, description, permissions_json, builtin, created_at, updated_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            """,
            (code, req.name.strip(), req.description.strip(), json.dumps(req.permissions, ensure_ascii=False), now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM rbac_roles WHERE role_code = ?", (code,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="rbac_role_create",
            action_summary=f"新建自定义 RBAC 角色 [{code}: {req.name}]，赋予 {len(req.permissions)} 项权限",
            request_payload=json.dumps({"role_code": code, "permissions": req.permissions}, ensure_ascii=False),
            risk_level="L2",
            decision="allowed",
            status_code=201,
        )
        return serialize_rbac_role(row)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"角色标识 [{code}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/rbac/roles/{role_code}")
def update_rbac_role(role_code: str, req: RbacRoleUpdateRequest, admin: Dict[str, Any] = Depends(require_admin)):
    code = role_code.strip().lower()
    if code == "admin":
        raise HTTPException(status_code=400, detail="系统超级管理员角色 (admin) 权限固定为全局通配 [*]，不可缩减")
    if req.permissions is not None:
        invalid = [p for p in req.permissions if p not in VALID_PERMISSION_CODES]
        if invalid:
            raise HTTPException(status_code=400, detail=f"包含未知的权限标识: {invalid}")

    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM rbac_roles WHERE role_code = ?", (code,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"RBAC 角色 [{code}] 不存在")
        c = dict(row)
        new_perms = json.dumps(req.permissions, ensure_ascii=False) if req.permissions is not None else c["permissions_json"]
        conn.execute(
            """
            UPDATE rbac_roles SET name = ?, description = ?, permissions_json = ?, updated_at = ?
            WHERE role_code = ?
            """,
            (
                req.name.strip() if req.name is not None else c["name"],
                req.description.strip() if req.description is not None else c["description"],
                new_perms,
                utc_now_iso(),
                code,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM rbac_roles WHERE role_code = ?", (code,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="rbac_role_update",
            action_summary=f"更新 RBAC 角色 [{code}] 的权限矩阵",
            request_payload=new_perms,
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return serialize_rbac_role(updated)
    finally:
        conn.close()


@app.delete("/api/rbac/roles/{role_code}")
def delete_rbac_role(role_code: str, admin: Dict[str, Any] = Depends(require_admin)):
    code = role_code.strip().lower()
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM rbac_roles WHERE role_code = ?", (code,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="角色不存在")
        if row["builtin"]:
            raise HTTPException(status_code=400, detail="系统内置基础角色不可删除")
        in_use = conn.execute("SELECT COUNT(*) AS c FROM users WHERE role = ?", (code,)).fetchone()["c"]
        if in_use > 0:
            raise HTTPException(status_code=400, detail=f"当前仍有 {in_use} 个用户绑定该角色，请先迁移用户角色后再删除")
        conn.execute("DELETE FROM rbac_roles WHERE role_code = ?", (code,))
        conn.commit()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="rbac_role_delete",
            action_summary=f"删除自定义 RBAC 角色 [{code}]",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return {"deleted": True, "role_code": code}
    finally:
        conn.close()


@app.get("/api/security/policies")
def get_platform_security_policies(_user: Dict[str, Any] = Depends(require_viewer)):
    return get_security_policy()


@app.put("/api/security/policies")
def update_platform_security_policies(req: SecurityPolicyRequest, admin: Dict[str, Any] = Depends(require_admin)):
    updated = save_security_policy(req.four_eyes_enabled, req.enforce_console_totp, req.audit_retention_days)
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{admin.get('sub', 'admin')}",
        tool_name="iam_security_policy_update",
        action_summary=f"更新安全审批策略：四眼复核={'开启' if req.four_eyes_enabled else '关闭'}，留存期={req.audit_retention_days}天",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return updated


# -------------------- IAM Users & Auth Provider Management (Admin Only) --------------------

@app.get("/api/iam/providers")
def admin_get_auth_providers(_admin: Dict[str, Any] = Depends(require_admin)):
    return {
        "ad": get_provider_settings("ad", decrypt_secret=False),
        "mcp_mfa": get_mfa_settings(decrypt_secret=False),
    }


@app.put("/api/iam/providers/{provider}")
def admin_update_auth_provider(
    provider: str,
    req: ProviderUpdateRequest,
    admin: Dict[str, Any] = Depends(require_admin),
):
    p = provider.lower().strip()
    if p == "mcp_mfa":
        return save_mfa_settings(req.enabled, req.config, req.secrets)
    if p != "ad":
        raise HTTPException(status_code=400, detail="不支持的认证提供方类型（仅支持 AD 域身份源与飞书 MFA）")
    updated = update_provider_settings(p, req.enabled, req.config, req.secrets)
    if not req.enabled:
        purged = purge_directory_source_data(p)
        updated["purged"] = purged
        if purged["removed_users"] or purged["removed_departments"]:
            record_audit_log(
                event_category="iam_rbac",
                agent_id=None,
                agent_name=f"管理员:{admin.get('sub', 'admin')}",
                tool_name=f"directory_disable_{p}",
                action_summary=f"停用 [{p.upper()}] 身份源并自动移除组织架构 {purged['removed_departments']} 个节点与 {purged['removed_users']} 名成员",
                risk_level="L2",
                decision="allowed",
                status_code=200,
            )
    return updated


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
        action_summary="飞书应用机器人按姓名一对一私聊动态令牌连通性测试",
        recipient_override=req.recipient,
        cfg_override=req.config,
        sec_override=req.secrets,
    )
    return {"success": ok, "message": msg, "contact_index": get_feishu_contact_index_stats()}


@app.get("/api/iam/providers/mcp_mfa/contacts-stats")
def admin_get_feishu_mfa_contact_stats(_admin: Dict[str, Any] = Depends(require_admin)):
    return get_feishu_contact_index_stats()


@app.post("/api/iam/providers/mcp_mfa/sync-contacts")
async def admin_sync_feishu_mfa_contacts(req: MfaTestRequest, admin: Dict[str, Any] = Depends(require_admin)):
    try:
        res = await asyncio.to_thread(sync_feishu_bot_contacts, req.config, req.secrets)
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="feishu_bot_contacts_sync",
            action_summary=f"同步飞书机器人通讯录姓名索引库成功: 共缓存 {res['synced_contacts']} 名飞书成员",
            risk_level="L1",
            decision="allowed",
            status_code=200,
        )
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/iam/providers/mcp_mfa/batch-match-ad")
async def admin_batch_match_ad_feishu_open_ids(admin: Dict[str, Any] = Depends(require_admin)):
    try:
        res = await asyncio.to_thread(batch_bind_directory_users_feishu_open_id)
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="feishu_ad_batch_match",
            action_summary=(
                f"批量为人员目录匹配绑定飞书 OpenID: 成功绑定 {res['matched_count']} 人，"
                f"同名待消歧 {res['ambiguous_count']} 人，未命中 {res['unmatched_count']} 人"
            ),
            risk_level="L1",
            decision="allowed",
            status_code=200,
        )
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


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
def admin_create_local_user(req: LocalUserCreateRequest, admin: Dict[str, Any] = Depends(require_admin)):
    now = utc_now_iso()
    uname = req.username.strip()
    role_code = req.role.strip().lower()
    if not role_exists(role_code):
        raise HTTPException(status_code=400, detail=f"RBAC 角色 [{role_code}] 不存在，请先创建该自定义角色")
    mfa_mode = (req.mfa_mode or "none").strip().lower()
    fs_name = req.feishu_target_name.strip()
    fs_oid = req.feishu_open_id.strip()
    if mfa_mode == "feishu_bot" and not (fs_name or req.email.strip() or fs_oid):
        raise HTTPException(status_code=400, detail="开启飞书机器人登录 MFA 时，请填写该管理员关联的飞书真实姓名或企业邮箱")
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO users (
                username, display_name, email, auth_source, external_id,
                password_hash, role, mfa_mode, feishu_target_name, feishu_open_id,
                enabled, created_at, updated_at
            ) VALUES (?, ?, ?, 'local', '', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uname,
                req.display_name.strip() or uname,
                req.email.strip(),
                hash_user_password(req.password),
                role_code,
                mfa_mode,
                fs_name,
                fs_oid,
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="iam_user_create",
            action_summary=f"创建平台本地账号 [{uname}] 并绑定角色 [{role_code}] (MFA: {mfa_mode})",
            risk_level="L2",
            decision="allowed",
            status_code=201,
        )
        return serialize_user(created)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"本地用户名 [{uname}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/iam/users/{user_id}")
def admin_update_user(user_id: int, req: UserUpdateRequest, admin: Dict[str, Any] = Depends(require_admin)):
    if req.role is not None and not role_exists(req.role.strip().lower()):
        raise HTTPException(status_code=400, detail=f"RBAC 角色 [{req.role}] 不存在")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        target = dict(row)

        new_role = req.role.strip().lower() if req.role is not None else target["role"]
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

        new_disp = req.display_name.strip() if req.display_name is not None else target["display_name"]
        new_email = req.email.strip() if req.email is not None else target["email"]
        new_mfa_mode = req.mfa_mode.strip().lower() if req.mfa_mode is not None else (target.get("mfa_mode") or "none")
        new_fs_name = req.feishu_target_name.strip() if req.feishu_target_name is not None else (target.get("feishu_target_name") or "")
        if req.feishu_open_id is not None:
            new_fs_oid = req.feishu_open_id.strip()
        elif req.feishu_target_name is not None and new_fs_name != (target.get("feishu_target_name") or ""):
            new_fs_oid = ""
        else:
            new_fs_oid = target.get("feishu_open_id") or ""

        if new_mfa_mode == "feishu_bot" and not (new_fs_name or new_email or new_fs_oid):
            raise HTTPException(status_code=400, detail="开启飞书机器人登录 MFA 时，请填写该管理员关联的飞书真实姓名或企业邮箱")

        conn.execute(
            """
            UPDATE users SET
                display_name = ?, email = ?, password_hash = ?, role = ?,
                mfa_mode = ?, feishu_target_name = ?, feishu_open_id = ?,
                enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                new_disp,
                new_email,
                pw_hash,
                new_role,
                new_mfa_mode,
                new_fs_name,
                new_fs_oid,
                new_enabled,
                utc_now_iso(),
                user_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="iam_user_update",
            action_summary=f"更新用户 [{target['username']}] (角色: {new_role}, MFA: {new_mfa_mode}, 状态: {'启用' if new_enabled else '禁用'})",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return serialize_user(updated)
    finally:
        conn.close()


@app.post("/api/iam/users/{user_id}/reset-totp")
def admin_reset_user_totp(user_id: int, admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="用户不存在")
        conn.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret_enc = '', mfa_mode = 'none', feishu_open_id = '', updated_at = ? WHERE id = ?",
            (utc_now_iso(), user_id),
        )
        conn.commit()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{admin.get('sub', 'admin')}",
            tool_name="iam_user_reset_totp",
            action_summary=f"管理员重置账号 [{row['username']}] 的双因子 MFA 绑定（飞书令牌 / TOTP）",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return {"reset": True, "id": user_id}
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
        pending_approvals = conn.execute(
            "SELECT COUNT(*) AS c FROM approvals WHERE status IN ('pending', 'pending_second')"
        ).fetchone()["c"]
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
    ai_def = get_ai_defense_settings(decrypt_secret=False)["config"]
    lg = get_lateral_guard_settings()
    active_jits = len(list_jit_grants(active_only=True))

    conn = get_conn()
    try:
        total_assets_db = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
        enabled_assets_db = conn.execute("SELECT COUNT(*) AS c FROM assets WHERE enabled = 1").fetchone()["c"]
        mcp_servers_total = conn.execute("SELECT COUNT(*) AS c FROM imported_mcp_servers").fetchone()["c"]
        mcp_servers_enabled = conn.execute("SELECT COUNT(*) AS c FROM imported_mcp_servers WHERE enabled = 1").fetchone()["c"]
        total_assets = total_assets_db + mcp_servers_total
        enabled_assets = enabled_assets_db + mcp_servers_enabled
        active_agents = conn.execute("SELECT COUNT(*) AS c FROM agents WHERE enabled = 1").fetchone()["c"]
        active_skills = conn.execute("SELECT COUNT(*) AS c FROM skills WHERE enabled = 1").fetchone()["c"]
        total_users = conn.execute("SELECT COUNT(*) AS c FROM users WHERE enabled = 1").fetchone()["c"]
        directory_users_total = conn.execute("SELECT COUNT(*) AS c FROM directory_users WHERE enabled = 1").fetchone()["c"]
        pending_approvals = conn.execute(
            "SELECT COUNT(*) AS c FROM approvals WHERE status IN ('pending', 'pending_second')"
        ).fetchone()["c"]
        total_sessions = conn.execute("SELECT COUNT(*) AS c FROM mcp_sessions").fetchone()["c"]
        total_calls = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
        blocked_calls = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE decision IN ('blocked', 'unauthorized', 'rate_limited')"
        ).fetchone()["c"]
        enabled_rules = conn.execute("SELECT COUNT(*) AS c FROM danger_rules WHERE enabled = 1").fetchone()["c"]

        proto_map = {p: 0 for p in ("ssh", "winrm", "sql", "api", "telnet")}
        for r in conn.execute("SELECT protocol, COUNT(*) AS c FROM assets GROUP BY protocol").fetchall():
            p_key = "api" if r["protocol"] == "portal" else r["protocol"]
            if p_key in proto_map:
                proto_map[p_key] += r["c"]

        asset_group_map = {"device": 0, "database": 0, "system": 0, "mcp": mcp_servers_total}
        for r in conn.execute("SELECT category, protocol, COUNT(*) AS c FROM assets GROUP BY category, protocol").fetchall():
            g_key = classify_asset_group(r["category"], r["protocol"])
            asset_group_map[g_key] = asset_group_map.get(g_key, 0) + r["c"]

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
                "directory_users": directory_users_total,
                "mcp_sessions": total_sessions,
                "total_calls": total_calls,
                "blocked_calls": blocked_calls,
                "block_rate_pct": block_rate,
                "pending_approvals": pending_approvals,
                "enabled_danger_rules": enabled_rules,
                "file_transfers": conn.execute("SELECT COUNT(*) AS c FROM file_transfers").fetchone()["c"],
                "rbac_roles": conn.execute("SELECT COUNT(*) AS c FROM rbac_roles").fetchone()["c"],
                "active_jit_grants": active_jits,
                "honeypot_assets": conn.execute("SELECT COUNT(*) AS c FROM assets WHERE is_honeypot = 1").fetchone()["c"],
                "config_snapshots": conn.execute("SELECT COUNT(*) AS c FROM config_snapshots").fetchone()["c"],
                "lateral_intercepted": int(lg["config"].get("total_intercepted") or 0),
            },
            "posture": {
                "danger_guard_enabled": dg["enabled"],
                "lateral_guard_enabled": lg["enabled"],
                "block_all_l3": bool(dg["config"].get("block_all_l3")),
                "mcp_mfa_enabled": mfa["enabled"],
                "ad_dir_enabled": ad["enabled"],
                "four_eyes_enabled": get_security_policy()["four_eyes_enabled"],
                "mlps20_worm_active": True,
                "panic_kill_switch": bool(ai_def.get("panic_kill_switch", False)),
                "prompt_firewall_enabled": bool(ai_def.get("prompt_firewall_enabled", True)),
            },
            "hourly_trend": hourly_trend,
            "by_protocol": proto_map,
            "by_asset_group": asset_group_map,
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

def _normalize_asset_endpoint(
    category: str,
    protocol: str,
    host: str,
    port: int,
    extra_config: Optional[Dict[str, Any]],
) -> tuple[str, int, Dict[str, Any]]:
    ext = dict(extra_config or {})
    portal_url = str(ext.get("portal_url") or "").strip()
    clean_host = (host or "").strip()
    clean_port = int(port or 443)

    if portal_url and "://" not in portal_url:
        portal_url = f"https://{portal_url}"
        ext["portal_url"] = portal_url

    if not clean_host and portal_url:
        parsed = urlparse(portal_url)
        clean_host = parsed.hostname or portal_url
        clean_port = parsed.port or (80 if parsed.scheme == "http" else 443)
        if "scheme" not in ext and parsed.scheme in ("http", "https"):
            ext["scheme"] = parsed.scheme

    if not clean_host:
        raise HTTPException(status_code=400, detail="请填写资产连接地址 (Host) 或业务系统访问入口 URL")

    return clean_host, clean_port, ext


@app.get("/api/assets")
def list_assets(
    group: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        items = [serialize_asset(r, include_cred_meta=True) for r in rows]
        if group:
            g_req = group.strip().lower()
            items = [x for x in items if x.get("asset_group") == g_req]
        return items
    finally:
        conn.close()


@app.get("/api/assets/catalog")
def list_unified_asset_catalog(_user: Dict[str, Any] = Depends(require_viewer)):
    """Unified four-pillar asset catalog (`device`, `database`, `system`, `mcp`) for Admin Asset Center & Grants."""
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        all_assets = [serialize_asset(r, include_cred_meta=True) for r in rows]
    finally:
        conn.close()

    devices = [a for a in all_assets if a["asset_group"] == "device"]
    databases = [a for a in all_assets if a["asset_group"] == "database"]
    systems = [a for a in all_assets if a["asset_group"] == "system"]
    mcps = list_imported_mcp_servers(enabled_only=False)

    return {
        "counts": {
            "total": len(all_assets) + len(mcps),
            "devices": len(devices),
            "databases": len(databases),
            "systems": len(systems),
            "mcps": len(mcps),
        },
        "devices": devices,
        "databases": databases,
        "systems": systems,
        "mcps": mcps,
    }


@app.post("/api/assets", status_code=201)
def create_asset(req: AssetCreateRequest, actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage"))):
    proto = req.protocol.lower().strip()
    if proto not in CONNECTORS:
        raise HTTPException(status_code=400, detail=f"不支持的协议: {proto}")
    clean_host, clean_port, norm_ext = _normalize_asset_endpoint(
        req.category, proto, req.host, req.port, req.extra_config
    )
    enc_creds = encrypt_credentials(req.credentials)
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO assets (
                name, category, protocol, host, port, zone,
                encrypted_credentials, extra_config, tags, description, is_honeypot, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                req.category.strip(),
                proto,
                clean_host,
                clean_port,
                req.zone.strip() or "default",
                enc_creds,
                json.dumps(norm_ext, ensure_ascii=False),
                req.tags.strip(),
                req.description.strip(),
                1 if req.is_honeypot else 0,
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (cur.lastrowid,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            asset_id=row["id"],
            asset_name=row["name"],
            protocol=proto,
            tool_name="asset_create",
            action_summary=f"新增纳管资产 [{row['name']}] ({proto}://{row['host']}:{row['port']}, 分类={row['category']}, 域={row['zone']})",
            risk_level="L1",
            decision="allowed",
            status_code=201,
        )
        return serialize_asset(row)
    except HTTPException:
        raise
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"资产名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


_ASSET_DEFAULT_PORTS = {
    "ssh": 22,
    "winrm": 5985,
    "telnet": 23,
    "api": 443,
    "portal": 443,
    "sql": 3306,
}
_SQL_ENGINE_DEFAULT_PORTS = {
    "mysql": 3306,
    "postgresql": 5432,
    "postgres": 5432,
    "mssql": 1433,
    "sqlserver": 1433,
    "oracle": 1521,
}
_PROTO_DEFAULT_CATEGORY = {
    "ssh": "linux",
    "winrm": "windows",
    "sql": "database",
    "api": "business_system",
    "portal": "business_system",
    "telnet": "network",
}


def _parse_bool_cell(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    s = str(val or "").strip().lower()
    if s in ("1", "true", "yes", "y", "是", "启用", "on"):
        return True
    if s in ("0", "false", "no", "n", "否", "禁用", "off"):
        return False
    return default


def _parse_import_rows(content: str, items: Optional[List[Dict[str, Any]]], fmt: str) -> List[Dict[str, Any]]:
    if items is not None:
        return [dict(x) for x in items if isinstance(x, dict)]
    raw = (content or "").lstrip("\ufeff").strip()
    if not raw:
        raise ValueError("导入内容不能为空，请粘贴 CSV/JSON 数据或上传模板文件")

    detected = fmt.lower().strip()
    if detected == "auto":
        detected = "json" if raw.startswith("[") or raw.startswith("{") else "csv"

    if detected == "json":
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise ValueError(f"JSON 格式解析失败: {exc}")
        if isinstance(parsed, dict) and isinstance(parsed.get("assets"), list):
            parsed = parsed["assets"]
        if not isinstance(parsed, list):
            raise ValueError("JSON 批量导入格式应为资产对象数组 [...] 或 {\"assets\": [...]}")
        return [dict(x) for x in parsed if isinstance(x, dict)]

    # CSV parsing
    reader = csv.DictReader(io.StringIO(raw))
    if not reader.fieldnames:
        raise ValueError("CSV 缺少表头行，请先下载标准导入模板")
    rows: List[Dict[str, Any]] = []
    for row in reader:
        clean_row = {(k or "").strip(): (v or "").strip() for k, v in row.items() if k is not None}
        if not any(clean_row.values()):
            continue
        rows.append(clean_row)
    if not rows:
        raise ValueError("CSV 中未包含有效数据行")
    return rows


def _execute_batch_asset_import(
    *,
    raw_rows: List[Dict[str, Any]],
    conflict_mode: str,
    dry_run: bool,
    actor: Dict[str, Any],
) -> Dict[str, Any]:
    if len(raw_rows) > 1000:
        raise HTTPException(status_code=400, detail="单次批量导入最多支持 1000 条资产记录")

    created_cnt = 0
    updated_cnt = 0
    skipped_cnt = 0
    failed_cnt = 0
    errors: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []
    now = utc_now_iso()

    conn = get_conn()
    try:
        existing_by_name = {
            r["name"].lower(): dict(r)
            for r in conn.execute("SELECT * FROM assets").fetchall()
        }

        for idx, raw in enumerate(raw_rows, start=1):
            name = str(raw.get("name") or raw.get("资产名称") or "").strip()
            host = str(raw.get("host") or raw.get("主机地址") or raw.get("ip") or "").strip()
            orig_proto = str(raw.get("protocol") or raw.get("协议") or "ssh").strip().lower()

            forced_scheme = ""
            if orig_proto in ("http", "https"):
                proto = "api"
                forced_scheme = orig_proto
            elif orig_proto == "rdp":
                proto = "winrm"
            else:
                proto = orig_proto

            if not name or not host:
                failed_cnt += 1
                errors.append({"row": idx, "name": name or "-", "reason": "缺少必填字段 name(资产名称) 或 host(连接地址)"})
                continue
            if proto not in CONNECTORS:
                failed_cnt += 1
                errors.append({"row": idx, "name": name, "reason": f"不支持的协议 [{orig_proto}]，仅支持 ssh/winrm/sql/api/portal/telnet（自动兼容 http/https/rdp）"})
                continue

            db_engine = str(raw.get("db_engine") or "").strip().lower()
            raw_port = raw.get("port") or raw.get("端口")
            try:
                if raw_port not in (None, ""):
                    port = int(str(raw_port).strip())
                    if orig_proto == "rdp" and port == 3389:
                        port = 5985
                elif orig_proto == "http":
                    port = 80
                elif orig_proto == "https":
                    port = 443
                elif proto == "sql" and db_engine in _SQL_ENGINE_DEFAULT_PORTS:
                    port = _SQL_ENGINE_DEFAULT_PORTS[db_engine]
                else:
                    port = _ASSET_DEFAULT_PORTS.get(proto, 22)
                if port < 1 or port > 65535:
                    raise ValueError("port out of range")
            except Exception:
                failed_cnt += 1
                errors.append({"row": idx, "name": name, "reason": f"端口号非法: {raw_port}"})
                continue

            category = str(raw.get("category") or raw.get("类别") or _PROTO_DEFAULT_CATEGORY.get(proto, "linux")).strip().lower()
            zone = str(raw.get("zone") or raw.get("安全域") or "default").strip() or "default"
            tags = str(raw.get("tags") or raw.get("标签") or "").strip()
            description = str(raw.get("description") or raw.get("描述") or "").strip()
            is_honeypot = _parse_bool_cell(raw.get("is_honeypot"), False)
            enabled = _parse_bool_cell(raw.get("enabled"), True)

            # Build credentials dict (support flat CSV columns OR nested JSON `credentials`)
            creds: Dict[str, Any] = {}
            if isinstance(raw.get("credentials"), dict):
                for ck, cv in raw["credentials"].items():
                    if cv not in (None, ""):
                        creds[ck] = cv
            for ck in ("username", "password", "private_key", "enable_password", "auth_type", "token", "api_key", "header_name"):
                cv = raw.get(ck)
                if cv not in (None, ""):
                    creds[ck] = str(cv)

            # Build extra_config dict (support flat CSV columns OR nested JSON `extra_config`)
            extra_cfg: Dict[str, Any] = {}
            if isinstance(raw.get("extra_config"), dict):
                extra_cfg.update(raw["extra_config"])
            if proto == "sql":
                if db_engine:
                    extra_cfg["db_engine"] = "postgresql" if db_engine == "postgres" else ("mssql" if db_engine == "sqlserver" else db_engine)
                elif "db_engine" not in extra_cfg:
                    extra_cfg["db_engine"] = "mysql"
                if raw.get("database"):
                    extra_cfg["database"] = str(raw["database"]).strip()
                if raw.get("service_name"):
                    extra_cfg["service_name"] = str(raw["service_name"]).strip()
            elif proto == "api":
                scheme = forced_scheme or ("http" if port in (80, 8080, 8000, 8688) else "https")
                extra_cfg.setdefault("scheme", scheme)
                if raw.get("base_url"):
                    extra_cfg["base_url"] = str(raw["base_url"]).strip()
                elif "base_url" not in extra_cfg:
                    default_port_match = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
                    extra_cfg["base_url"] = f"{scheme}://{host}" if default_port_match else f"{scheme}://{host}:{port}"
                extra_cfg.setdefault("portal_url", extra_cfg["base_url"])
                if orig_proto in ("http", "https"):
                    extra_cfg["imported_from_protocol"] = orig_proto
                if raw.get("verify_ssl") not in (None, ""):
                    extra_cfg["verify_ssl"] = _parse_bool_cell(raw.get("verify_ssl"), False)
            elif proto in ("ssh", "telnet") and raw.get("device_vendor"):
                extra_cfg["device_vendor"] = str(raw["device_vendor"]).strip()
            elif proto == "winrm":
                extra_cfg.setdefault("use_ssl", port == 5986)
                if orig_proto == "rdp":
                    extra_cfg["imported_from_protocol"] = "rdp"

            existing = existing_by_name.get(name.lower())
            if existing:
                if conflict_mode == "skip":
                    skipped_cnt += 1
                    results.append({"row": idx, "name": name, "protocol": proto, "host": host, "port": port, "action": "skipped"})
                    continue
                if conflict_mode == "error":
                    failed_cnt += 1
                    errors.append({"row": idx, "name": name, "reason": f"资产名称 [{name}] 已存在"})
                    continue

                # conflict_mode == "update"
                merged_creds = decrypt_credentials(existing["encrypted_credentials"])
                merged_creds.update(creds)
                if not dry_run:
                    conn.execute(
                        """
                        UPDATE assets SET
                            category = ?, protocol = ?, host = ?, port = ?, zone = ?,
                            encrypted_credentials = ?, extra_config = ?, tags = ?, description = ?,
                            is_honeypot = ?, enabled = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            category,
                            proto,
                            host,
                            port,
                            zone,
                            encrypt_credentials(merged_creds),
                            json.dumps(extra_cfg, ensure_ascii=False),
                            tags,
                            description,
                            1 if is_honeypot else 0,
                            1 if enabled else 0,
                            now,
                            existing["id"],
                        ),
                    )
                updated_cnt += 1
                results.append({"row": idx, "name": name, "protocol": proto, "host": host, "port": port, "action": "updated"})
                continue

            # Insert new asset
            if not dry_run:
                cur = conn.execute(
                    """
                    INSERT INTO assets (
                        name, category, protocol, host, port, zone,
                        encrypted_credentials, extra_config, tags, description,
                        is_honeypot, enabled, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        category,
                        proto,
                        host,
                        port,
                        zone,
                        encrypt_credentials(creds),
                        json.dumps(extra_cfg, ensure_ascii=False),
                        tags,
                        description,
                        1 if is_honeypot else 0,
                        1 if enabled else 0,
                        now,
                        now,
                    ),
                )
                existing_by_name[name.lower()] = {"id": cur.lastrowid, "name": name, "encrypted_credentials": ""}
            else:
                existing_by_name[name.lower()] = {"id": 0, "name": name, "encrypted_credentials": ""}
            created_cnt += 1
            results.append({"row": idx, "name": name, "protocol": proto, "host": host, "port": port, "action": "created"})

        if not dry_run:
            conn.commit()
    finally:
        conn.close()

    if not dry_run:
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="asset_batch_import",
            action_summary=(
                f"批量导入纳管资产 (模式={conflict_mode})：新增 {created_cnt} 台，更新 {updated_cnt} 台，"
                f"跳过 {skipped_cnt} 台，失败 {failed_cnt} 条"
            ),
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )

    return {
        "dry_run": dry_run,
        "total_rows": len(raw_rows),
        "created_count": created_cnt,
        "updated_count": updated_cnt,
        "skipped_count": skipped_cnt,
        "failed_count": failed_cnt,
        "errors": errors,
        "results": results[:100],
    }


@app.get("/api/assets/import/template")
def download_asset_import_template(_user: Dict[str, Any] = Depends(require_perm("assets:view", "assets:write", "iam:manage"))):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "name", "category", "protocol", "host", "port", "zone",
        "username", "password", "db_engine", "database", "base_url",
        "device_vendor", "tags", "description", "is_honeypot", "enabled",
    ])
    writer.writerow([
        "prod-web-01", "linux", "ssh", "198.51.100.10", "22", "prod-dmz",
        "ops_readonly", "ReplaceWithRealPass!", "", "", "", "", "web,nginx", "生产Web服务器示例", "false", "true",
    ])
    writer.writerow([
        "prod-win-ad01", "windows", "winrm", "198.51.100.20", "5985", "corp-ad",
        "svc_winrm", "ReplaceWithWinPass!", "", "", "", "", "windows,ad", "Windows服务器示例", "false", "true",
    ])
    writer.writerow([
        "prod-pg-order", "database", "sql", "198.51.100.30", "5432", "prod-db",
        "dba_ro", "ReplaceWithDbPass!", "postgresql", "order_db", "", "", "postgres,core", "PostgreSQL数据库示例", "false", "true",
    ])
    writer.writerow([
        "core-sw-01", "network", "telnet", "198.51.100.40", "23", "net-core",
        "netops", "ReplaceWithNetPass!", "", "", "", "huawei", "switch,vrp", "华为核心交换机示例", "false", "true",
    ])
    writer.writerow([
        "cloud-waf-api", "security", "api", "waf.example.com", "443", "sec-gw",
        "", "", "", "", "https://waf.example.com", "", "waf,api", "安全网关API示例(可在JSON中填token)", "false", "true",
    ])
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ai_ops_bastion_assets_template.csv"'},
    )


@app.post("/api/assets/import")
def batch_import_assets(
    req: AssetBatchImportRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    try:
        raw_rows = _parse_import_rows(req.content, req.items, req.format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _execute_batch_asset_import(
        raw_rows=raw_rows,
        conflict_mode=req.conflict_mode,
        dry_run=req.dry_run,
        actor=actor,
    )


@app.post("/api/assets/import-file")
async def batch_import_assets_file(
    file: UploadFile = File(...),
    conflict_mode: str = Form(default="skip"),
    dry_run: bool = Form(default=False),
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    if conflict_mode not in ("skip", "update", "error"):
        raise HTTPException(status_code=400, detail="conflict_mode 仅支持 skip / update / error")
    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="导入文件大小不能超过 5MB")
    text = ""
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            text = raw_bytes.decode(enc)
            break
        except Exception:
            continue
    if not text:
        raise HTTPException(status_code=400, detail="无法识别文件编码，请使用 UTF-8 或 GBK 编码保存 CSV/JSON")
    fmt = "json" if (file.filename or "").lower().endswith(".json") else "auto"
    try:
        raw_rows = _parse_import_rows(text, None, fmt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _execute_batch_asset_import(
        raw_rows=raw_rows,
        conflict_mode=conflict_mode,
        dry_run=dry_run,
        actor=actor,
    )


@app.put("/api/assets/{asset_id}")
def update_asset(
    asset_id: int,
    req: AssetUpdateRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="资产不存在")
        current = dict(row)

        existing_creds = decrypt_credentials(current["encrypted_credentials"])
        cred_changed = False
        if req.credentials is not None:
            for k, v in req.credentials.items():
                if v != "" and v is not None:
                    existing_creds[k] = v
                    cred_changed = True
        new_enc = encrypt_credentials(existing_creds)

        new_proto = (req.protocol or current["protocol"]).lower().strip()
        if new_proto not in CONNECTORS:
            raise HTTPException(status_code=400, detail=f"不支持的协议: {new_proto}")

        merged_ext_obj = req.extra_config if req.extra_config is not None else json.loads(current["extra_config"] or "{}")
        raw_host = req.host if req.host is not None else current["host"]
        raw_port = req.port if req.port is not None else current["port"]
        new_cat = (req.category if req.category is not None else current["category"]).strip()
        new_host, new_port, norm_ext_obj = _normalize_asset_endpoint(
            new_cat, new_proto, raw_host, raw_port, merged_ext_obj
        )
        new_extra = json.dumps(norm_ext_obj, ensure_ascii=False)
        new_hp = (1 if req.is_honeypot else 0) if req.is_honeypot is not None else int(current.get("is_honeypot") or 0)
        new_name = (req.name if req.name is not None else current["name"]).strip()
        new_zone = (req.zone if req.zone is not None else current["zone"]).strip() or "default"
        new_enabled = (1 if req.enabled else 0) if req.enabled is not None else current["enabled"]

        conn.execute(
            """
            UPDATE assets SET
                name = ?, category = ?, protocol = ?, host = ?, port = ?, zone = ?,
                encrypted_credentials = ?, extra_config = ?, tags = ?, description = ?,
                is_honeypot = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                new_name,
                new_cat,
                new_proto,
                new_host,
                new_port,
                new_zone,
                new_enc,
                new_extra,
                req.tags if req.tags is not None else current["tags"],
                req.description if req.description is not None else current["description"],
                new_hp,
                new_enabled,
                utc_now_iso(),
                asset_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            asset_id=asset_id,
            asset_name=new_name,
            protocol=new_proto,
            tool_name="asset_update",
            action_summary=f"修改资产配置 [{new_name}] ({new_proto}://{new_host}:{new_port}, 域={new_zone}, 凭据更新={'是' if cred_changed else '保持不变'})",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return serialize_asset(updated)
    except HTTPException:
        raise
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"资产名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: int, actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage"))):
    conn = get_conn()
    try:
        old = conn.execute("SELECT name, protocol FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if not old:
            raise HTTPException(status_code=404, detail="资产不存在")
        conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
        conn.commit()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            asset_id=asset_id,
            asset_name=old["name"],
            protocol=old["protocol"],
            tool_name="asset_delete",
            action_summary=f"移除纳管资产 [{old['name']}] (#{asset_id})",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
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


# -------------------- User MCP Token Governance (Read / Freeze / Revoke ONLY — Admin Never Mints Tokens) --------------------

def _enrich_agent_user_summary(conn: Any, agent_dict: Dict[str, Any]) -> Dict[str, Any]:
    b_uid = agent_dict.get("bound_user_id")
    if b_uid:
        u_row = conn.execute(
            "SELECT id, username, display_name, email, department, dept_full_path, identity_source, enabled FROM directory_users WHERE id = ?",
            (b_uid,),
        ).fetchone()
        agent_dict["bound_user_summary"] = dict(u_row) if u_row else None
    else:
        agent_dict["bound_user_summary"] = None
    return agent_dict


@app.get("/api/agents")
def list_agents(_user: Dict[str, Any] = Depends(require_viewer)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM agents ORDER BY id DESC").fetchall()
        return [_enrich_agent_user_summary(conn, serialize_agent(r)) for r in rows]
    finally:
        conn.close()


@app.post("/api/agents", status_code=403)
def create_agent(req: AgentCreateRequest, _actor: Dict[str, Any] = Depends(require_viewer)):
    raise HTTPException(
        status_code=403,
        detail="安全架构边界：管理员不直接创建 MCP 令牌。请在「组织架构与人员授权」中为用户分配资产（设备/数据库/业务系统/MCP）访问权限，由用户登录个人门户自助创建专属令牌。",
    )


@app.put("/api/agents/{agent_id}")
def update_agent(
    agent_id: int,
    req: AgentUpdateRequest,
    actor: Dict[str, Any] = Depends(require_perm("agents:write", "iam:manage")),
):
    """Governance-only update: Admin may freeze/enable, adjust rate limit, MFA policy, or L3 approval requirement, never hijack ownership or escalate user scope."""
    if "bound_user_id" in req.model_fields_set:
        raise HTTPException(status_code=403, detail="安全架构边界：禁止管理员修改个人令牌归属员工")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="令牌记录不存在")
        c = dict(row)

        new_enabled = (1 if req.enabled else 0) if req.enabled is not None else c["enabled"]
        new_frozen = (0 if req.enabled else 1) if req.enabled is not None else int(c.get("admin_frozen") or 0)
        new_rate = req.rate_limit_per_min if req.rate_limit_per_min is not None else c["rate_limit_per_min"]
        new_appr = (1 if req.require_l3_approval else 0) if req.require_l3_approval is not None else c["require_l3_approval"]
        new_mfa = req.mfa_policy if req.mfa_policy is not None else c.get("mfa_policy", "inherit")
        new_rec = req.mfa_recipient.strip() if req.mfa_recipient is not None else c.get("mfa_recipient", "")
        new_desc = req.description if req.description is not None else c["description"]

        conn.execute(
            """
            UPDATE agents SET
                require_l3_approval = ?,
                mfa_policy = ?, mfa_recipient = ?,
                rate_limit_per_min = ?, enabled = ?, admin_frozen = ?, description = ?
            WHERE id = ?
            """,
            (
                new_appr,
                new_mfa,
                new_rec,
                new_rate,
                new_enabled,
                new_frozen,
                new_desc,
                agent_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=agent_id,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="admin_token_govern",
            action_summary=f"管理员调整用户令牌风控状态 [{c['name']}] (enabled={bool(new_enabled)}, rate={new_rate}/min)",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return _enrich_agent_user_summary(conn, serialize_agent(updated))
    finally:
        conn.close()


@app.post("/api/agents/{agent_id}/rotate-token", status_code=403)
def rotate_agent_token(agent_id: int, _actor: Dict[str, Any] = Depends(require_viewer)):
    raise HTTPException(
        status_code=403,
        detail="安全架构边界：管理员不可轮换或获取用户明文令牌；如发现异常或密钥泄露，请直接冻结或吊销该令牌。",
    )


@app.delete("/api/agents/{agent_id}")
def delete_agent(agent_id: int, actor: Dict[str, Any] = Depends(require_perm("agents:write", "iam:manage"))):
    conn = get_conn()
    try:
        old = conn.execute("SELECT name FROM agents WHERE id = ?", (agent_id,)).fetchone()
        if not old:
            raise HTTPException(status_code=404, detail="令牌记录不存在")
        conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        conn.commit()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=agent_id,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="admin_token_revoke",
            action_summary=f"管理员强制吊销用户 MCP 令牌 [{old['name']}]",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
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


# -------------------- L3 Out-of-Band Four-Eyes Approvals --------------------

@app.get("/api/approvals")
def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: Dict[str, Any] = Depends(require_perm("approvals:view", "approvals:review_first", "approvals:review_second")),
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
            d["four_eyes_required"] = bool(d.get("four_eyes_required"))
            try:
                p_obj = json.loads(d.pop("payload_json", "{}"))
                if d.get("action_type") == "file_upload" and "content" in p_obj:
                    p_obj = {**p_obj, "content": f"<{len(str(p_obj['content']))} chars, SHA256={p_obj.get('sha256', '')[:16]}...>"}
                d["payload"] = p_obj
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
    operator: Dict[str, Any] = Depends(require_perm("approvals:review_first", "approvals:review_second")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审批单不存在")
        ticket = dict(row)
        if ticket["status"] not in ("pending", "pending_second"):
            raise HTTPException(status_code=400, detail=f"该审批单已处于 [{ticket['status']}] 状态，不可重复审批")
    finally:
        conn.close()

    op_username = operator.get("sub", "admin")
    op_perms = operator.get("permissions") or []
    reviewer = f"{op_username} ({operator.get('role', 'operator')})"
    now = utc_now_iso()
    sess_id = ticket.get("session_id") or ""
    conv_id = ticket.get("conversation_id") or ""
    is_four_eyes = bool(ticket.get("four_eyes_required"))
    cur_stage = "first" if ticket["status"] == "pending" else "second"

    # Enforce granular stage permission
    if cur_stage == "first" and not (has_permission(op_perms, "approvals:review_first") or has_permission(op_perms, "approvals:review_second")):
        raise HTTPException(status_code=403, detail="权限不足：缺少一审初核权限 (approvals:review_first)")
    if cur_stage == "second" and not has_permission(op_perms, "approvals:review_second"):
        raise HTTPException(status_code=403, detail="权限不足：四眼复核终审需要二审权限 (approvals:review_second)")

    # Handle rejection at either stage
    if req.action == "reject":
        conn = get_conn()
        try:
            if cur_stage == "first":
                conn.execute(
                    """
                    UPDATE approvals SET status = 'rejected', first_reviewer = ?, first_review_note = ?, first_reviewed_at = ?,
                        reviewer = ?, review_note = ?, reviewed_at = ?
                    WHERE id = ?
                    """,
                    (reviewer, req.review_note or "一审驳回", now, reviewer, req.review_note or "一审驳回变更请求", now, approval_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE approvals SET status = 'rejected', second_reviewer = ?, second_review_note = ?, second_reviewed_at = ?,
                        reviewer = ?, review_note = ?, reviewed_at = ?
                    WHERE id = ?
                    """,
                    (reviewer, req.review_note or "二审驳回", now, reviewer, req.review_note or "四眼二审驳回变更请求", now, approval_id),
                )
            if ticket.get("action_type") == "file_upload":
                conn.execute("UPDATE file_transfers SET status = 'rejected' WHERE approval_id = ?", (approval_id,))
            conn.commit()
        finally:
            conn.close()

        if sess_id:
            append_session_event(
                session_id=sess_id,
                direction="admin_review",
                event_type="human_approval",
                method_or_tool=f"Approval #{approval_id} ({'一审' if cur_stage == 'first' else '二审'}驳回)",
                risk_level="BLOCKED",
                summary=f"审批人 [{reviewer}] 驳回高危变更工单 #{approval_id}",
                payload_obj={"approval_id": approval_id, "stage": cur_stage, "reviewer": reviewer, "action": "reject", "note": req.review_note},
                is_blocked=True,
            )

        record_audit_log(
            session_id=sess_id,
            conversation_id=conv_id,
            event_category="approval",
            agent_id=ticket["agent_id"],
            agent_name=ticket["agent_name"],
            asset_id=ticket["asset_id"],
            asset_name=ticket["asset_name"],
            protocol=ticket["protocol"],
            tool_name="approval_reject",
            action_summary=f"{'一审' if cur_stage == 'first' else '四眼二审'}驳回工单 #{approval_id} (by {reviewer})",
            risk_level=ticket["risk_level"],
            decision="blocked",
            status_code=403,
            output_excerpt=req.review_note or "Rejected",
        )
        return {"id": approval_id, "status": "rejected", "stage": cur_stage}

    # Prevent requester self-approval when requester_username matches
    req_uname = (ticket.get("requester_username") or "").strip().lower()
    if is_four_eyes and req_uname and req_uname == op_username.lower():
        raise HTTPException(status_code=403, detail="违反职责分离原则：变更发起员工本人不能审批自己的高危工单")

    # Stage 1 Approval under Four-Eyes Mode -> Transition to pending_second (DO NOT EXECUTE YET!)
    if cur_stage == "first" and is_four_eyes:
        note_1 = req.review_note or "一审初核通过，转交第二复核人终审"
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE approvals SET
                    status = 'pending_second',
                    first_reviewer = ?,
                    first_review_note = ?,
                    first_reviewed_at = ?,
                    reviewer = ?,
                    review_note = ?
                WHERE id = ?
                """,
                (reviewer, note_1, now, f"[一审已签:{op_username}] 待二审", note_1, approval_id),
            )
            conn.commit()
        finally:
            conn.close()

        if sess_id:
            append_session_event(
                session_id=sess_id,
                direction="admin_review",
                event_type="human_approval",
                method_or_tool=f"Approval #{approval_id} (四眼一审通过)",
                risk_level="L2",
                summary=f"第一审批人 [{reviewer}] 完成一审初核，等待第二审批人四眼终审",
                payload_obj={"approval_id": approval_id, "stage": "first_approved", "first_reviewer": reviewer, "note": note_1},
            )

        record_audit_log(
            session_id=sess_id,
            conversation_id=conv_id,
            event_category="approval",
            agent_id=ticket["agent_id"],
            agent_name=ticket["agent_name"],
            asset_id=ticket["asset_id"],
            asset_name=ticket["asset_name"],
            protocol=ticket["protocol"],
            tool_name="approval_first_pass",
            action_summary=f"四眼复核【一审通过】工单 #{approval_id} (初审人: {reviewer})，等待异岗二审",
            risk_level="L3",
            decision="pending_approval",
            status_code=202,
            output_excerpt=note_1,
        )
        return {
            "id": approval_id,
            "status": "pending_second",
            "four_eyes_required": True,
            "first_reviewer": reviewer,
            "message": "一审初核已通过！根据四眼复核策略，需由另一名授权复核员完成二审终核后方可执行。",
        }

    # Stage 2 Approval under Four-Eyes Mode -> STRICT SEPARATION OF DUTIES CHECK!
    if cur_stage == "second":
        first_rev_str = ticket.get("first_reviewer") or ""
        first_uname = first_rev_str.split(" ")[0].strip()
        if first_uname.lower() == op_username.lower():
            record_audit_log(
                session_id=sess_id,
                conversation_id=conv_id,
                event_category="approval",
                agent_id=ticket["agent_id"],
                agent_name=f"审批违规:{op_username}",
                asset_id=ticket["asset_id"],
                asset_name=ticket["asset_name"],
                protocol=ticket["protocol"],
                tool_name="approval_sod_violation",
                action_summary=f"拦截同一账号 [{op_username}] 兼任工单 #{approval_id} 一审与二审",
                risk_level="BLOCKED",
                decision="blocked",
                status_code=403,
                output_excerpt="违反四眼复核双人异岗职责分离原则",
            )
            raise HTTPException(
                status_code=403,
                detail=f"违反高危操作【四眼复核】职责分离原则：二审终核人不能与一审初核人 ({first_uname}) 为同一账号！请切换另一名复核员账号完成终审。",
            )

    # Final Approval Reached -> Execute on Target Asset or Upstream Custom MCP via Bastion!
    payload = json.loads(ticket["payload_json"])
    if ticket["action_type"] == "imported_mcp_tool":
        asset = {"id": None, "name": ticket["asset_name"], "protocol": ticket["protocol"]}
        op_u = resolve_directory_user(payload.get("operator_user") or "") if payload.get("operator_user") else None
        ok_mcp, out_mcp, dur_mcp = await asyncio.to_thread(
            call_imported_mcp_tool,
            payload.get("qualified_name", ""),
            payload.get("arguments") or {},
            op_u,
        )
        cleaned_mcp, _ = sanitize_indirect_prompt_injection(out_mcp)
        exec_res = ExecutionResult(ok_mcp, 0 if ok_mcp else 1, cleaned_mcp, "" if ok_mcp else cleaned_mcp, dur_mcp)
    else:
        fetched = get_asset_with_decrypted_creds(ticket["asset_id"])
        if not fetched:
            raise HTTPException(status_code=404, detail="关联的目标资产已被删除，无法执行")
        asset, creds = fetched

        if ticket["action_type"] == "file_upload":
            before_txt = ""
            if (payload.get("encoding") or "utf-8").lower() == "utf-8":
                try:
                    dl_res, _, _ = await asyncio.to_thread(
                        execute_file_transfer,
                        asset,
                        creds,
                        {"direction": "download", "remote_path": payload.get("remote_path", "")},
                    )
                    if dl_res.success and dl_res.output.startswith("[文件:") and "\n" in dl_res.output:
                        before_txt = dl_res.output.split("\n", 1)[1]
                except Exception:
                    before_txt = ""

            exec_res, f_size, f_sha = await asyncio.to_thread(execute_file_transfer, asset, creds, payload)
            if exec_res.success and (payload.get("encoding") or "utf-8").lower() == "utf-8":
                record_config_snapshot(
                    approval_id=approval_id,
                    session_id=sess_id,
                    asset_id=asset["id"],
                    asset_name=asset["name"],
                    target_path=payload.get("remote_path", ""),
                    before_content=before_txt,
                    after_content=payload.get("content", ""),
                )
            conn_ft = get_conn()
            try:
                conn_ft.execute(
                    "UPDATE file_transfers SET status = ?, file_size = ?, sha256_hash = ? WHERE approval_id = ?",
                    ("completed" if exec_res.success else "failed", f_size, f_sha, approval_id),
                )
                conn_ft.commit()
            finally:
                conn_ft.close()
        else:
            connector = get_connector(asset["protocol"])
            exec_res = await asyncio.to_thread(connector.execute, asset, creds, payload)

    sanitized_out = redact_sensitive_output(
        (exec_res.output + ("\n" + exec_res.error if exec_res.error else "")).strip()
    )
    final_status = "executed" if exec_res.success else "failed"
    combined_reviewers = f"{ticket['first_reviewer']} -> {reviewer}" if cur_stage == "second" else reviewer
    final_note = req.review_note or ("四眼终审批准并代执行" if cur_stage == "second" else "批准并由堡垒机代执行")

    conn = get_conn()
    try:
        if cur_stage == "second":
            conn.execute(
                """
                UPDATE approvals SET
                    status = ?, second_reviewer = ?, second_review_note = ?, second_reviewed_at = ?,
                    reviewer = ?, review_note = ?, execution_output = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (final_status, reviewer, final_note, now, combined_reviewers, final_note, sanitized_out, now, approval_id),
            )
        else:
            conn.execute(
                """
                UPDATE approvals SET
                    status = ?, first_reviewer = ?, first_review_note = ?, first_reviewed_at = ?,
                    reviewer = ?, review_note = ?, execution_output = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (final_status, reviewer, final_note, now, combined_reviewers, final_note, sanitized_out, now, approval_id),
            )
        conn.commit()
    finally:
        conn.close()

    safe_payload_preview = {k: v for k, v in payload.items() if k != "content"}
    if sess_id:
        append_session_event(
            session_id=sess_id,
            direction="admin_review",
            event_type="human_approval",
            method_or_tool=f"Approval #{approval_id} -> {asset['name']}",
            risk_level="L3",
            summary=f"审批链 [{combined_reviewers}] 终审放行并代执行工单 #{approval_id} ({final_status}, {exec_res.duration_ms}ms)",
            payload_obj={
                "approval_id": approval_id,
                "four_eyes": cur_stage == "second",
                "reviewers": combined_reviewers,
                "status": final_status,
                "payload": safe_payload_preview,
                "execution_output": sanitized_out[:8000],
            },
            duration_ms=exec_res.duration_ms,
        )

    record_audit_log(
        session_id=sess_id,
        conversation_id=conv_id,
        event_category="approval",
        agent_id=ticket["agent_id"],
        agent_name=ticket["agent_name"],
        asset_id=asset["id"],
        asset_name=asset["name"],
        protocol=asset["protocol"],
        tool_name="approval_execute",
        action_summary=f"{'四眼复核终审' if cur_stage == 'second' else '单人审批'}代执行工单 #{approval_id} ({combined_reviewers}): {json.dumps(safe_payload_preview, ensure_ascii=False)[:160]}",
        request_payload=json.dumps(safe_payload_preview, ensure_ascii=False),
        risk_level="L3",
        decision="approved_exec",
        status_code=exec_res.exit_code,
        output_excerpt=sanitized_out[:2000],
        duration_ms=exec_res.duration_ms,
    )
    return {
        "id": approval_id,
        "status": final_status,
        "four_eyes_completed": cur_stage == "second",
        "reviewers": combined_reviewers,
        "exit_code": exec_res.exit_code,
        "execution_output": sanitized_out,
        "duration_ms": exec_res.duration_ms,
    }


# -------------------- MCP Sessions & Audit Replay --------------------

@app.get("/api/mcp-sessions")
def list_mcp_sessions(
    limit: int = Query(default=500, ge=1, le=2000),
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


# -------------------- MLPS 2.0 Hash-Chain Audit Logs, File Transfers & Conversation Trace --------------------

@app.get("/api/audit-logs")
def list_audit_logs(
    limit: int = Query(default=500, ge=1, le=2000),
    event_category: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    agent_name: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    conversation_id: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_perm("audits:view")),
):
    clauses: List[str] = []
    params: List[Any] = []
    if event_category:
        clauses.append("event_category = ?")
        params.append(event_category.strip())
    if decision:
        clauses.append("decision = ?")
        params.append(decision.strip())
    if agent_name:
        clauses.append("agent_name LIKE ?")
        params.append(f"%{agent_name.strip()}%")
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id.strip())
    if conversation_id:
        clauses.append("conversation_id = ?")
        params.append(conversation_id.strip())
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


@app.get("/api/audit-logs/verify-chain")
def verify_mlps20_audit_chain(_user: Dict[str, Any] = Depends(require_perm("audits:verify", "audits:view"))):
    conn = get_conn()
    try:
        report = verify_audit_hash_chain(conn)
        report["retention_days"] = get_security_policy()["audit_retention_days"]
        return report
    finally:
        conn.close()


@app.get("/api/audit-logs/export/csv")
def export_audit_logs_csv(
    decision: Optional[str] = Query(default=None),
    event_category: Optional[str] = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
    _user: Dict[str, Any] = Depends(require_perm("audits:export", "audits:view")),
):
    clauses: List[str] = []
    params: List[Any] = []
    if decision:
        clauses.append("decision = ?")
        params.append(decision)
    if event_category:
        clauses.append("event_category = ?")
        params.append(event_category)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    conn = get_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()

        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow([
            "ID", "CreatedAt(UTC)", "EventCategory", "ConversationID", "SessionID",
            "AgentOrUser", "ClientIP", "AssetName", "Protocol", "ToolName",
            "RiskLevel", "Decision", "StatusCode", "DurationMs",
            "ActionSummary", "OutputExcerpt", "PrevHash", "EntryHash", "HmacSig",
        ])
        for r in rows:
            writer.writerow([
                r["id"], r["created_at"], r["event_category"], r["conversation_id"], r["session_id"],
                r["agent_name"], r["client_ip"], r["asset_name"], r["protocol"], r["tool_name"],
                r["risk_level"], r["decision"], r["status_code"], r["duration_ms"],
                r["action_summary"], r["output_excerpt"], r["prev_hash"], r["entry_hash"], r["hmac_sig"],
            ])
        csv_bytes = buf.getvalue().encode("utf-8")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="bastion_mlps20_hashchain_audit.csv"'},
        )
    finally:
        conn.close()


@app.get("/api/audit-logs/{log_id}")
def get_audit_log_detail(log_id: int, _user: Dict[str, Any] = Depends(require_perm("audits:view"))):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM audit_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审计记录不存在")
        return dict(row)
    finally:
        conn.close()


@app.get("/api/file-transfers")
def list_file_transfers(
    limit: int = Query(default=100, ge=1, le=500),
    direction: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_perm("audits:view")),
):
    conn = get_conn()
    try:
        if direction:
            rows = conn.execute(
                "SELECT * FROM file_transfers WHERE direction = ? ORDER BY id DESC LIMIT ?",
                (direction.strip().lower(), limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM file_transfers ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/conversations/{conversation_id}/trace")
def get_same_conversation_full_trace(
    conversation_id: str,
    _user: Dict[str, Any] = Depends(require_perm("audits:view")),
):
    """Aggregate all MCP sessions, full prompt/reasoning contexts, file transfers, and hash-chained logs for one conversation."""
    cid = conversation_id.strip()
    conn = get_conn()
    try:
        sessions = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM mcp_sessions WHERE conversation_id = ? ORDER BY started_epoch_ms ASC",
                (cid,),
            ).fetchall()
        ]
        sids = [s["session_id"] for s in sessions]
        events: List[Dict[str, Any]] = []
        if sids:
            placeholders = ",".join("?" for _ in sids)
            for r in conn.execute(
                f"SELECT * FROM mcp_session_events WHERE session_id IN ({placeholders}) ORDER BY id ASC",
                tuple(sids),
            ).fetchall():
                d = dict(r)
                raw_p = d.pop("payload_json", "")
                try:
                    d["payload"] = json.loads(raw_p) if raw_p else None
                except Exception:
                    d["payload"] = raw_p
                events.append(d)

        audits = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs WHERE conversation_id = ? ORDER BY id ASC",
                (cid,),
            ).fetchall()
        ]
        transfers = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM file_transfers WHERE conversation_id = ? ORDER BY id ASC",
                (cid,),
            ).fetchall()
        ]
        return {
            "conversation_id": cid,
            "session_count": len(sessions),
            "sessions": sessions,
            "timeline_events": events,
            "audit_logs": audits,
            "file_transfers": transfers,
        }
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


# -------------------- AI-Native Defense, Kill-Switch, JIT Grants & Config Diff Snapshots --------------------

@app.get("/api/ai-defense/settings")
def get_ai_defense_overview(_user: Dict[str, Any] = Depends(require_viewer)):
    return get_ai_defense_settings(decrypt_secret=False)


@app.put("/api/ai-defense/settings")
def update_ai_defense_overview(
    req: AiDefenseSettingsRequest,
    user: Dict[str, Any] = Depends(require_perm("guardrails:write", "iam:manage")),
):
    updated = save_ai_defense_settings(req.config, req.secrets)
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{user.get('sub', 'admin')}",
        tool_name="ai_defense_settings_update",
        action_summary=f"更新 AI 原生防御与网关配置 (提示词防火墙={updated['config'].get('prompt_firewall_enabled')}, 紧急熔断={updated['config'].get('panic_kill_switch')})",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return updated


@app.post("/api/ai-defense/kill-switch")
def toggle_emergency_kill_switch(
    req: KillSwitchToggleRequest,
    user: Dict[str, Any] = Depends(require_perm("guardrails:write", "iam:manage")),
):
    updated = save_ai_defense_settings({"panic_kill_switch": bool(req.active)})
    state_str = "【激活一键紧急熔断 Lockdown】暂停全部外部智能体通道" if req.active else "【解除一键紧急熔断】恢复外部智能体正常接入"
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{user.get('sub', 'admin')}",
        tool_name="emergency_kill_switch",
        action_summary=f"{state_str}" + (f" | 原因: {req.reason}" if req.reason else ""),
        risk_level="L3" if req.active else "L2",
        decision="allowed",
        status_code=200,
    )
    return {"panic_kill_switch": bool(req.active), "settings": updated}


@app.get("/api/jit-grants")
def api_list_jit_grants(
    active_only: bool = Query(default=False),
    _user: Dict[str, Any] = Depends(require_perm("directory:view", "agents:view")),
):
    return list_jit_grants(active_only=active_only)


@app.post("/api/jit-grants", status_code=201)
def api_create_jit_grant(
    req: JitGrantCreateRequest,
    user: Dict[str, Any] = Depends(require_perm("directory:write", "agents:write", "iam:manage")),
):
    t_no = (req.ticket_no or "").strip() or f"JIT-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    grant = create_jit_grant(
        ticket_no=t_no,
        grantee_type=req.grantee_type,
        grantee_ident=req.grantee_ident,
        asset_ids=req.asset_ids,
        elevated_risk_level=req.elevated_risk_level,
        duration_minutes=req.duration_minutes,
        bypass_change_window=req.bypass_change_window,
        reason=req.reason,
        granted_by=user.get("sub", "admin"),
    )
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{user.get('sub', 'admin')}",
        tool_name="jit_grant_issue",
        action_summary=f"签发 JIT 限时动态提权工单 [{t_no}] -> {req.grantee_type}:{req.grantee_ident} ({req.elevated_risk_level}, 有效期 {req.duration_minutes} 分钟)",
        risk_level="L2",
        decision="allowed",
        status_code=201,
        output_excerpt=req.reason,
    )
    return grant


@app.post("/api/jit-grants/{grant_id}/revoke")
def api_revoke_jit_grant(
    grant_id: int,
    user: Dict[str, Any] = Depends(require_perm("directory:write", "agents:write", "iam:manage")),
):
    ok = revoke_jit_grant(grant_id)
    if not ok:
        raise HTTPException(status_code=404, detail="JIT 授权记录不存在")
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{user.get('sub', 'admin')}",
        tool_name="jit_grant_revoke",
        action_summary=f"提前回收 JIT 限时动态授权 #{grant_id}",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return {"revoked": True, "id": grant_id}


@app.get("/api/config-snapshots")
def api_list_config_snapshots(
    limit: int = Query(default=80, ge=1, le=300),
    _user: Dict[str, Any] = Depends(require_perm("audits:view")),
):
    return list_config_snapshots(limit=limit)


@app.get("/api/lateral-guard/settings")
def api_get_lateral_guard_settings(_user: Dict[str, Any] = Depends(require_viewer)):
    return get_lateral_guard_settings()


@app.put("/api/lateral-guard/settings")
def api_update_lateral_guard_settings(
    req: LateralGuardSettingsRequest,
    user: Dict[str, Any] = Depends(require_perm("guardrails:write", "iam:manage")),
):
    updated = save_lateral_guard_settings(req.enabled, req.config)
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{user.get('sub', 'admin')}",
        tool_name="lateral_guard_update",
        action_summary=f"更新智能体跳板横向移动拦截开关：{'已开启' if updated['enabled'] else '已关闭'}",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return updated


@app.post("/api/lateral-guard/simulate")
def api_simulate_lateral_guard(
    req: LateralSimulateRequest,
    _user: Dict[str, Any] = Depends(require_viewer),
):
    fetched = get_asset_with_decrypted_creds(req.source_asset_id)
    if not fetched:
        raise HTTPException(status_code=404, detail="所选源跳板资产不存在")
    src_asset, _ = fetched

    sim_agent = {"id": 0, "name": "演练模拟智能体", "allowed_zones": ["*"], "allowed_asset_ids": ["*"]}
    if req.agent_id:
        conn = get_conn()
        try:
            arow = conn.execute("SELECT * FROM agents WHERE id = ?", (req.agent_id,)).fetchone()
            if arow:
                sim_agent = serialize_agent(arow)
        finally:
            conn.close()

    dir_user = resolve_directory_user(req.operator_user.strip()) if req.operator_user.strip() else None
    if not dir_user and sim_agent.get("bound_user_id"):
        dir_user = get_directory_user_by_id(int(sim_agent["bound_user_id"]))
    act_type = "sql" if src_asset["protocol"] == "sql" else "command"

    hit = inspect_lateral_movement(
        action_type=act_type,
        protocol=src_asset["protocol"],
        content=req.command,
        current_asset=src_asset,
        agent=sim_agent,
        dir_user=dir_user,
        record_hit=False,
    )
    if hit:
        return {"blocked": True, **hit}
    return {
        "blocked": False,
        "rule_code": "PASS",
        "vector": "未检测到跳板横向移动行为",
        "target": "-",
        "reason": f"通过校验：在源资产 [{src_asset['name']} ({src_asset['host']})] 上未发现跨节点横向跳转或越权探测载荷（或当前已关闭横向移动拦截开关）。",
    }


# -------------------- v1.4.0: Custom MCP Import Hub & Sub-Tool Fine-Grained Governance --------------------

class McpHubServerUpsertRequest(BaseModel):
    slug: str = Field(..., min_length=2, max_length=50)
    name: str = Field(..., min_length=2, max_length=120)
    transport_type: str = Field(default="streamable_http", pattern="^(streamable_http|sse|stdio)$")
    endpoint_url: str = ""
    command: str = ""
    args: List[str] = Field(default_factory=list)
    hosted_script_content: str = ""
    headers: Optional[Dict[str, str]] = None
    env: Optional[Dict[str, str]] = None
    pass_user_header: bool = True
    timeout_sec: int = Field(default=30, ge=3, le=180)
    description: str = ""
    enabled: bool = True
    auto_sync_tools: bool = True


class McpHubImportJsonRequest(BaseModel):
    mcp_json: str = Field(..., min_length=2)
    auto_probe: bool = True


class McpHubManualToolCreateRequest(BaseModel):
    orig_name: str = Field(..., min_length=1, max_length=80)
    description: str = ""
    input_schema: Dict[str, Any] = Field(default_factory=lambda: {"type": "object", "properties": {}})
    risk_level: str = Field(default="L1", pattern="^(L1|L2|L3|BLOCKED)$")
    require_approval: bool = False
    param_rules: List[Dict[str, Any]] = Field(default_factory=list)


class McpHubToolPolicyUpdateRequest(BaseModel):
    description: Optional[str] = None
    risk_level: Optional[str] = Field(default=None, pattern="^(L1|L2|L3|BLOCKED)$")
    require_approval: Optional[bool] = None
    param_rules: Optional[List[Dict[str, Any]]] = None
    enabled: Optional[bool] = None


class McpHubToolTestCallRequest(BaseModel):
    arguments: Dict[str, Any] = Field(default_factory=dict)


@app.get("/api/mcp-hub/servers")
def api_list_mcp_hub_servers(_user: Dict[str, Any] = Depends(require_viewer)):
    return list_imported_mcp_servers(enabled_only=False)


@app.post("/api/mcp-hub/import-json", status_code=201)
async def api_import_mcp_json(
    req: McpHubImportJsonRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    try:
        servers = await asyncio.to_thread(import_mcp_servers_from_json, req.mcp_json, req.auto_probe)
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="mcp_hub_import_json",
            action_summary=f"通过 mcp.json 批量导入自定义 MCP 服务 {len(servers)} 个: {[s['slug'] for s in servers]}",
            risk_level="L2",
            decision="allowed",
            status_code=201,
        )
        return {"imported_count": len(servers), "servers": servers}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析或导入 mcp.json 失败: {exc}")


@app.post("/api/mcp-hub/servers", status_code=201)
async def api_create_mcp_hub_server(
    req: McpHubServerUpsertRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    slug = normalize_mcp_slug(req.slug)
    now = utc_now_iso()
    enc_sec = encrypt_credentials({"headers": req.headers or {}, "env": req.env or {}})
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO imported_mcp_servers (
                slug, name, transport_type, endpoint_url, command, args_json,
                hosted_script_content, encrypted_secrets, pass_user_header,
                timeout_sec, enabled, description, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                slug,
                req.name.strip(),
                req.transport_type,
                req.endpoint_url.strip(),
                req.command.strip(),
                json.dumps(req.args or [], ensure_ascii=False),
                req.hosted_script_content,
                enc_sec,
                1 if req.pass_user_header else 0,
                req.timeout_sec,
                1 if req.enabled else 0,
                req.description.strip(),
                now,
                now,
            ),
        )
        conn.commit()
        sid = int(cur.lastrowid)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"自定义 MCP 标识 [{slug}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()

    sync_err = ""
    if req.auto_sync_tools:
        try:
            await asyncio.to_thread(sync_imported_mcp_server_tools, sid)
        except Exception as exc:
            sync_err = str(exc)

    srv = get_imported_server_by_id(sid)
    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{actor.get('sub', 'admin')}",
        tool_name="mcp_hub_server_create",
        action_summary=f"导入/新建自定义 MCP 服务 [{req.name} ({slug})] (模式={req.transport_type})",
        risk_level="L2",
        decision="allowed",
        status_code=201,
    )
    return {**(srv or {}), "sync_warning": sync_err}


@app.put("/api/mcp-hub/servers/{server_id}")
def api_update_mcp_hub_server(
    server_id: int,
    req: McpHubServerUpsertRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM imported_mcp_servers WHERE id = ?", (server_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="自定义 MCP 服务不存在")
        cur_d = dict(row)
        old_sec = decrypt_credentials(cur_d["encrypted_secrets"]) if cur_d["encrypted_secrets"] else {"headers": {}, "env": {}}
        new_headers = req.headers if req.headers is not None and len(req.headers) > 0 else old_sec.get("headers", {})
        new_env = req.env if req.env is not None and len(req.env) > 0 else old_sec.get("env", {})
        new_enc = encrypt_credentials({"headers": new_headers, "env": new_env})

        conn.execute(
            """
            UPDATE imported_mcp_servers SET
                name = ?, transport_type = ?, endpoint_url = ?, command = ?, args_json = ?,
                hosted_script_content = ?, encrypted_secrets = ?, pass_user_header = ?,
                timeout_sec = ?, enabled = ?, description = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.name.strip(),
                req.transport_type,
                req.endpoint_url.strip(),
                req.command.strip(),
                json.dumps(req.args or [], ensure_ascii=False),
                req.hosted_script_content,
                new_enc,
                1 if req.pass_user_header else 0,
                req.timeout_sec,
                1 if req.enabled else 0,
                req.description.strip(),
                utc_now_iso(),
                server_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{actor.get('sub', 'admin')}",
        tool_name="mcp_hub_server_update",
        action_summary=f"更新自定义 MCP 服务配置 [{req.name}] (#{server_id})",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return get_imported_server_by_id(server_id)


@app.delete("/api/mcp-hub/servers/{server_id}")
def api_delete_mcp_hub_server(
    server_id: int,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT slug, name FROM imported_mcp_servers WHERE id = ?", (server_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="自定义 MCP 服务不存在")
        conn.execute("DELETE FROM imported_mcp_tools WHERE server_id = ?", (server_id,))
        conn.execute("DELETE FROM imported_mcp_servers WHERE id = ?", (server_id,))
        conn.commit()
        s_name = row["name"]
    finally:
        conn.close()

    record_audit_log(
        event_category="iam_rbac",
        agent_id=None,
        agent_name=f"管理员:{actor.get('sub', 'admin')}",
        tool_name="mcp_hub_server_delete",
        action_summary=f"移除自定义 MCP 服务 [{s_name}] (#{server_id})",
        risk_level="L2",
        decision="allowed",
        status_code=200,
    )
    return {"deleted": True, "id": server_id}


@app.post("/api/mcp-hub/servers/{server_id}/sync-tools")
async def api_sync_mcp_hub_tools(
    server_id: int,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    try:
        res = await asyncio.to_thread(sync_imported_mcp_server_tools, server_id)
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="mcp_hub_sync_tools",
            action_summary=f"探测同步自定义 MCP (#{server_id}) 子工具列表，发现 {res['synced_count']} 个工具",
            risk_level="L1",
            decision="allowed",
            status_code=200,
        )
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"探测上游 MCP 工具失败: {exc}")


@app.post("/api/mcp-hub/servers/{server_id}/tools", status_code=201)
def api_manual_add_mcp_hub_tool(
    server_id: int,
    req: McpHubManualToolCreateRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        s_row = conn.execute("SELECT slug, name FROM imported_mcp_servers WHERE id = ?", (server_id,)).fetchone()
        if not s_row:
            raise HTTPException(status_code=404, detail="自定义 MCP 服务不存在")
        q_name = make_qualified_tool_name(s_row["slug"], req.orig_name)
        now = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO imported_mcp_tools (
                server_id, server_slug, orig_name, qualified_name, description,
                input_schema_json, risk_level, require_approval, param_rules_json,
                enabled, call_count, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
            """,
            (
                server_id,
                s_row["slug"],
                req.orig_name.strip(),
                q_name,
                req.description.strip(),
                json.dumps(req.input_schema or {"type": "object", "properties": {}}, ensure_ascii=False),
                req.risk_level,
                1 if req.require_approval else 0,
                json.dumps(req.param_rules or [], ensure_ascii=False),
                now,
            ),
        )
        conn.commit()
        t_row = conn.execute("SELECT * FROM imported_mcp_tools WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_imported_tool(t_row)
    except HTTPException:
        raise
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"该 MCP 服务下已存在同名子工具 [{req.orig_name}]")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/mcp-hub/tools/{tool_id}")
def api_update_mcp_hub_tool_policy(
    tool_id: int,
    req: McpHubToolPolicyUpdateRequest,
    actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM imported_mcp_tools WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="子工具不存在")
        cur = dict(row)
        new_desc = req.description.strip() if req.description is not None else cur["description"]
        new_risk = req.risk_level if req.risk_level is not None else cur["risk_level"]
        new_appr = (1 if req.require_approval else 0) if req.require_approval is not None else cur["require_approval"]
        new_rules = json.dumps(req.param_rules, ensure_ascii=False) if req.param_rules is not None else cur["param_rules_json"]
        new_en = (1 if req.enabled else 0) if req.enabled is not None else cur["enabled"]

        conn.execute(
            """
            UPDATE imported_mcp_tools SET
                description = ?, risk_level = ?, require_approval = ?,
                param_rules_json = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_desc, new_risk, new_appr, new_rules, new_en, utc_now_iso(), tool_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM imported_mcp_tools WHERE id = ?", (tool_id,)).fetchone()
        record_audit_log(
            event_category="iam_rbac",
            agent_id=None,
            agent_name=f"管理员:{actor.get('sub', 'admin')}",
            tool_name="mcp_hub_tool_policy",
            action_summary=f"更新自定义 MCP 子工具 [{cur['qualified_name']}] 策略 (等级={new_risk}, 审批={bool(new_appr)}, 启用={bool(new_en)})",
            risk_level="L2",
            decision="allowed",
            status_code=200,
        )
        return serialize_imported_tool(updated)
    finally:
        conn.close()


@app.delete("/api/mcp-hub/tools/{tool_id}")
def api_delete_mcp_hub_tool(
    tool_id: int,
    _actor: Dict[str, Any] = Depends(require_perm("assets:write", "iam:manage")),
):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM imported_mcp_tools WHERE id = ?", (tool_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="子工具不存在")
        return {"deleted": True, "id": tool_id}
    finally:
        conn.close()


@app.post("/api/mcp-hub/tools/{tool_id}/test")
async def api_test_mcp_hub_tool(
    tool_id: int,
    req: McpHubToolTestCallRequest,
    _actor: Dict[str, Any] = Depends(require_operator),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM imported_mcp_tools WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="子工具不存在")
        t_cfg = serialize_imported_tool(row)
    finally:
        conn.close()

    param_hit = validate_imported_tool_params(t_cfg, req.arguments)
    if param_hit:
        return {"success": False, "blocked_by_param_guard": True, "rule_code": param_hit[0], "output": param_hit[1], "duration_ms": 0}

    ok, out, ms = await asyncio.to_thread(call_imported_mcp_tool, t_cfg["qualified_name"], req.arguments, None)
    return {"success": ok, "blocked_by_param_guard": False, "output": redact_sensitive_output(out), "duration_ms": ms}


@app.get("/api/system/about")
def get_system_about(_user: Dict[str, Any] = Depends(require_viewer)):
    pol = get_security_policy()
    ai_cfg = get_ai_defense_settings(decrypt_secret=False)["config"]
    return {
        "name": APP_NAME,
        "version": APP_VERSION,
        "tag": APP_TAG,
        "description": APP_DESCRIPTION,
        "compliance": "GB/T 22239-2019 网络安全等级保护 2.0（SHA-256 哈希链 + HMAC + SQLite WORM 不可篡改审计）",
        "protocols": [
            {"code": "ssh", "label": "SSH / SFTP (Linux & 网络安全设备 CLI)"},
            {"code": "winrm", "label": "WinRM (Windows Server PowerShell / CMD)"},
            {"code": "sql", "label": "SQL 直连 (MySQL / PostgreSQL / SQL Server / Oracle)"},
            {"code": "api", "label": "REST API 网关代填 (云平台 / 虚拟化 / 安全系统)"},
            {"code": "telnet", "label": "Telnet 状态机 (传统交换路由终端)"},
        ],
        "endpoints": {
            "mcp_streamable_http": "/mcp",
            "mcp_sse": "/mcp/sse",
            "llm_transparent_proxy": "/llm/v1/chat/completions",
            "health_probe": "/api/health",
        },
        "security_summary": {
            "four_eyes_enabled": pol["four_eyes_enabled"],
            "audit_retention_days": pol["audit_retention_days"],
            "prompt_firewall_enabled": bool(ai_cfg.get("prompt_firewall_enabled", True)),
            "indirect_output_sanitizer": bool(ai_cfg.get("sanitize_indirect_output", True)),
        },
        "release_notes": RELEASE_NOTES,
    }


# -------------------- Static Web Console --------------------

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def serve_console():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))
