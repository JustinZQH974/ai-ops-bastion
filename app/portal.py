"""
Employee Self-Service Portal (`v1.3.0`).

Allows ordinary enterprise users (`directory_users` synced from AD / Feishu or created manually) to:
1. Log into their personal portal via AD domain password, Feishu Bot 6-digit OTP, or Portal password;
2. Inspect their authorized infrastructure/database assets, MCP tools, and Ops Skills (SOPs);
3. Self-issue, rotate, toggle, and revoke personal MCP tokens strictly bounded by their own
   granted permissions (zero privilege escalation).
"""

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.auth import create_portal_user_jwt, require_portal_user
from app.config import APP_TAG, get_jwt_secret
from app.database import (
    generate_agent_token,
    get_conn,
    hash_agent_token,
    record_audit_log,
    serialize_agent,
    serialize_asset,
    utc_now_iso,
)
from app.iam import (
    get_provider_settings,
    hash_user_password,
    resolve_directory_user,
    serialize_directory_user,
    user_can_access_asset,
    user_can_use_mcp_tool,
    verify_ad_employee_credentials,
    verify_user_password,
)
from app.jit_service import find_active_jit_grant, list_jit_grants
from app.mcp_gateway import MCP_TOOLS_SCHEMA
from app.mfa import send_feishu_mfa_notification
from app.policy import RISK_LEVEL_ORDER

portal_router = APIRouter(prefix="/api/portal", tags=["Employee Self-Service Portal"])

MAX_PERSONAL_TOKENS_PER_USER = 10


# -------------------- Request Schemas --------------------

class PortalSendFeishuCodeRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=120)


class PortalLoginRequest(BaseModel):
    login_mode: str = Field(default="auto", pattern="^(auto|password|ad|feishu_otp)$")
    username: str = Field(..., min_length=1, max_length=120)
    password: str = ""
    otp_code: str = ""


class PortalPasswordChangeRequest(BaseModel):
    old_password: str = ""
    new_password: str = Field(..., min_length=6, max_length=128)


class PersonalTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    max_risk_level: str = Field(default="L1", pattern="^(L1|L2|L3)$")
    allowed_asset_ids: List[Any] = Field(default_factory=lambda: ["*"])
    description: str = Field(default="", max_length=200)


class PersonalTokenUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    max_risk_level: Optional[str] = Field(default=None, pattern="^(L1|L2|L3)$")
    description: Optional[str] = Field(default=None, max_length=200)
    enabled: Optional[bool] = None


def _hash_portal_otp(dir_user_id: int, code: str) -> str:
    msg = f"portal_otp:{dir_user_id}:{code.strip()}".encode("utf-8")
    return hmac.new(get_jwt_secret().encode("utf-8"), msg, hashlib.sha256).hexdigest()


# -------------------- 1. Ordinary User Portal Authentication --------------------

@portal_router.post("/auth/feishu-send-code")
async def portal_send_feishu_login_code(req: PortalSendFeishuCodeRequest, request: Request):
    ident = req.identifier.strip()
    client_ip = request.client.host if request.client else ""
    dir_user = resolve_directory_user(ident)
    if not dir_user:
        raise HTTPException(status_code=404, detail="未在企业授权人员目录中找到该账号或邮箱，请联系管理员同步或开通")

    recipient = (dir_user.get("feishu_open_id") or dir_user.get("email") or "").strip()
    otp_code = f"{secrets.randbelow(900000) + 100000:06d}"
    code_h = _hash_portal_otp(dir_user["id"], otp_code)
    exp_ts = int(time.time()) + 300

    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO portal_login_codes (dir_user_id, code_hash, attempts, expires_epoch, used, created_at)
            VALUES (?, ?, 0, ?, 0, ?)
            """,
            (dir_user["id"], code_h, exp_ts, utc_now_iso()),
        )
        conn.commit()
    finally:
        conn.close()

    ok, msg = await asyncio.to_thread(
        send_feishu_mfa_notification,
        otp_code=otp_code,
        challenge_id=f"portal_login_{dir_user['id']}",
        agent_name=f"员工自助门户登录 ({dir_user['display_name']})",
        tool_name="portal_user_login",
        action_summary="普通用户登录 AI 运维堡垒机个人自助工作台身份验证",
        recipient_override=recipient,
    )
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"员工门户:{dir_user['username']}",
        tool_name="portal_feishu_otp_send",
        action_summary=f"发送员工门户飞书动态登录验证码 ({'成功' if ok else '失败: ' + msg})",
        risk_level="L1" if ok else "L2",
        decision="allowed" if ok else "blocked",
        status_code=200 if ok else 502,
        client_ip=client_ip,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=f"飞书动态码发送失败：{msg}")
    return {
        "sent": True,
        "username": dir_user["username"],
        "expires_in_seconds": 300,
        "message": f"6 位登录验证码已通过飞书机器人推送给 [{dir_user['display_name']}]，5 分钟内有效",
    }


@portal_router.post("/auth/login")
async def portal_user_login(req: PortalLoginRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")
    ident = req.username.strip()
    mode = req.login_mode.strip().lower()

    authenticated_user: Optional[Dict[str, Any]] = None
    fail_reason = "员工账号或登录凭据验证未通过"

    if mode == "feishu_otp":
        code_in = (req.otp_code or "").strip()
        if not code_in:
            raise HTTPException(status_code=400, detail="请输入飞书收到的 6 位数字验证码")
        target = resolve_directory_user(ident)
        if not target:
            fail_reason = f"未找到已启用的授权员工 [{ident}]"
        else:
            now_ts = int(time.time())
            conn = get_conn()
            try:
                c_row = conn.execute(
                    """
                    SELECT * FROM portal_login_codes
                    WHERE dir_user_id = ? AND used = 0 AND expires_epoch > ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (target["id"], now_ts),
                ).fetchone()
                if not c_row:
                    fail_reason = "验证码不存在或已过期，请重新点击发送飞书验证码"
                elif c_row["attempts"] >= 5:
                    fail_reason = "验证码连续输错次数过多已失效，请重新获取"
                else:
                    expected_h = _hash_portal_otp(target["id"], code_in)
                    if hmac.compare_digest(expected_h, c_row["code_hash"]):
                        conn.execute("UPDATE portal_login_codes SET used = 1 WHERE id = ?", (c_row["id"],))
                        conn.commit()
                        authenticated_user = target
                    else:
                        conn.execute("UPDATE portal_login_codes SET attempts = attempts + 1 WHERE id = ?", (c_row["id"],))
                        conn.commit()
                        fail_reason = "6 位飞书动态验证码不正确"
            finally:
                conn.close()

    elif mode == "ad":
        if not req.password:
            raise HTTPException(status_code=400, detail="请输入 AD 域密码")
        u_ad, ad_err = await asyncio.to_thread(verify_ad_employee_credentials, ident, req.password)
        if u_ad:
            authenticated_user = u_ad
        else:
            fail_reason = ad_err

    else:
        # "auto" or "password": check portal_password_hash first; if AD user or AD enabled, also support live AD bind
        if not req.password:
            raise HTTPException(status_code=400, detail="请输入登录密码")
        short = ident.split("\\")[-1].strip()
        conn = get_conn()
        try:
            row = conn.execute(
                """
                SELECT * FROM directory_users
                WHERE enabled = 1 AND (
                    LOWER(username) = LOWER(?) OR LOWER(username) = LOWER(?) OR
                    (email != '' AND LOWER(email) = LOWER(?))
                )
                ORDER BY id ASC LIMIT 1
                """,
                (ident, short, ident),
            ).fetchone()
        finally:
            conn.close()

        if row and row["portal_password_hash"] and verify_user_password(req.password, row["portal_password_hash"]):
            c2 = get_conn()
            try:
                c2.execute("UPDATE directory_users SET last_active_at = ? WHERE id = ?", (utc_now_iso(), row["id"]))
                c2.commit()
                refreshed = c2.execute("SELECT * FROM directory_users WHERE id = ?", (row["id"],)).fetchone()
                authenticated_user = serialize_directory_user(refreshed)
            finally:
                c2.close()
        else:
            ad_cfg = get_provider_settings("ad", decrypt_secret=False)
            if ad_cfg.get("enabled") and (not row or row["identity_source"] == "ad" or mode == "auto"):
                u_ad, ad_err = await asyncio.to_thread(verify_ad_employee_credentials, ident, req.password)
                if u_ad:
                    authenticated_user = u_ad
                else:
                    fail_reason = ad_err if (row and row["identity_source"] == "ad") else "员工账号或门户密码错误"
            elif row and not row["portal_password_hash"]:
                fail_reason = "该员工账号尚未设置个人门户密码，请使用飞书动态码/AD域密码登录，或联系管理员为您设置初始门户密码"
            else:
                fail_reason = "员工账号不存在、已停用或密码错误"

    if not authenticated_user:
        record_audit_log(
            event_category="login",
            agent_id=None,
            agent_name=f"员工门户登录失败 ({mode}:{ident[:32]})",
            tool_name="portal_login",
            action_summary=f"普通用户门户登录失败: {fail_reason}",
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=401,
            output_excerpt=fail_reason,
            client_ip=client_ip,
            user_agent=ua,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=fail_reason)

    tok = create_portal_user_jwt(authenticated_user)
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"员工:{authenticated_user['username']} ({authenticated_user['identity_source'].upper()})",
        tool_name="portal_login",
        action_summary=f"普通用户登录个人自助门户成功 (方式: {mode}, 部门: {authenticated_user.get('dept_full_path') or authenticated_user.get('department') or '-'})",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=client_ip,
        user_agent=ua,
    )
    return {
        "access_token": tok,
        "token_type": "bearer",
        "session_type": "portal",
        "user": authenticated_user,
        "version": APP_TAG,
    }


@portal_router.post("/auth/logout")
def portal_user_logout(request: Request, me: Dict[str, Any] = Depends(require_portal_user)):
    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"员工:{me['username']} ({me['identity_source'].upper()})",
        tool_name="portal_logout",
        action_summary="普通用户退出个人自助门户会话",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
        user_agent=request.headers.get("User-Agent", ""),
    )
    return {"logged_out": True}


@portal_router.get("/me")
def portal_get_me(me: Dict[str, Any] = Depends(require_portal_user)):
    return me


@portal_router.post("/change-password")
def portal_change_own_password(req: PortalPasswordChangeRequest, me: Dict[str, Any] = Depends(require_portal_user)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT portal_password_hash FROM directory_users WHERE id = ?", (me["id"],)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="员工账号不存在")
        cur_hash = row["portal_password_hash"] or ""
        if cur_hash and not verify_user_password(req.old_password, cur_hash):
            raise HTTPException(status_code=400, detail="当前原门户密码验证不正确")
        conn.execute(
            "UPDATE directory_users SET portal_password_hash = ?, updated_at = ? WHERE id = ?",
            (hash_user_password(req.new_password), utc_now_iso(), me["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"员工:{me['username']}",
        tool_name="portal_password_change",
        action_summary="员工在自助门户更新个人登录密码",
        risk_level="L1",
        decision="allowed",
        status_code=200,
    )
    return {"updated": True}


# -------------------- 2. My Authorized Assets, MCP Tools & Ops Skills --------------------

@portal_router.get("/my-grants")
def portal_get_my_grants(me: Dict[str, Any] = Depends(require_portal_user)):
    conn = get_conn()
    try:
        asset_rows = conn.execute("SELECT * FROM assets WHERE enabled = 1 ORDER BY id ASC").fetchall()
        skill_rows = conn.execute("SELECT * FROM skills WHERE enabled = 1 ORDER BY id ASC").fetchall()
        personal_tokens_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM agents WHERE bound_user_id = ?", (me["id"],)
        ).fetchone()["c"]
    finally:
        conn.close()

    # 1. Authorized Assets (permanent user grants + active JIT grants; never expose honeypots or raw credentials!)
    my_assets: List[Dict[str, Any]] = []
    for r in asset_rows:
        a = serialize_asset(r, include_cred_meta=False)
        if a.get("is_honeypot"):
            continue
        perm_ok = user_can_access_asset(me, a)
        jit_grant = find_active_jit_grant(agent_id=0, dir_username=me["username"], asset_id=a["id"])
        if not perm_ok and not jit_grant:
            continue
        ext = a.get("extra_config") or {}
        item: Dict[str, Any] = {
            "id": a["id"],
            "name": a["name"],
            "category": a["category"],
            "protocol": a["protocol"],
            "db_engine": ext.get("db_engine", "") if a["protocol"] == "sql" else "",
            "host": a["host"],
            "port": a["port"],
            "zone": a["zone"],
            "description": a["description"],
            "grant_type": "permanent" if perm_ok else "jit_temporary",
            "jit_ticket": jit_grant["ticket_no"] if jit_grant else None,
            "jit_expires_at": jit_grant["expires_at"] if jit_grant else None,
        }
        my_assets.append(item)

    # 2. Authorized MCP Tools
    internal_helper_tools = {"bastion_authenticate_user", "bastion_verify_mfa"}
    my_tools: List[Dict[str, Any]] = []
    for t in MCP_TOOLS_SCHEMA:
        if t["name"] in internal_helper_tools:
            continue
        if user_can_use_mcp_tool(me, t["name"]):
            props = list(((t.get("inputSchema") or {}).get("properties") or {}).keys())
            my_tools.append(
                {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": props,
                }
            )

    # 3. Authorized Skills (SOPs)
    allowed_cats = me.get("allowed_skill_categories") or ["*"]
    my_skills: List[Dict[str, Any]] = []
    for sr in skill_rows:
        sd = dict(sr)
        if "*" not in allowed_cats and sd["category"] not in allowed_cats:
            continue
        my_skills.append(
            {
                "id": sd["id"],
                "slug": sd["slug"],
                "title": sd["title"],
                "category": sd["category"],
                "description": sd["description"],
                "updated_at": sd["updated_at"],
            }
        )

    # 4. Active JIT Grants for this user
    my_jits = [
        g
        for g in list_jit_grants(active_only=True)
        if g["grantee_type"] == "user" and g["grantee_ident"].lower() == me["username"].lower()
    ]

    return {
        "user": me,
        "summary": {
            "assets_count": len(my_assets),
            "mcp_tools_count": len(my_tools),
            "skills_count": len(my_skills),
            "personal_tokens_count": personal_tokens_cnt,
            "max_personal_tokens": MAX_PERSONAL_TOKENS_PER_USER,
            "active_jit_count": len(my_jits),
        },
        "authorized_assets": my_assets,
        "authorized_mcp_tools": my_tools,
        "authorized_skills": my_skills,
        "active_jit_grants": my_jits,
    }


@portal_router.get("/skills/{slug}")
def portal_get_skill_detail(slug: str, me: Dict[str, Any] = Depends(require_portal_user)):
    allowed_cats = me.get("allowed_skill_categories") or ["*"]
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM skills WHERE slug = ? AND enabled = 1", (slug.strip(),)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="运维 Skill 不存在")
        d = dict(row)
        if "*" not in allowed_cats and d["category"] not in allowed_cats:
            raise HTTPException(status_code=403, detail="您未被授权访问该类别的运维 Skill")
        return d
    finally:
        conn.close()


# -------------------- 3. Self-Service Personal MCP Token Issuance & Management --------------------

def _validate_personal_token_scope(
    me: Dict[str, Any],
    requested_risk: str,
    requested_asset_ids: Optional[List[Any]] = None,
) -> List[Any]:
    user_max_ord = RISK_LEVEL_ORDER.get(me["max_risk_level"].upper(), 1)
    req_ord = RISK_LEVEL_ORDER.get(requested_risk.upper(), 1)
    if req_ord > user_max_ord:
        raise HTTPException(
            status_code=400,
            detail=f"权限收敛保护：个人 Token 最高风险等级 ({requested_risk}) 不能超过管理员赋予您本人的最高等级 ({me['max_risk_level']})",
        )

    if not requested_asset_ids or "*" in [str(x) for x in requested_asset_ids]:
        # Wildcard on the token still strictly intersects with `me` (bound_user_id) at MCP gateway runtime!
        return ["*"]

    # Verify every explicitly selected asset ID is authorized for this employee
    conn = get_conn()
    try:
        clean_ids: List[int] = []
        for raw_id in requested_asset_ids:
            aid = int(raw_id)
            arow = conn.execute("SELECT * FROM assets WHERE id = ? AND enabled = 1", (aid,)).fetchone()
            if not arow:
                raise HTTPException(status_code=400, detail=f"所选资产 #{aid} 不存在或未启用")
            a_dict = serialize_asset(arow, include_cred_meta=False)
            has_jit = find_active_jit_grant(agent_id=0, dir_username=me["username"], asset_id=aid) is not None
            if not user_can_access_asset(me, a_dict) and not has_jit:
                raise HTTPException(status_code=403, detail=f"越权拒绝：您本人未被授权访问资产 [{a_dict['name']}]，无法将其绑定到个人 Token")
            clean_ids.append(aid)
        return clean_ids
    finally:
        conn.close()


@portal_router.get("/tokens")
def portal_list_my_tokens(me: Dict[str, Any] = Depends(require_portal_user)):
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM agents WHERE bound_user_id = ? ORDER BY id DESC",
            (me["id"],),
        ).fetchall()
        return [serialize_agent(r) for r in rows]
    finally:
        conn.close()


@portal_router.post("/tokens", status_code=201)
def portal_create_personal_token(
    req: PersonalTokenCreateRequest,
    request: Request,
    me: Dict[str, Any] = Depends(require_portal_user),
):
    validated_assets = _validate_personal_token_scope(me, req.max_risk_level, req.allowed_asset_ids)

    raw_name = req.name.strip()
    qualified_name = raw_name if raw_name.startswith(f"[{me['username']}]") else f"[{me['username']}] {raw_name}"
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."
    now = utc_now_iso()

    conn = get_conn()
    try:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM agents WHERE bound_user_id = ?", (me["id"],)).fetchone()["c"]
        if cnt >= MAX_PERSONAL_TOKENS_PER_USER:
            raise HTTPException(
                status_code=400,
                detail=f"您当前已签发 {cnt} 个个人 Token（上限 {MAX_PERSONAL_TOKENS_PER_USER} 个），请先吊销不再使用的旧 Token",
            )

        cur = conn.execute(
            """
            INSERT INTO agents (
                name, token_hash, token_prefix, max_risk_level, require_l3_approval,
                mfa_policy, mfa_recipient, bound_user_id, require_user_match,
                allowed_zones, allowed_asset_ids, allowed_skill_categories,
                rate_limit_per_min, enabled, description, created_at
            ) VALUES (?, ?, ?, ?, 1, 'inherit', '', ?, 1, '["*"]', ?, ?, 30, 1, ?, ?)
            """,
            (
                qualified_name,
                th,
                prefix,
                req.max_risk_level.upper(),
                me["id"],
                json.dumps(validated_assets, ensure_ascii=False),
                json.dumps(me.get("allowed_skill_categories") or ["*"], ensure_ascii=False),
                (req.description.strip() or f"员工 {me['display_name']} 个人自助签发对接凭证"),
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (cur.lastrowid,)).fetchone()
        data = serialize_agent(row)
        data["plain_token"] = raw_token
    except HTTPException:
        raise
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"您已存在同名的个人 Token [{qualified_name}]，请换一个名称")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()

    record_audit_log(
        event_category="iam_rbac",
        agent_id=data["id"],
        agent_name=f"员工:{me['username']} ({me['display_name']})",
        tool_name="portal_token_create",
        action_summary=f"普通用户自助签发个人专属 MCP Token [{qualified_name}] (上限={req.max_risk_level}, 前缀={prefix})",
        risk_level="L1",
        decision="allowed",
        status_code=201,
        client_ip=request.client.host if request.client else "",
    )
    return data


@portal_router.post("/tokens/{token_id}/rotate")
def portal_rotate_personal_token(
    token_id: int,
    request: Request,
    me: Dict[str, Any] = Depends(require_portal_user),
):
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."

    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM agents WHERE id = ? AND bound_user_id = ?",
            (token_id, me["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="未找到属于您本人的该个人 Token")
        conn.execute(
            "UPDATE agents SET token_hash = ?, token_prefix = ? WHERE id = ? AND bound_user_id = ?",
            (th, prefix, token_id, me["id"]),
        )
        conn.commit()
        ag_name = row["name"]
    finally:
        conn.close()

    record_audit_log(
        event_category="iam_rbac",
        agent_id=token_id,
        agent_name=f"员工:{me['username']}",
        tool_name="portal_token_rotate",
        action_summary=f"普通用户轮换个人 MCP Token [{ag_name}] 密钥 (新前缀={prefix})",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
    )
    return {"id": token_id, "name": ag_name, "token_prefix": prefix, "plain_token": raw_token}


@portal_router.put("/tokens/{token_id}")
def portal_update_personal_token(
    token_id: int,
    req: PersonalTokenUpdateRequest,
    me: Dict[str, Any] = Depends(require_portal_user),
):
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM agents WHERE id = ? AND bound_user_id = ?",
            (token_id, me["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="未找到属于您本人的该个人 Token")
        cur = dict(row)

        new_risk = req.max_risk_level.upper() if req.max_risk_level is not None else cur["max_risk_level"]
        _validate_personal_token_scope(me, new_risk)

        new_name = cur["name"]
        if req.name is not None:
            rn = req.name.strip()
            new_name = rn if rn.startswith(f"[{me['username']}]") else f"[{me['username']}] {rn}"

        new_desc = req.description.strip() if req.description is not None else cur["description"]
        new_en = (1 if req.enabled else 0) if req.enabled is not None else cur["enabled"]

        conn.execute(
            "UPDATE agents SET name = ?, max_risk_level = ?, description = ?, enabled = ? WHERE id = ? AND bound_user_id = ?",
            (new_name, new_risk, new_desc, new_en, token_id, me["id"]),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM agents WHERE id = ?", (token_id,)).fetchone()
        return serialize_agent(updated)
    finally:
        conn.close()


@portal_router.delete("/tokens/{token_id}")
def portal_delete_personal_token(
    token_id: int,
    request: Request,
    me: Dict[str, Any] = Depends(require_portal_user),
):
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT name FROM agents WHERE id = ? AND bound_user_id = ?",
            (token_id, me["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="未找到属于您本人的该个人 Token")
        conn.execute("DELETE FROM agents WHERE id = ? AND bound_user_id = ?", (token_id, me["id"]))
        conn.commit()
        ag_name = row["name"]
    finally:
        conn.close()

    record_audit_log(
        event_category="iam_rbac",
        agent_id=token_id,
        agent_name=f"员工:{me['username']}",
        tool_name="portal_token_revoke",
        action_summary=f"普通用户自助吊销删除个人 MCP Token [{ag_name}]",
        risk_level="L1",
        decision="allowed",
        status_code=200,
        client_ip=request.client.host if request.client else "",
    )
    return {"deleted": True, "id": token_id}


@portal_router.get("/my-logs")
def portal_list_my_audit_logs(me: Dict[str, Any] = Depends(require_portal_user)):
    conn = get_conn()
    try:
        token_ids = [
            r["id"]
            for r in conn.execute("SELECT id FROM agents WHERE bound_user_id = ?", (me["id"],)).fetchall()
        ]
        user_tag = f"%[用户:{me['username']}]%"
        portal_tag = f"员工:{me['username']}%"
        if token_ids:
            placeholders = ",".join("?" for _ in token_ids)
            rows = conn.execute(
                f"""
                SELECT id, created_at, event_category, agent_name, asset_name, protocol,
                       tool_name, action_summary, risk_level, decision, duration_ms
                FROM audit_logs
                WHERE agent_id IN ({placeholders}) OR agent_name LIKE ? OR agent_name LIKE ?
                ORDER BY id DESC LIMIT 60
                """,
                (*token_ids, user_tag, portal_tag),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, created_at, event_category, agent_name, asset_name, protocol,
                       tool_name, action_summary, risk_level, decision, duration_ms
                FROM audit_logs
                WHERE agent_name LIKE ? OR agent_name LIKE ?
                ORDER BY id DESC LIMIT 60
                """,
                (user_tag, portal_tag),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
