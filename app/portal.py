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
    compute_effective_user_grants,
    resolve_directory_user,
    resolve_directory_user_with_reason,
    user_can_access_asset,
    user_can_use_mcp_tool,
    verify_ad_employee_credentials,
)
from app.jit_service import find_active_jit_grant, list_jit_grants
from app.mcp_gateway import MCP_TOOLS_SCHEMA
from app.mcp_hub import list_active_imported_tools_for_gateway
from app.mfa import send_feishu_mfa_notification
from app.policy import RISK_LEVEL_ORDER

portal_router = APIRouter(prefix="/api/portal", tags=["Employee Self-Service Portal"])

MAX_PERSONAL_TOKENS_PER_USER = 10


# -------------------- Request Schemas --------------------

class PortalSendFeishuCodeRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=120)


class PortalLoginRequest(BaseModel):
    login_mode: str = Field(default="ad", pattern="^(ad|auto|feishu_otp)$")
    username: str = Field(..., min_length=1, max_length=120)
    password: str = ""
    otp_code: str = ""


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
    dir_user, dir_err = resolve_directory_user_with_reason(ident)
    if not dir_user:
        code_status = 400 if "同名" in dir_err else 404
        raise HTTPException(status_code=code_status, detail=dir_err)

    otp_code = f"{secrets.randbelow(900000) + 100000:06d}"
    code_h = _hash_portal_otp(dir_user["id"], otp_code)
    exp_ts = int(time.time()) + 300

    ok, msg = await asyncio.to_thread(
        send_feishu_mfa_notification,
        otp_code=otp_code,
        challenge_id=f"portal_login_{dir_user['id']}",
        agent_name=f"员工自助门户登录 ({dir_user['display_name']} / {dir_user['username']})",
        tool_name="portal_user_login",
        action_summary="普通员工登录 AI 运维堡垒机个人自助工作台身份验证",
        person_ctx={
            "dir_user_id": dir_user["id"],
            "display_name": dir_user.get("display_name") or "",
            "username": dir_user.get("username") or "",
            "email": dir_user.get("email") or "",
            "department": dir_user.get("department") or "",
            "dept_full_path": dir_user.get("dept_full_path") or "",
            "feishu_open_id": dir_user.get("feishu_open_id") or "",
        },
        scene_title="🛡️ AI Ops Bastion — 员工自助门户登录动态验证",
    )
    if ok:
        conn = get_conn()
        try:
            conn.execute("UPDATE portal_login_codes SET used = 1 WHERE dir_user_id = ? AND used = 0", (dir_user["id"],))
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

    record_audit_log(
        event_category="login",
        agent_id=None,
        agent_name=f"员工门户:{dir_user['username']}",
        tool_name="portal_feishu_otp_send",
        action_summary=f"发送员工门户飞书动态登录验证码 ({'成功: ' + msg if ok else '失败: ' + msg})",
        risk_level="L1" if ok else "L2",
        decision="allowed" if ok else "blocked",
        status_code=200 if ok else 502,
        client_ip=client_ip,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=f"飞书动态令牌发送失败：{msg}")
    return {
        "sent": True,
        "username": dir_user["username"],
        "display_name": dir_user["display_name"],
        "expires_in_seconds": 300,
        "message": f"{msg}（5 分钟内有效）",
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
        target, dir_err = resolve_directory_user_with_reason(ident)
        if not target:
            fail_reason = dir_err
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

    else:
        # AD domain credential verification (single source of truth for employee passwords)
        if not req.password:
            raise HTTPException(status_code=400, detail="请输入您的 AD 域密码")
        u_ad, ad_err = await asyncio.to_thread(verify_ad_employee_credentials, ident, req.password)
        if u_ad:
            authenticated_user = u_ad
        else:
            fail_reason = ad_err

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

    eff_grants = compute_effective_user_grants(me)
    direct_ids = set(eff_grants["direct_asset_ids"])
    direct_zones = set(eff_grants["direct_zones"])

    # 1. Authorized Assets (direct + department-inherited + active JIT grants; never expose honeypots or raw credentials!)
    my_assets: List[Dict[str, Any]] = []
    for r in asset_rows:
        a = serialize_asset(r, include_cred_meta=False)
        if a.get("is_honeypot"):
            continue
        perm_ok = user_can_access_asset(me, a)
        jit_grant = find_active_jit_grant(agent_id=0, dir_username=me["username"], asset_id=a["id"])
        if not perm_ok and not jit_grant:
            continue
        is_direct = ("*" in direct_ids) or ("*" in direct_zones) or (str(a["id"]) in direct_ids) or (a.get("zone") in direct_zones)
        if perm_ok:
            g_type = "permanent" if is_direct else "department_inherited"
        else:
            g_type = "jit_temporary"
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
            "grant_type": g_type,
            "inherited_depts": eff_grants["inherited_depts"] if g_type == "department_inherited" else [],
            "jit_ticket": jit_grant["ticket_no"] if jit_grant else None,
            "jit_expires_at": jit_grant["expires_at"] if jit_grant else None,
        }
        my_assets.append(item)

    # 2. Authorized MCP Tools (built-in Bastion tools + imported custom MCP sub-tools!)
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
                    "source": "builtin",
                    "server_name": "内置堡垒机网关",
                    "risk_level": "动态定级",
                    "description": t["description"],
                    "parameters": props,
                }
            )

    for ct in list_active_imported_tools_for_gateway():
        if user_can_use_mcp_tool(me, ct["name"]):
            props = [k for k in (((ct.get("inputSchema") or {}).get("properties") or {}).keys()) if k != "operator_user"]
            meta = ct.get("_bastion_meta") or {}
            my_tools.append(
                {
                    "name": ct["name"],
                    "source": "imported",
                    "server_name": meta.get("server_name") or meta.get("server_slug") or "自定义 MCP",
                    "risk_level": meta.get("risk_level") or "L1",
                    "description": ct["description"],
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

    me_enriched = {
        **me,
        "effective_max_risk_level": eff_grants["effective_max_risk_level"],
        "inherited_depts": eff_grants["inherited_depts"],
    }

    return {
        "user": me_enriched,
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
    eff_grants = compute_effective_user_grants(me)
    eff_max_risk = eff_grants["effective_max_risk_level"]
    user_max_ord = RISK_LEVEL_ORDER.get(eff_max_risk.upper(), 1)
    req_ord = RISK_LEVEL_ORDER.get(requested_risk.upper(), 1)
    if req_ord > user_max_ord:
        raise HTTPException(
            status_code=400,
            detail=f"权限收敛保护：个人 Token 最高风险等级 ({requested_risk}) 不能超过您本人及所属部门获批的最高等级 ({eff_max_risk})",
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
