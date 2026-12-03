"""Console Custom RBAC + TOTP Pre-Auth JWT authentication and MCP Agent Token extraction."""

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
import jwt
from fastapi import HTTPException, Request, status
from app.config import JWT_EXPIRE_HOURS, get_jwt_secret
from app.database import (
    append_session_event,
    authenticate_agent_token,
    ensure_mcp_session,
    get_conn,
    record_audit_log,
)
from app.rbac import get_role_permissions, has_permission


def create_user_jwt(user: Dict[str, Any]) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": "console_session",
        "uid": user["id"],
        "sub": user["username"],
        "name": user.get("display_name") or user["username"],
        "auth_source": user.get("auth_source") or "local",
        "role": user.get("role") or "operator",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def create_totp_preauth_jwt(user: Dict[str, Any]) -> str:
    """Create short-lived (5 min) pre-auth token strictly for TOTP 2FA verification."""
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": "totp_preauth",
        "uid": user["id"],
        "sub": user["username"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def verify_totp_preauth_jwt(token: str) -> Dict[str, Any]:
    try:
        decoded = jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="二次认证会话已超时（5分钟），请重新输入账号密码")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="无效的多因素预认证令牌")

    if decoded.get("purpose") != "totp_preauth":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="非法的预认证令牌用途")
    return decoded


def _decode_and_check_active_user(request: Request) -> Dict[str, Any]:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录或缺少控制台认证令牌")
    token = auth_header[7:].strip()
    try:
        decoded = jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录会话已过期，请重新登录")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="无效的认证令牌")

    # Never allow a TOTP pre-auth token or ordinary Employee Portal token to access Console Admin APIs!
    if decoded.get("purpose") == "totp_preauth":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先完成 TOTP 双因子动态口令验证")
    if decoded.get("purpose") == "portal_session":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="权限拒绝：普通用户门户会话无权访问平台管控台管理接口")

    uid = decoded.get("uid")
    if uid is not None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT id, username, display_name, email, auth_source, role, enabled FROM users WHERE id = ?",
                (uid,),
            ).fetchone()
            if not row or not row["enabled"]:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="当前用户账号已被禁用或移除")
            decoded["role"] = row["role"]
            decoded["name"] = row["display_name"] or row["username"]
            decoded["auth_source"] = row["auth_source"]
            decoded["permissions"] = get_role_permissions(row["role"])
        finally:
            conn.close()
    else:
        decoded["permissions"] = get_role_permissions(decoded.get("role") or "auditor")
    return decoded


def require_perm(*any_of_perms: str) -> Callable[[Request], Dict[str, Any]]:
    """FastAPI dependency factory enforcing custom RBAC granular permission codes."""
    def _dep(request: Request) -> Dict[str, Any]:
        user = _decode_and_check_active_user(request)
        perms: List[str] = user.get("permissions") or []
        if any(has_permission(perms, p) for p in any_of_perms):
            return user
        needed_str = " / ".join(any_of_perms)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"RBAC 权限不足：当前角色 [{user.get('role')}] 缺少所需权限 ({needed_str})",
        )

    return _dep


def require_viewer(request: Request) -> Dict[str, Any]:
    """Allow any authenticated active user with at least one view permission."""
    return _decode_and_check_active_user(request)


def require_operator(request: Request) -> Dict[str, Any]:
    """Allow users with operational or review permissions."""
    user = _decode_and_check_active_user(request)
    perms = user.get("permissions") or []
    op_perms = ("assets:write", "skills:write", "approvals:review_first", "approvals:review_second")
    if any(has_permission(perms, p) for p in op_perms):
        return user
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="权限不足：当前角色仅具备只读或受限权限")


def require_admin(request: Request) -> Dict[str, Any]:
    """Allow super-admin or custom roles explicitly granted iam:manage."""
    user = _decode_and_check_active_user(request)
    perms = user.get("permissions") or []
    if has_permission(perms, "iam:manage"):
        return user
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="权限不足：该操作需要管理员权限 (iam:manage)")


def extract_agent_from_request(request: Request) -> Dict[str, Any]:
    """Extract MCP Agent Token and record MLPS 2.0 hash-chained login audit trail on failure."""
    raw_token: Optional[str] = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
    if not raw_token:
        raw_token = request.headers.get("X-MCP-Token", "").strip()
    if not raw_token:
        raw_token = request.query_params.get("token", "").strip()

    agent = authenticate_agent_token(raw_token or "")
    if not agent:
        client_ip = request.client.host if request.client else ""
        user_agent = request.headers.get("User-Agent", "")
        masked_tok = (raw_token[:10] + "***") if raw_token else "(未提供Token)"
        transport = "sse" if request.url.path.endswith("/sse") else "streamable_http"

        sid = ensure_mcp_session(
            agent_id=None,
            agent_name=f"未授权客户端 ({masked_tok})",
            transport=transport,
            client_ip=client_ip,
            user_agent=user_agent,
            force_new=True,
            status_val="auth_failed",
        )
        append_session_event(
            session_id=sid,
            direction="agent_to_bastion",
            event_type="auth_fail",
            method_or_tool=f"{request.method} {request.url.path}",
            risk_level="BLOCKED",
            summary=f"MCP 接入鉴权失败：无效或已吊销 Token ({masked_tok})",
            payload_obj={
                "path": request.url.path,
                "token_prefix": masked_tok,
                "client_ip": client_ip,
                "user_agent": user_agent,
            },
            is_blocked=True,
        )
        record_audit_log(
            session_id=sid,
            event_category="login",
            agent_id=None,
            agent_name=f"未授权探测 ({masked_tok})",
            tool_name="mcp_connect_auth",
            action_summary=f"拒绝非法 MCP 连接请求 ({request.method} {request.url.path})",
            risk_level="BLOCKED",
            decision="unauthorized",
            status_code=401,
            output_excerpt="MCP Token 校验失败或已被管理员吊销",
            client_ip=client_ip,
            user_agent=user_agent,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MCP 智能体认证失败：缺少有效 Token 或该智能体已被禁用",
        )
    return agent


def create_portal_user_jwt(dir_user: Dict[str, Any]) -> str:
    """Create JWT strictly scoped to the Employee Self-Service Portal (`purpose = portal_session`)."""
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": "portal_session",
        "dir_uid": dir_user["id"],
        "sub": dir_user["username"],
        "name": dir_user.get("display_name") or dir_user["username"],
        "identity_source": dir_user.get("identity_source") or "manual",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def require_portal_user(request: Request) -> Dict[str, Any]:
    """Authenticate an ordinary enterprise user (`directory_users`) accessing `/api/portal/*`."""
    from app.iam import serialize_directory_user

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录或缺少员工自助门户认证令牌")
    token = auth_header[7:].strip()
    try:
        decoded = jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录会话已过期，请重新登录")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="无效的门户认证令牌")

    if decoded.get("purpose") != "portal_session":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="该接口仅面向普通用户自助门户会话")

    dir_uid = decoded.get("dir_uid")
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM directory_users WHERE id = ?", (dir_uid,)).fetchone()
        if not row or not row["enabled"]:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="您的员工授权账号不存在或已被管理员停用")
        return serialize_directory_user(row)
    finally:
        conn.close()
