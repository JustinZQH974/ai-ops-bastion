"""Admin JWT authentication and MCP Agent Token extraction with unauthorized attempt auditing."""

import hmac
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import jwt
from fastapi import HTTPException, Request, status
from app.config import ADMIN_PASSWORD, ADMIN_USERNAME, JWT_EXPIRE_HOURS, get_jwt_secret
from app.database import (
    append_session_event,
    authenticate_agent_token,
    ensure_mcp_session,
    record_audit_log,
)


def verify_admin_credentials(username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username.encode("utf-8"), ADMIN_USERNAME.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8"))
    return user_ok and pass_ok


def create_admin_jwt(username: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": "admin",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def require_admin(request: Request) -> Dict[str, Any]:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录或缺少管理员认证令牌")
    token = auth_header[7:].strip()
    try:
        decoded = jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
        if decoded.get("role") != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="无管理员权限")
        return decoded
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录会话已过期，请重新登录")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="无效的认证令牌")


def extract_agent_from_request(request: Request) -> Dict[str, Any]:
    """Extract MCP Agent Token and record audit trail on authentication failure."""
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
