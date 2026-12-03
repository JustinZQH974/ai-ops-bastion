"""
Custom RBAC Role-Based Access Control Engine, RFC 6238 TOTP Multi-Factor Authentication,
and Four-Eyes Dual-Person Approval Security Policy Management.
"""

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote
from typing import Any, Dict, List, Optional, Set

from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import get_conn, utc_now_iso

PERMISSION_CATALOG: List[Dict[str, str]] = [
    {"code": "dashboard:view", "group": "监控态势", "label": "查看全景监控 Dashboard 与策略沙箱"},
    {"code": "assets:view", "group": "资产管理", "label": "查看四大类资产（设备、数据库、业务系统与 MCP 服务）"},
    {"code": "assets:write", "group": "资产管理", "label": "纳管、编辑、移除四大类资产与连通探测"},
    {"code": "directory:view", "group": "LDAP/AD与人员", "label": "查看 AD/飞书人员目录与统一资产授权清单"},
    {"code": "directory:write", "group": "LDAP/AD与人员", "label": "同步 AD/飞书目录并配置部门/人员资产访问权限"},
    {"code": "agents:view", "group": "令牌风控", "label": "查看用户自助签发的 MCP 令牌监管台账"},
    {"code": "agents:write", "group": "令牌风控", "label": "冻结、恢复与吊销异常用户 MCP 令牌"},
    {"code": "guardrails:view", "group": "安全防线", "label": "查看高危操作自动拦截规则"},
    {"code": "guardrails:write", "group": "安全防线", "label": "启停高危拦截引擎与维护自定义规则"},
    {"code": "skills:view", "group": "运维规范", "label": "查看运维 Skill (SOP) 规范库"},
    {"code": "skills:write", "group": "运维规范", "label": "新建、编辑与删除运维 Skill"},
    {"code": "approvals:view", "group": "四眼复核审批", "label": "查看高危变更审批工单队列"},
    {"code": "approvals:review_first", "group": "四眼复核审批", "label": "执行高危操作【一审初核】审批"},
    {"code": "approvals:review_second", "group": "四眼复核审批", "label": "执行高危操作【二审终核】（四眼复核放行）"},
    {"code": "audits:view", "group": "等保2.0审计", "label": "查看全链路审计日志、文件传输台账与会话回放"},
    {"code": "audits:verify", "group": "等保2.0审计", "label": "执行哈希链防篡改完整性核验"},
    {"code": "audits:export", "group": "等保2.0审计", "label": "导出等保合规 CSV / JSON 审计报表"},
    {"code": "iam:manage", "group": "身份与RBAC", "label": "管理平台账号、自定义 RBAC 角色与多因素认证策略"},
]

VALID_PERMISSION_CODES: Set[str] = {"*"} | {p["code"] for p in PERMISSION_CATALOG}

DEFAULT_RBAC_ROLES: List[Dict[str, Any]] = [
    {
        "role_code": "admin",
        "name": "系统安全管理员",
        "description": "拥有平台全部配置、资产纳管、RBAC 角色定制与审批权限",
        "permissions": ["*"],
        "builtin": 1,
    },
    {
        "role_code": "operator",
        "name": "运维操作与初审员",
        "description": "负责日常连通探测、SOP 维护与高危变更工单的一审初核",
        "permissions": [
            "dashboard:view",
            "assets:view",
            "directory:view",
            "agents:view",
            "guardrails:view",
            "skills:view",
            "skills:write",
            "approvals:view",
            "approvals:review_first",
            "audits:view",
        ],
        "builtin": 1,
    },
    {
        "role_code": "reviewer",
        "name": "四眼复核终审官",
        "description": "独立复核岗位，专职负责高危命令、SQL 变更与文件上传的二审终核放行",
        "permissions": [
            "dashboard:view",
            "assets:view",
            "directory:view",
            "guardrails:view",
            "approvals:view",
            "approvals:review_first",
            "approvals:review_second",
            "audits:view",
            "audits:verify",
        ],
        "builtin": 1,
    },
    {
        "role_code": "auditor",
        "name": "等保合规审计员",
        "description": "三权分立独立审计角色，只读查看会话回放、校验哈希链防篡改并导出审计报表",
        "permissions": [
            "dashboard:view",
            "assets:view",
            "directory:view",
            "agents:view",
            "guardrails:view",
            "skills:view",
            "approvals:view",
            "audits:view",
            "audits:verify",
            "audits:export",
        ],
        "builtin": 1,
    },
]


def ensure_default_rbac_and_policies() -> None:
    """Seed built-in RBAC roles and default Four-Eyes / Console MFA policies."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        for r in DEFAULT_RBAC_ROLES:
            conn.execute(
                """
                INSERT OR IGNORE INTO rbac_roles (
                    role_code, name, description, permissions_json, builtin, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    r["role_code"],
                    r["name"],
                    r["description"],
                    json.dumps(r["permissions"], ensure_ascii=False),
                    r["builtin"],
                    now,
                    now,
                ),
            )

        default_sec_policy = {
            "four_eyes_enabled": True,          # 默认开启高危操作双人四眼复核审批
            "enforce_console_totp": False,     # 是否强制所有控制台账号绑定 TOTP 双因子
            "audit_retention_days": 180,       # 等保2.0三级要求审计日志留存不少于180天
        }
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('security_policy', 1, ?, '', ?)
            """,
            (json.dumps(default_sec_policy, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def serialize_rbac_role(row: Any) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["permissions"] = json.loads(d.pop("permissions_json", "[]") or "[]")
    except Exception:
        d["permissions"] = []
    d["builtin"] = bool(d.get("builtin"))
    return d


def list_rbac_roles() -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM rbac_roles ORDER BY builtin DESC, role_code ASC").fetchall()
        user_counts = {
            r["role"]: r["c"]
            for r in conn.execute("SELECT role, COUNT(*) AS c FROM users GROUP BY role").fetchall()
        }
        out = []
        for r in rows:
            item = serialize_rbac_role(r)
            item["user_count"] = user_counts.get(item["role_code"], 0)
            out.append(item)
        return out
    finally:
        conn.close()


def get_role_permissions(role_code: str) -> List[str]:
    if role_code == "admin":
        return ["*"]
    conn = get_conn()
    try:
        row = conn.execute("SELECT permissions_json FROM rbac_roles WHERE role_code = ?", (role_code,)).fetchone()
        if not row:
            return []
        return json.loads(row["permissions_json"] or "[]")
    except Exception:
        return []
    finally:
        conn.close()


def role_exists(role_code: str) -> bool:
    conn = get_conn()
    try:
        row = conn.execute("SELECT role_code FROM rbac_roles WHERE role_code = ?", (role_code,)).fetchone()
        return row is not None
    finally:
        conn.close()


def has_permission(perms: List[str], required: str) -> bool:
    if "*" in perms or required in perms:
        return True
    return False


def get_security_policy() -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT config_json, updated_at FROM auth_providers WHERE provider = 'security_policy'").fetchone()
        if not row:
            return {
                "four_eyes_enabled": True,
                "enforce_console_totp": False,
                "audit_retention_days": 180,
            }
        cfg = json.loads(row["config_json"] or "{}")
        return {
            "four_eyes_enabled": bool(cfg.get("four_eyes_enabled", True)),
            "enforce_console_totp": bool(cfg.get("enforce_console_totp", False)),
            "audit_retention_days": max(180, int(cfg.get("audit_retention_days", 180))),
            "updated_at": row["updated_at"],
        }
    finally:
        conn.close()


def save_security_policy(four_eyes_enabled: bool, enforce_console_totp: bool, audit_retention_days: int = 180) -> Dict[str, Any]:
    cfg = {
        "four_eyes_enabled": bool(four_eyes_enabled),
        "enforce_console_totp": bool(enforce_console_totp),
        "audit_retention_days": max(180, int(audit_retention_days or 180)),
    }
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('security_policy', 1, ?, '', ?)
            ON CONFLICT(provider) DO UPDATE SET
                config_json = excluded.config_json,
                updated_at = excluded.updated_at
            """,
            (json.dumps(cfg, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_security_policy()


# -------------------- RFC 6238 Standard TOTP Multi-Factor Auth --------------------

def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 secret compatible with Google/Microsoft/Feishu Authenticator."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(username: str, secret: str, issuer: str = "AI-Ops-Bastion") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def compute_totp_code(secret: str, for_timestamp: Optional[int] = None, period: int = 30) -> str:
    ts = int(time.time()) if for_timestamp is None else int(for_timestamp)
    counter = ts // period
    clean_sec = secret.strip().replace(" ", "").upper()
    pad_len = (8 - len(clean_sec) % 8) % 8
    key = base64.b32decode(clean_sec + ("=" * pad_len), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit TOTP code allowing ±window 30-second steps for clock skew."""
    clean_code = (code or "").strip()
    if len(clean_code) != 6 or not clean_code.isdigit() or not secret:
        return False
    now_ts = int(time.time())
    for delta in range(-window, window + 1):
        expected = compute_totp_code(secret, for_timestamp=now_ts + delta * 30)
        if hmac.compare_digest(expected, clean_code):
            return True
    return False


def encrypt_user_totp_secret(secret: str) -> str:
    return encrypt_credentials({"totp_secret": secret})


def decrypt_user_totp_secret(encrypted_blob: str) -> str:
    if not encrypted_blob:
        return ""
    data = decrypt_credentials(encrypted_blob)
    return str(data.get("totp_secret") or "")
