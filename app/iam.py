"""
Platform Local Admin Auth + Enterprise Personnel Directory (AD / Feishu)
for User-to-MCP & Asset Authorization Matching.

Important Architectural Separation:
1. Web Console Administration ONLY uses self-built local accounts (`users` table).
2. Active Directory (LDAP) and Feishu Contact Directory sync & verify real enterprise
   personnel (`directory_users` table) to enforce per-user authorization over which
   MCP tools and infrastructure/database assets an agent call may access on their behalf.
"""

import hashlib
import hmac
import json
import secrets
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from ldap3 import ALL, NTLM, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.utils.conv import escape_filter_chars

from app.config import ADMIN_PASSWORD, ADMIN_USERNAME
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import get_conn, utc_now_iso
from app.rbac import get_role_permissions

PBKDF2_ITERATIONS = 200_000
VALID_ROLES = {"admin", "operator", "auditor"}


# -------------------- Password Hashing (Platform Self-Built Admins) --------------------

def hash_user_password(plain: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_user_password(plain: str, stored_hash: str) -> bool:
    if not plain or not stored_hash:
        return False
    try:
        algo, iters_str, salt, hex_digest = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt.encode("utf-8"), int(iters_str))
        return hmac.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


def ensure_default_admin_and_providers() -> None:
    """Seed initial local console admin and default AD / Feishu directory connector configs."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        # Remove any legacy non-local console accounts if upgraded from v0.4~v0.7 so platform auth stays strictly local
        conn.execute("DELETE FROM users WHERE auth_source != 'local'")

        row = conn.execute(
            "SELECT id FROM users WHERE username = ? AND auth_source = 'local'",
            (ADMIN_USERNAME,),
        ).fetchone()
        if not row:
            conn.execute(
                """
                INSERT INTO users (
                    username, display_name, email, auth_source, external_id,
                    password_hash, role, enabled, created_at, updated_at
                ) VALUES (?, ?, '', 'local', '', ?, 'admin', 1, ?, ?)
                """,
                (ADMIN_USERNAME, "平台系统管理员", hash_user_password(ADMIN_PASSWORD), now, now),
            )

        default_ad_dir = {
            "server_url": "ldap://ad.example.com:389",
            "use_ssl": False,
            "verify_ssl": False,
            "auth_mode": "search_bind",  # search_bind | upn_direct | ntlm_direct
            "bind_dn": "",
            "base_dn": "DC=example,DC=com",
            "sync_filter": "(&(objectClass=person)(objectClass=user))",
            "user_filter": "(|(sAMAccountName={username})(userPrincipalName={username}))",
            "upn_suffix": "@example.com",
            "ntlm_domain": "EXAMPLE",
            "default_max_risk_level": "L1",
        }
        default_feishu_dir = {
            "app_id": "",
            "department_id": "0",
            "feishu_base_url": "https://open.feishu.cn",
            "default_max_risk_level": "L1",
        }

        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('ad', 0, ?, '', ?)
            """,
            (json.dumps(default_ad_dir, ensure_ascii=False), now),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('feishu', 0, ?, '', ?)
            """,
            (json.dumps(default_feishu_dir, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def serialize_user(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d.pop("password_hash", None)
    has_totp_secret = bool(d.pop("totp_secret_enc", ""))
    d["enabled"] = bool(d.get("enabled"))
    d["totp_enabled"] = bool(d.get("totp_enabled")) and has_totp_secret
    d["permissions"] = get_role_permissions(d.get("role") or "auditor")
    return d


def serialize_directory_user(row: Any) -> Dict[str, Any]:
    d = dict(row)
    for jf, fallback in (
        ("allowed_mcp_tools", ["*"]),
        ("allowed_zones", []),
        ("allowed_asset_ids", []),
        ("allowed_skill_categories", ["*"]),
    ):
        try:
            d[jf] = json.loads(d.get(jf) or json.dumps(fallback))
        except Exception:
            d[jf] = fallback
    d["enabled"] = bool(d.get("enabled"))
    return d


def get_provider_settings(provider: str, decrypt_secret: bool = False) -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM auth_providers WHERE provider = ?", (provider,)).fetchone()
        if not row:
            return {"provider": provider, "enabled": False, "config": {}, "secrets": {}}
        cfg = json.loads(row["config_json"] or "{}")
        sec = decrypt_credentials(row["encrypted_secret"]) if row["encrypted_secret"] else {}
        out: Dict[str, Any] = {
            "provider": provider,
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


def update_provider_settings(
    provider: str,
    enabled: bool,
    config: Dict[str, Any],
    new_secrets: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    current = get_provider_settings(provider, decrypt_secret=True)
    merged_cfg = {**current.get("config", {}), **(config or {})}
    merged_sec = dict(current.get("secrets") or {})
    if new_secrets:
        for k, v in new_secrets.items():
            if v is not None and v != "":
                merged_sec[k] = v
    enc_sec = encrypt_credentials(merged_sec) if merged_sec else ""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(provider) DO UPDATE SET
                enabled = excluded.enabled,
                config_json = excluded.config_json,
                encrypted_secret = excluded.encrypted_secret,
                updated_at = excluded.updated_at
            """,
            (provider, 1 if enabled else 0, json.dumps(merged_cfg, ensure_ascii=False), enc_sec, now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_provider_settings(provider, decrypt_secret=False)


# -------------------- 1. Platform Console Login (Strictly Self-Built Local Users) --------------------

def authenticate_local_user(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str]:
    uname = (username or "").strip()
    if not uname or not password:
        return None, "用户名和密码不能为空"
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND auth_source = 'local'",
            (uname,),
        ).fetchone()
        if not row:
            return None, "平台账号或密码错误"
        if not row["enabled"]:
            return None, "该平台管理账号已被禁用"
        if not verify_user_password(password, row["password_hash"]):
            return None, "平台账号或密码错误"

        now = utc_now_iso()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
        conn.commit()
        refreshed = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
        return serialize_user(refreshed), ""
    finally:
        conn.close()


# -------------------- 2. Enterprise Directory Sync (AD & Feishu -> directory_users) --------------------

def _upsert_directory_person(
    *,
    username: str,
    display_name: str,
    email: str,
    department: str,
    identity_source: str,
    external_id: str = "",
    feishu_open_id: str = "",
    default_risk: str = "L1",
) -> str:
    """
    Insert or update a synced AD/Feishu employee into directory_users.
    Existing asset & MCP tool grants configured by admin are strictly preserved!
    Returns 'created' or 'updated'.
    """
    now = utc_now_iso()
    conn = get_conn()
    try:
        existing = conn.execute(
            "SELECT id, display_name, email, department, external_id, feishu_open_id FROM directory_users WHERE username = ? AND identity_source = ?",
            (username, identity_source),
        ).fetchone()

        if existing:
            conn.execute(
                """
                UPDATE directory_users SET
                    display_name = ?, email = ?, department = ?,
                    external_id = ?, feishu_open_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    display_name or existing["display_name"],
                    email or existing["email"],
                    department or existing["department"],
                    external_id or existing["external_id"],
                    feishu_open_id or existing["feishu_open_id"],
                    now,
                    existing["id"],
                ),
            )
            conn.commit()
            return "updated"

        # Zero-trust default for newly synced employees: no assets granted until admin binds them!
        conn.execute(
            """
            INSERT INTO directory_users (
                username, display_name, email, department, identity_source,
                external_id, feishu_open_id, verify_mode, max_risk_level,
                allowed_mcp_tools, allowed_zones, allowed_asset_ids, allowed_skill_categories,
                enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'none', ?, '["bastion_list_assets","bastion_list_skills","bastion_get_skill"]', '[]', '[]', '["*"]', 1, ?, ?)
            """,
            (
                username,
                display_name or username,
                email or "",
                department or "",
                identity_source,
                external_id or "",
                feishu_open_id or "",
                default_risk if default_risk in ("L1", "L2", "L3") else "L1",
                now,
                now,
            ),
        )
        conn.commit()
        return "created"
    finally:
        conn.close()


def _build_ldap_server(cfg: Dict[str, Any]) -> Server:
    server_url = (cfg.get("server_url") or "").strip()
    use_ssl = bool(cfg.get("use_ssl")) or server_url.lower().startswith("ldaps://")
    verify_ssl = bool(cfg.get("verify_ssl", False))
    tls_cfg = Tls(validate=ssl.CERT_REQUIRED if verify_ssl else ssl.CERT_NONE)
    return Server(server_url, use_ssl=use_ssl, tls=tls_cfg, get_info=ALL, connect_timeout=8)


def test_ad_connection(cfg_override: Optional[Dict[str, Any]] = None, bind_password_override: Optional[str] = None) -> Dict[str, Any]:
    stored = get_provider_settings("ad", decrypt_secret=True)
    cfg = {**stored["config"], **(cfg_override or {})}
    bind_pw = bind_password_override if bind_password_override else (stored["secrets"].get("bind_password") or "")
    bind_dn = (cfg.get("bind_dn") or "").strip()

    t0 = time.perf_counter()
    try:
        server = _build_ldap_server(cfg)
        if bind_dn:
            conn = Connection(server, user=bind_dn, password=bind_pw, authentication=SIMPLE, auto_bind=True, receive_timeout=8)
        else:
            conn = Connection(server, auto_bind=True, receive_timeout=8)
        base_dn = (cfg.get("base_dn") or "").strip()
        naming_info = str(server.info.naming_contexts[:3]) if server.info and server.info.naming_contexts else "OK"
        conn.unbind()
        ms = int((time.perf_counter() - t0) * 1000)
        return {
            "success": True,
            "duration_ms": ms,
            "message": f"AD 人员目录服务器连接成功 ({cfg.get('server_url')})，BaseDN={base_dn}，上下文: {naming_info}",
        }
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        return {"success": False, "duration_ms": ms, "message": f"AD 目录连接失败: {exc}"}


def sync_ad_directory_users() -> Dict[str, Any]:
    """Pull enterprise personnel from Active Directory into directory_users for asset/MCP matching."""
    settings = get_provider_settings("ad", decrypt_secret=True)
    if not settings["enabled"]:
        raise ValueError("请先启用并保存 Active Directory 人员目录配置")

    cfg = settings["config"]
    sec = settings["secrets"]
    bind_dn = (cfg.get("bind_dn") or "").strip()
    bind_pw = sec.get("bind_password") or ""
    base_dn = (cfg.get("base_dn") or "").strip()
    sync_filter = (cfg.get("sync_filter") or "(&(objectClass=person)(objectClass=user))").strip()
    default_risk = cfg.get("default_max_risk_level") or "L1"

    if not base_dn:
        raise ValueError("缺少 AD Base DN 配置")

    server = _build_ldap_server(cfg)
    conn = Connection(server, user=bind_dn or None, password=bind_pw or None, authentication=SIMPLE if bind_dn else None, auto_bind=True, receive_timeout=15)
    try:
        conn.search(
            search_base=base_dn,
            search_filter=sync_filter,
            search_scope=SUBTREE,
            attributes=["sAMAccountName", "userPrincipalName", "displayName", "cn", "mail", "department", "distinguishedName"],
            size_limit=1000,
        )
        created_cnt = 0
        updated_cnt = 0
        for ent in conn.entries:
            sam = str(getattr(ent, "sAMAccountName", "") or "").strip()
            upn = str(getattr(ent, "userPrincipalName", "") or "").strip()
            uname = sam or (upn.split("@")[0] if upn else "")
            if not uname or uname.endswith("$"):  # Skip machine accounts
                continue
            disp = str(getattr(ent, "displayName", "") or getattr(ent, "cn", "") or uname).strip()
            mail = str(getattr(ent, "mail", "") or upn or "").strip()
            dept = str(getattr(ent, "department", "") or "").strip()
            dn = str(ent.entry_dn)
            res = _upsert_directory_person(
                username=uname,
                display_name=disp,
                email=mail,
                department=dept,
                identity_source="ad",
                external_id=dn,
                default_risk=default_risk,
            )
            if res == "created":
                created_cnt += 1
            else:
                updated_cnt += 1
        return {"synced_total": created_cnt + updated_cnt, "created": created_cnt, "updated": updated_cnt}
    finally:
        conn.unbind()


def verify_ad_employee_credentials(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """Verify an AD employee's domain credentials during MCP runtime user authentication."""
    raw_user = (username or "").strip()
    if not raw_user or not password or not password.strip():
        return None, "AD 域账号与口令均不能为空"

    settings = get_provider_settings("ad", decrypt_secret=True)
    if not settings["enabled"]:
        return None, "管理员尚未启用 AD 人员身份源核验"

    cfg = settings["config"]
    sec = settings["secrets"]
    auth_mode = (cfg.get("auth_mode") or "search_bind").lower()
    base_dn = (cfg.get("base_dn") or "").strip()
    short_user = raw_user.split("\\")[-1].split("@")[0].strip()
    safe_user = escape_filter_chars(short_user)

    try:
        server = _build_ldap_server(cfg)
        if auth_mode == "ntlm_direct":
            domain = (cfg.get("ntlm_domain") or "").strip()
            principal = raw_user if "\\" in raw_user else f"{domain}\\{short_user}"
            c = Connection(server, user=principal, password=password, authentication=NTLM, auto_bind=True, receive_timeout=10)
            c.unbind()
        elif auth_mode == "upn_direct":
            suffix = (cfg.get("upn_suffix") or "").strip()
            if suffix and not suffix.startswith("@"):
                suffix = "@" + suffix
            upn = raw_user if "@" in raw_user else f"{short_user}{suffix}"
            c = Connection(server, user=upn, password=password, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            c.unbind()
        else:
            bind_dn = (cfg.get("bind_dn") or "").strip()
            bind_pw = sec.get("bind_password") or ""
            svc = Connection(server, user=bind_dn, password=bind_pw, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            filter_tpl = cfg.get("user_filter") or "(|(sAMAccountName={username})(userPrincipalName={username}))"
            svc.search(search_base=base_dn, search_filter=filter_tpl.replace("{username}", safe_user), attributes=["distinguishedName"])
            if not svc.entries:
                svc.unbind()
                return None, f"AD 目录中未找到员工 [{short_user}]"
            user_dn = str(svc.entries[0].entry_dn)
            svc.unbind()

            uc = Connection(server, user=user_dn, password=password, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            uc.unbind()

        matched = resolve_directory_user(short_user)
        if not matched:
            return None, f"AD 凭据正确，但员工 [{short_user}] 尚未在堡垒机分配资产与 MCP 授权"
        return matched, ""
    except Exception as exc:
        return None, f"AD 员工身份核验失败: {exc}"


def sync_feishu_directory_users() -> Dict[str, Any]:
    """Pull enterprise personnel from Feishu Contact Directory (contact/v3/users) for asset/MCP matching."""
    settings = get_provider_settings("feishu", decrypt_secret=True)
    if not settings["enabled"]:
        raise ValueError("请先启用并保存飞书企业通讯录身份源配置")

    cfg = settings["config"]
    sec = settings["secrets"]
    app_id = (cfg.get("app_id") or "").strip()
    app_secret = (sec.get("app_secret") or "").strip()
    dept_id = (cfg.get("department_id") or "0").strip()
    feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
    default_risk = cfg.get("default_max_risk_level") or "L1"

    if not app_id or not app_secret:
        raise ValueError("缺少飞书应用 App ID 或 App Secret")

    with httpx.Client(timeout=15) as client:
        tok_resp = client.post(
            f"{feishu_base}/open-apis/auth/v3/tenant_access_token/internal",
            json={"app_id": app_id, "app_secret": app_secret},
        ).json()
        if tok_resp.get("code") != 0:
            raise ValueError(f"获取飞书 tenant_access_token 失败: {tok_resp.get('msg')}")
        tenant_token = tok_resp["tenant_access_token"]

        created_cnt = 0
        updated_cnt = 0
        page_token = ""
        while True:
            params: Dict[str, Any] = {"department_id": dept_id, "page_size": 50}
            if page_token:
                params["page_token"] = page_token
            u_resp = client.get(
                f"{feishu_base}/open-apis/contact/v3/users",
                params=params,
                headers={"Authorization": f"Bearer {tenant_token}"},
            ).json()
            if u_resp.get("code") != 0:
                raise ValueError(f"读取飞书通讯录成员失败: {u_resp.get('msg')}")

            data = u_resp.get("data") or {}
            for item in data.get("items") or []:
                open_id = (item.get("open_id") or "").strip()
                user_id = (item.get("user_id") or "").strip()
                email = (item.get("enterprise_email") or item.get("email") or "").strip()
                name = (item.get("name") or item.get("en_name") or "飞书员工").strip()
                uname = (email.split("@")[0] if email else user_id or f"fs_{open_id[-8:]}").strip()
                if not uname:
                    continue
                res = _upsert_directory_person(
                    username=uname,
                    display_name=name,
                    email=email,
                    department=dept_id,
                    identity_source="feishu",
                    external_id=user_id or open_id,
                    feishu_open_id=open_id,
                    default_risk=default_risk,
                )
                if res == "created":
                    created_cnt += 1
                else:
                    updated_cnt += 1

            if not data.get("has_more"):
                break
            page_token = data.get("page_token") or ""

        return {"synced_total": created_cnt + updated_cnt, "created": created_cnt, "updated": updated_cnt}


# -------------------- 3. User-to-MCP & Asset Authorization Matching --------------------

def get_directory_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM directory_users WHERE id = ? AND enabled = 1", (user_id,)).fetchone()
        return serialize_directory_user(row) if row else None
    finally:
        conn.close()


def resolve_directory_user(identifier: str) -> Optional[Dict[str, Any]]:
    """Match an active directory_user by username, email, feishu_open_id, or external_id."""
    ident = (identifier or "").strip()
    if not ident:
        return None
    short = ident.split("\\")[-1].strip()
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT * FROM directory_users
            WHERE enabled = 1 AND (
                LOWER(username) = LOWER(?) OR
                LOWER(username) = LOWER(?) OR
                (email != '' AND LOWER(email) = LOWER(?)) OR
                (feishu_open_id != '' AND feishu_open_id = ?) OR
                (external_id != '' AND LOWER(external_id) = LOWER(?))
            )
            ORDER BY id ASC LIMIT 1
            """,
            (ident, short, ident, ident, ident),
        ).fetchone()
        if row:
            conn.execute("UPDATE directory_users SET last_active_at = ? WHERE id = ?", (utc_now_iso(), row["id"]))
            conn.commit()
            return serialize_directory_user(row)
        return None
    finally:
        conn.close()


def user_can_use_mcp_tool(dir_user: Dict[str, Any], tool_name: str) -> bool:
    """Check if the matched employee is authorized to invoke a specific MCP tool."""
    # Authentication, MFA unlock & conversation audit context helper tools are always callable
    if tool_name in ("bastion_verify_mfa", "bastion_authenticate_user", "bastion_get_approval", "bastion_report_context"):
        return True
    allowed = dir_user.get("allowed_mcp_tools") or []
    return "*" in allowed or tool_name in allowed


def user_can_access_asset(dir_user: Dict[str, Any], asset: Dict[str, Any]) -> bool:
    """
    Check if the matched employee is authorized to operate on a specific device/DB asset.
    Authorized if '*' is granted, OR asset ID is explicitly in allowed_asset_ids, OR asset zone is in allowed_zones.
    """
    if not asset.get("enabled", True):
        return False
    allowed_ids = [str(x) for x in (dir_user.get("allowed_asset_ids") or [])]
    allowed_zones = dir_user.get("allowed_zones") or []

    if "*" in allowed_ids or "*" in allowed_zones:
        return True
    if str(asset["id"]) in allowed_ids:
        return True
    if asset.get("zone") in allowed_zones:
        return True
    return False
