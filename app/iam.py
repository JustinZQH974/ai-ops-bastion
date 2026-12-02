"""Enterprise Identity & Access Management (IAM): Local Users, Active Directory (LDAP), and Feishu OAuth2 SSO."""

import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, Optional, Tuple

import httpx
from ldap3 import ALL, NTLM, SIMPLE, Connection, Server, Tls
from ldap3.utils.conv import escape_filter_chars
import ssl

from app.config import ADMIN_PASSWORD, ADMIN_USERNAME, get_jwt_secret
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import get_conn, utc_now_iso

PBKDF2_ITERATIONS = 200_000
VALID_ROLES = {"admin", "operator", "auditor"}


# -------------------- Password Hashing (PBKDF2-HMAC-SHA256) --------------------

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
    """Seed initial local super-admin from env and default AD/Feishu provider rows."""
    now = utc_now_iso()
    conn = get_conn()
    try:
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
                (ADMIN_USERNAME, "系统管理员", hash_user_password(ADMIN_PASSWORD), now, now),
            )

        default_ad_cfg = {
            "server_url": "ldap://ad.example.com:389",
            "use_ssl": False,
            "verify_ssl": False,
            "auth_mode": "search_bind",  # search_bind | upn_direct | ntlm_direct
            "bind_dn": "",
            "base_dn": "DC=example,DC=com",
            "user_filter": "(|(sAMAccountName={username})(userPrincipalName={username}))",
            "upn_suffix": "@example.com",
            "ntlm_domain": "EXAMPLE",
            "admin_group_dn": "",
            "default_role": "operator",
        }
        default_feishu_cfg = {
            "app_id": "",
            "redirect_uri": "",
            "allowed_tenant_key": "",
            "default_role": "operator",
            "feishu_base_url": "https://open.feishu.cn",
        }

        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('ad', 0, ?, '', ?)
            """,
            (json.dumps(default_ad_cfg, ensure_ascii=False), now),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('feishu', 0, ?, '', ?)
            """,
            (json.dumps(default_feishu_cfg, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def serialize_user(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d.pop("password_hash", None)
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


def update_provider_settings(provider: str, enabled: bool, config: Dict[str, Any], new_secrets: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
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


def _upsert_external_user(
    *,
    username: str,
    display_name: str,
    email: str,
    auth_source: str,
    external_id: str,
    suggested_role: str,
    promote_admin: bool = False,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Provision or update an AD / Feishu user and enforce local enablement status."""
    now = utc_now_iso()
    role = suggested_role if suggested_role in VALID_ROLES else "operator"
    if promote_admin:
        role = "admin"

    conn = get_conn()
    try:
        existing = conn.execute(
            "SELECT * FROM users WHERE (external_id != '' AND external_id = ? AND auth_source = ?) OR (username = ? AND auth_source = ?)",
            (external_id, auth_source, username, auth_source),
        ).fetchone()

        if existing:
            if not existing["enabled"]:
                return None, "该企业账号已被堡垒机管理员禁用访问权限"
            # Preserve manually assigned role unless AD admin group explicitly promotes to admin
            final_role = "admin" if promote_admin else existing["role"]
            conn.execute(
                """
                UPDATE users SET
                    display_name = ?, email = ?, external_id = ?, role = ?, last_login_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    display_name or existing["display_name"],
                    email or existing["email"],
                    external_id or existing["external_id"],
                    final_role,
                    now,
                    now,
                    existing["id"],
                ),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (existing["id"],)).fetchone()
            return serialize_user(updated), ""

        cur = conn.execute(
            """
            INSERT INTO users (
                username, display_name, email, auth_source, external_id,
                password_hash, role, enabled, last_login_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, '', ?, 1, ?, ?, ?)
            """,
            (username, display_name or username, email or "", auth_source, external_id or "", role, now, now, now),
        )
        conn.commit()
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_user(created), ""
    finally:
        conn.close()


# -------------------- 1. Local User Authentication --------------------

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
            return None, "本地账号或密码错误"
        if not row["enabled"]:
            return None, "该账号已被管理员禁用"
        if not verify_user_password(password, row["password_hash"]):
            return None, "本地账号或密码错误"

        now = utc_now_iso()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
        conn.commit()
        refreshed = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
        return serialize_user(refreshed), ""
    finally:
        conn.close()


# -------------------- 2. Active Directory / LDAP Authentication --------------------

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
            "message": f"AD/LDAP 域控连接成功 ({cfg.get('server_url')})，BaseDN={base_dn}，目录上下文: {naming_info}",
        }
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        return {"success": False, "duration_ms": ms, "message": f"AD 连接测试失败: {exc}"}


def authenticate_ad_user(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str]:
    raw_user = (username or "").strip()
    # Strictly forbid empty password to prevent LDAP anonymous bind bypass!
    if not raw_user or not password or not password.strip():
        return None, "AD 域账号与密码均不能为空"

    settings = get_provider_settings("ad", decrypt_secret=True)
    if not settings["enabled"]:
        return None, "当前未启用 Active Directory 域认证，请联系管理员开启"

    cfg = settings["config"]
    sec = settings["secrets"]
    auth_mode = (cfg.get("auth_mode") or "search_bind").lower()
    base_dn = (cfg.get("base_dn") or "").strip()
    admin_group = (cfg.get("admin_group_dn") or "").strip().lower()
    default_role = cfg.get("default_role") or "operator"

    # Normalize short sAMAccountName if user typed DOMAIN\user or user@domain
    short_user = raw_user.split("\\")[-1].split("@")[0].strip()
    safe_filter_user = escape_filter_chars(short_user)
    safe_full_user = escape_filter_chars(raw_user)

    try:
        server = _build_ldap_server(cfg)
        display_name = short_user
        email = ""
        user_dn = ""
        member_of_list = []

        if auth_mode == "ntlm_direct":
            domain = (cfg.get("ntlm_domain") or "").strip()
            ntlm_principal = raw_user if "\\" in raw_user else f"{domain}\\{short_user}"
            u_conn = Connection(server, user=ntlm_principal, password=password, authentication=NTLM, auto_bind=True, receive_timeout=10)
            if base_dn:
                u_conn.search(
                    search_base=base_dn,
                    search_filter=f"(sAMAccountName={safe_filter_user})",
                    attributes=["distinguishedName", "displayName", "cn", "mail", "memberOf"],
                )
                if u_conn.entries:
                    ent = u_conn.entries[0]
                    user_dn = str(ent.entry_dn)
                    display_name = str(ent.displayName or ent.cn or short_user)
                    email = str(ent.mail or "")
                    member_of_list = [str(g).lower() for g in (ent.memberOf or [])]
            u_conn.unbind()

        elif auth_mode == "upn_direct":
            suffix = (cfg.get("upn_suffix") or "").strip()
            if suffix and not suffix.startswith("@"):
                suffix = "@" + suffix
            upn = raw_user if "@" in raw_user else f"{short_user}{suffix}"
            u_conn = Connection(server, user=upn, password=password, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            if base_dn:
                u_conn.search(
                    search_base=base_dn,
                    search_filter=f"(|(sAMAccountName={safe_filter_user})(userPrincipalName={escape_filter_chars(upn)}))",
                    attributes=["distinguishedName", "displayName", "cn", "mail", "memberOf"],
                )
                if u_conn.entries:
                    ent = u_conn.entries[0]
                    user_dn = str(ent.entry_dn)
                    display_name = str(ent.displayName or ent.cn or short_user)
                    email = str(ent.mail or upn)
                    member_of_list = [str(g).lower() for g in (ent.memberOf or [])]
            u_conn.unbind()

        else:
            # Standard Enterprise Search + User Bind
            bind_dn = (cfg.get("bind_dn") or "").strip()
            bind_pw = sec.get("bind_password") or ""
            if not bind_dn or not base_dn:
                return None, "AD Search+Bind 模式缺少 Bind DN 或 Base DN 配置"

            svc_conn = Connection(server, user=bind_dn, password=bind_pw, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            filter_tpl = cfg.get("user_filter") or "(|(sAMAccountName={username})(userPrincipalName={username}))"
            search_filter = filter_tpl.replace("{username}", safe_filter_user).replace("{raw_username}", safe_full_user)
            svc_conn.search(
                search_base=base_dn,
                search_filter=search_filter,
                attributes=["distinguishedName", "displayName", "cn", "mail", "memberOf"],
            )
            if not svc_conn.entries:
                svc_conn.unbind()
                return None, "AD 目录中未找到该域账号"

            ent = svc_conn.entries[0]
            user_dn = str(ent.entry_dn)
            display_name = str(ent.displayName or ent.cn or short_user)
            email = str(ent.mail or "")
            member_of_list = [str(g).lower() for g in (ent.memberOf or [])]
            svc_conn.unbind()

            # Verify user password via direct bind on resolved user DN
            verify_conn = Connection(server, user=user_dn, password=password, authentication=SIMPLE, auto_bind=True, receive_timeout=10)
            verify_conn.unbind()

        is_ad_admin = bool(admin_group and any(admin_group in g for g in member_of_list))
        return _upsert_external_user(
            username=short_user,
            display_name=display_name,
            email=email,
            auth_source="ad",
            external_id=user_dn or short_user,
            suggested_role=default_role,
            promote_admin=is_ad_admin,
        )
    except Exception as exc:
        return None, f"AD 域身份验证失败: {exc}"


# -------------------- 3. Feishu (Lark) OAuth2 / OIDC SSO --------------------

def create_oauth_state(redirect_uri: str) -> str:
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    raw = f"{ts}.{nonce}.{redirect_uri}"
    sig = hmac.new(get_jwt_secret().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{ts}.{nonce}.{sig}"


def verify_oauth_state(state: str, redirect_uri: str, max_age_sec: int = 600) -> bool:
    try:
        ts_str, nonce, sig = state.split(".", 2)
        if abs(time.time() - int(ts_str)) > max_age_sec:
            return False
        raw = f"{ts_str}.{nonce}.{redirect_uri}"
        expected = hmac.new(get_jwt_secret().encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def build_feishu_authorize_url(origin_base_url: str) -> Tuple[Optional[str], str]:
    settings = get_provider_settings("feishu", decrypt_secret=False)
    if not settings["enabled"]:
        return None, "当前未启用飞书单点登录，请先由管理员在认证中心配置启用"
    cfg = settings["config"]
    app_id = (cfg.get("app_id") or "").strip()
    if not app_id:
        return None, "飞书 App ID 未配置"

    feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
    redirect_uri = (cfg.get("redirect_uri") or f"{origin_base_url.rstrip('/')}/api/auth/feishu/callback").strip()
    state = create_oauth_state(redirect_uri)

    from urllib.parse import urlencode
    qs = urlencode({"app_id": app_id, "redirect_uri": redirect_uri, "state": state})
    return f"{feishu_base}/open-apis/authen/v1/authorize?{qs}", ""


def authenticate_feishu_callback(code: str, state: str, origin_base_url: str) -> Tuple[Optional[Dict[str, Any]], str]:
    settings = get_provider_settings("feishu", decrypt_secret=True)
    if not settings["enabled"]:
        return None, "飞书单点登录未启用"

    cfg = settings["config"]
    sec = settings["secrets"]
    app_id = (cfg.get("app_id") or "").strip()
    app_secret = (sec.get("app_secret") or "").strip()
    if not app_id or not app_secret:
        return None, "飞书 App ID 或 App Secret 未完整配置"

    redirect_uri = (cfg.get("redirect_uri") or f"{origin_base_url.rstrip('/')}/api/auth/feishu/callback").strip()
    if not verify_oauth_state(state, redirect_uri):
        return None, "飞书 OAuth2 state 签名校验失败或已过期，请重新发起登录"

    feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
    allowed_tenant = (cfg.get("allowed_tenant_key") or "").strip()
    default_role = cfg.get("default_role") or "operator"

    try:
        with httpx.Client(timeout=15) as client:
            # Step 1: Obtain internal app_access_token
            app_tok_resp = client.post(
                f"{feishu_base}/open-apis/auth/v3/app_access_token/internal",
                json={"app_id": app_id, "app_secret": app_secret},
            ).json()
            if app_tok_resp.get("code") != 0:
                return None, f"获取飞书应用凭证失败: {app_tok_resp.get('msg')}"
            app_access_token = app_tok_resp["app_access_token"]

            # Step 2: Exchange authorization code for user access_token (OIDC v1)
            user_tok_resp = client.post(
                f"{feishu_base}/open-apis/authen/v1/oidc/access_token",
                headers={"Authorization": f"Bearer {app_access_token}"},
                json={"grant_type": "authorization_code", "code": code},
            ).json()
            if user_tok_resp.get("code") != 0:
                return None, f"换取飞书用户令牌失败: {user_tok_resp.get('msg')}"
            user_access_token = (user_tok_resp.get("data") or {}).get("access_token")

            # Step 3: Fetch authenticated Feishu employee profile
            prof_resp = client.get(
                f"{feishu_base}/open-apis/authen/v1/user_info",
                headers={"Authorization": f"Bearer {user_access_token}"},
            ).json()
            if prof_resp.get("code") != 0:
                return None, f"读取飞书员工信息失败: {prof_resp.get('msg')}"

            u_data = prof_resp.get("data") or {}
            tenant_key = (u_data.get("tenant_key") or "").strip()
            if allowed_tenant and tenant_key != allowed_tenant:
                return None, f"企业租户校验拒绝：非授权飞书组织 ({tenant_key})"

            open_id = (u_data.get("open_id") or "").strip()
            name = (u_data.get("name") or u_data.get("en_name") or "飞书用户").strip()
            email = (u_data.get("enterprise_email") or u_data.get("email") or "").strip()
            uname = email.split("@")[0] if email else f"fs_{open_id[-8:]}"

            return _upsert_external_user(
                username=uname,
                display_name=name,
                email=email,
                auth_source="feishu",
                external_id=open_id,
                suggested_role=default_role,
                promote_admin=False,
            )
    except Exception as exc:
        return None, f"飞书 SSO 通信异常: {exc}"
