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
import re
import secrets
import ssl
import time
from typing import Any, Dict, List, Optional, Set, Tuple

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

    # Ensure any previously disabled identity sources have their stale directory data cleaned up on startup
    active_srcs = get_active_directory_sources()
    for src in ("ad", "feishu"):
        if src not in active_srcs:
            purge_directory_source_data(src)


def normalize_person_name(raw_name: str) -> str:
    """
    Normalize a person's display name for smart cross-directory matching:
    - Strip parenthetical remarks: '张三（研发中心）' / '张三(0123)' -> '张三'
    - Strip trailing employee/homonym digits on Chinese names: '张三1' / '张三02' -> '张三'
    - Collapse whitespace
    """
    s = (raw_name or "").strip()
    if not s:
        return ""
    s = re.sub(r"[\(（\[【][^\)）\]】]*[\)）\]】]", "", s).strip()
    s = re.sub(r"^([\u4e00-\u9fa5·]{2,8})[-_\s]*\d+$", r"\1", s).strip()
    s = re.sub(r"\s+", " ", s)
    return s


def serialize_user(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d.pop("password_hash", None)
    has_totp_secret = bool(d.pop("totp_secret_enc", ""))
    d["enabled"] = bool(d.get("enabled"))
    d["totp_enabled"] = bool(d.get("totp_enabled")) and has_totp_secret
    raw_mode = (d.get("mfa_mode") or "none").strip().lower()
    if raw_mode not in ("none", "feishu_bot", "totp"):
        raw_mode = "none"
    if raw_mode == "none" and d["totp_enabled"]:
        raw_mode = "totp"
    elif raw_mode == "totp" and not d["totp_enabled"]:
        raw_mode = "none"
    d["mfa_mode"] = raw_mode
    d["feishu_target_name"] = d.get("feishu_target_name") or ""
    d["feishu_open_id"] = d.get("feishu_open_id") or ""
    d["permissions"] = get_role_permissions(d.get("role") or "auditor")
    return d


def serialize_directory_user(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d.pop("portal_password_hash", None)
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


# -------------------- 2. Enterprise Org Hierarchy & Personnel Sync (AD & Feishu) --------------------

def _upsert_department(
    *,
    identity_source: str,
    dept_key: str,
    name: str,
    parent_key: str = "",
    full_path: str = "",
    order_no: int = 0,
    external_dn: str = "",
) -> None:
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO directory_departments (
                identity_source, dept_key, name, parent_key, full_path, order_no, external_dn, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_source, dept_key) DO UPDATE SET
                name = excluded.name,
                parent_key = excluded.parent_key,
                full_path = excluded.full_path,
                order_no = excluded.order_no,
                external_dn = CASE WHEN excluded.external_dn != '' THEN excluded.external_dn ELSE directory_departments.external_dn END,
                updated_at = excluded.updated_at
            """,
            (identity_source, dept_key, name, parent_key, full_path or name, order_no, external_dn, now),
        )
        conn.commit()
    finally:
        conn.close()


def _purge_stale_departments(identity_source: str, active_keys: Set[str]) -> None:
    if not active_keys:
        return
    conn = get_conn()
    try:
        existing_rows = conn.execute(
            "SELECT dept_key FROM directory_departments WHERE identity_source = ?",
            (identity_source,),
        ).fetchall()
        stale = [r["dept_key"] for r in existing_rows if r["dept_key"] not in active_keys]
        for idx in range(0, len(stale), 400):
            chunk = stale[idx : idx + 400]
            placeholders = ",".join("?" for _ in chunk)
            conn.execute(
                f"DELETE FROM directory_departments WHERE identity_source = ? AND dept_key IN ({placeholders})",
                (identity_source, *chunk),
            )
        if stale:
            conn.commit()
    finally:
        conn.close()


def ensure_manual_department_hierarchy(identity_source: str, department_text: str) -> Tuple[str, str]:
    """Ensure slash-delimited department hierarchy nodes exist and return (leaf_dept_key, full_path)."""
    src = (identity_source or "manual").strip().lower()
    raw = (department_text or "").strip()
    root_names = {"ad": "AD 域组织架构", "feishu": "飞书企业组织", "manual": "自建组织目录"}
    root_key = f"{src}:root"
    root_label = root_names.get(src, "企业组织")
    _upsert_department(identity_source=src, dept_key=root_key, name=root_label, parent_key="", full_path=root_label, order_no=0)

    if not raw:
        return root_key, root_label

    parts = [p.strip() for p in re.split(r"[\\/＞>]+", raw) if p.strip()]
    if not parts:
        return root_key, root_label

    parent_k = root_key
    acc_segments: List[str] = []
    full_labels: List[str] = [root_label]
    for idx, seg in enumerate(parts):
        acc_segments.append(seg)
        cur_k = f"{src}:path:{'/'.join(acc_segments)}"
        full_labels.append(seg)
        cur_full = " / ".join(full_labels)
        _upsert_department(
            identity_source=src,
            dept_key=cur_k,
            name=seg,
            parent_key=parent_k,
            full_path=cur_full,
            order_no=idx + 1,
        )
        parent_k = cur_k
    return parent_k, " / ".join(full_labels)


def _domain_label_from_base_dn(base_dn: str) -> str:
    dcs = [m.group(1).strip() for m in re.finditer(r"DC\s*=\s*([^,]+)", base_dn or "", re.I)]
    return ".".join(dcs) if dcs else (base_dn.strip() or "AD Domain")


def _register_ad_dn_hierarchy(
    dn: str,
    base_dn: str,
    dept_attr: str,
    seen_keys: Set[str],
) -> Tuple[str, str, str]:
    """
    Build exact AD Organizational Unit (OU) + Department chain from an LDAP Distinguished Name.
    Returns (leaf_dept_name, leaf_dept_key, leaf_full_path).
    """
    root_name = _domain_label_from_base_dn(base_dn)
    root_key = "ad:root"
    _upsert_department(
        identity_source="ad",
        dept_key=root_key,
        name=root_name,
        parent_key="",
        full_path=root_name,
        order_no=0,
        external_dn=base_dn,
    )
    seen_keys.add(root_key)

    rdns = re.findall(r"(OU|CN|DC)\s*=\s*([^,]+)", dn or "", re.I)
    # LDAP DNs list leaf first (e.g. CN=User,OU=NetOps,OU=Tech,DC=example,DC=com) -> reverse OUs for top-down tree
    ous_top_down = [val.strip() for kind, val in reversed(rdns) if kind.upper() == "OU" and val.strip()]

    parent_k = root_key
    path_labels = [root_name]
    ou_acc: List[str] = []
    for idx, ou_name in enumerate(ous_top_down):
        ou_acc.append(ou_name)
        cur_k = f"ad:ou:{'/'.join(ou_acc)}"
        path_labels.append(ou_name)
        _upsert_department(
            identity_source="ad",
            dept_key=cur_k,
            name=ou_name,
            parent_key=parent_k,
            full_path=" / ".join(path_labels),
            order_no=idx + 1,
            external_dn=dn if idx == len(ous_top_down) - 1 and not dn.upper().startswith("CN=") else "",
        )
        seen_keys.add(cur_k)
        parent_k = cur_k

    dept_segs = [s.strip() for s in re.split(r"[\\/＞>]+", dept_attr or "") if s.strip()]
    for idx, d_seg in enumerate(dept_segs):
        if path_labels and path_labels[-1].lower() == d_seg.lower():
            continue
        ou_acc.append(d_seg)
        cur_k = f"ad:ou:{'/'.join(ou_acc)}"
        path_labels.append(d_seg)
        _upsert_department(
            identity_source="ad",
            dept_key=cur_k,
            name=d_seg,
            parent_key=parent_k,
            full_path=" / ".join(path_labels),
            order_no=len(ous_top_down) + idx + 1,
        )
        seen_keys.add(cur_k)
        parent_k = cur_k

    leaf_name = path_labels[-1] if len(path_labels) > 1 else (dept_attr.strip() or root_name)
    return leaf_name, parent_k, " / ".join(path_labels)


def _upsert_directory_person(
    *,
    username: str,
    display_name: str,
    email: str,
    department: str,
    dept_key: str = "",
    dept_full_path: str = "",
    identity_source: str,
    external_id: str = "",
    feishu_open_id: str = "",
    default_risk: str = "L1",
) -> str:
    """
    Insert or update a synced AD/Feishu employee into directory_users.
    Existing asset & MCP tool grants configured by admin are strictly preserved,
    while organizational department placement stays synchronized with upstream identity source!
    """
    now = utc_now_iso()
    conn = get_conn()
    try:
        existing = conn.execute(
            "SELECT id, display_name, email, department, dept_key, dept_full_path, external_id, feishu_open_id FROM directory_users WHERE username = ? AND identity_source = ?",
            (username, identity_source),
        ).fetchone()

        if existing:
            conn.execute(
                """
                UPDATE directory_users SET
                    display_name = ?, email = ?, department = ?,
                    dept_key = ?, dept_full_path = ?,
                    external_id = ?, feishu_open_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    display_name or existing["display_name"],
                    email or existing["email"],
                    department if department != "" else existing["department"],
                    dept_key or existing["dept_key"],
                    dept_full_path or existing["dept_full_path"],
                    external_id or existing["external_id"],
                    feishu_open_id or existing["feishu_open_id"],
                    now,
                    existing["id"],
                ),
            )
            conn.commit()
            return "updated"

        conn.execute(
            """
            INSERT INTO directory_users (
                username, display_name, email, department, dept_key, dept_full_path, identity_source,
                external_id, feishu_open_id, verify_mode, max_risk_level,
                allowed_mcp_tools, allowed_zones, allowed_asset_ids, allowed_skill_categories,
                enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', ?, '["bastion_list_assets","bastion_list_skills","bastion_get_skill"]', '[]', '[]', '["*"]', 1, ?, ?)
            """,
            (
                username,
                display_name or username,
                email or "",
                department or "",
                dept_key or "",
                dept_full_path or "",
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
            conn = Connection(
                server,
                user=bind_dn,
                password=bind_pw,
                authentication=SIMPLE,
                auto_bind=True,
                auto_referrals=False,
                receive_timeout=8,
            )
        else:
            conn = Connection(server, auto_bind=True, auto_referrals=False, receive_timeout=8)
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


def _ldap_paged_search(
    conn: Connection,
    *,
    search_base: str,
    search_filter: str,
    attributes: List[str],
    page_size: int = 500,
) -> Tuple[List[Any], int]:
    """
    Execute RFC 2696 LDAP Simple Paged Results search (`1.2.840.113556.1.4.319`) so Active Directory
    Domain Controllers with `MaxPageSize=1000` return ALL 6,000+ / 50,000+ entries cleanly across pages.
    Remains 100% compatible with unit-test MagicMock connections.
    """
    all_entries: List[Any] = []
    cookie: Any = None
    pages = 0
    while pages < 500:
        pages += 1
        conn.search(
            search_base=search_base,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=attributes,
            paged_size=page_size,
            paged_cookie=cookie,
            size_limit=0,
        )
        batch = [e for e in (conn.entries or []) if hasattr(e, "entry_dn")]
        all_entries.extend(batch)

        res_dict = conn.result if isinstance(getattr(conn, "result", None), dict) else {}
        controls = res_dict.get("controls") if isinstance(res_dict, dict) else None
        pg_ctrl = controls.get("1.2.840.113556.1.4.319") if isinstance(controls, dict) else None
        pg_val = pg_ctrl.get("value") if isinstance(pg_ctrl, dict) else None
        cookie = pg_val.get("cookie") if isinstance(pg_val, dict) else None
        if not cookie:
            break
    return all_entries, pages


def _collect_ad_dn_hierarchy_in_memory(
    dn: str,
    base_dn: str,
    dept_attr: str,
    root_name: str,
    dept_map: Dict[str, Dict[str, Any]],
) -> Tuple[str, str, str]:
    """
    Parse LDAP Distinguished Name (OU chain) + department attribute in memory without per-row DB fsyncs.
    Deduplicates repeated ancestor labels so multi-level AD trees stay crisp and clean.
    """
    root_key = "ad:root"
    rdns = re.findall(r"(OU|CN|DC)\s*=\s*([^,]+)", dn or "", re.I)
    ous_top_down = [val.strip() for kind, val in reversed(rdns) if kind.upper() == "OU" and val.strip()]

    # Strip ancestor OUs strictly above the configured BaseDN so the org tree starts cleanly at BaseDN
    base_rdns = re.findall(r"(OU|CN|DC)\s*=\s*([^,]+)", base_dn or "", re.I)
    base_ous = [val.strip() for kind, val in reversed(base_rdns) if kind.upper() == "OU" and val.strip()]
    if len(base_ous) >= 2:
        above_prefix = [x.lower() for x in base_ous[:-1]]
        if len(ous_top_down) >= len(above_prefix) and [x.lower() for x in ous_top_down[: len(above_prefix)]] == above_prefix:
            ous_top_down = ous_top_down[len(above_prefix) :]

    parent_k = root_key
    path_labels = [root_name]
    ou_acc: List[str] = []
    for idx, ou_name in enumerate(ous_top_down):
        ou_acc.append(ou_name)
        cur_k = f"ad:ou:{'/'.join(ou_acc)}"
        path_labels.append(ou_name)
        ext_dn = dn if idx == len(ous_top_down) - 1 and not (dn or "").upper().startswith("CN=") else ""
        existing_node = dept_map.get(cur_k)
        if not existing_node:
            dept_map[cur_k] = {
                "dept_key": cur_k,
                "name": ou_name,
                "parent_key": parent_k,
                "full_path": " / ".join(path_labels),
                "order_no": idx + 1,
                "external_dn": ext_dn,
            }
        elif ext_dn and not existing_node["external_dn"]:
            existing_node["external_dn"] = ext_dn
        parent_k = cur_k

    dept_segs = [s.strip() for s in re.split(r"[\\/＞>]+", dept_attr or "") if s.strip()]
    for idx, d_seg in enumerate(dept_segs):
        # Skip if segment already appears anywhere in the OU ancestor chain
        if any(p.lower() == d_seg.lower() for p in path_labels):
            continue
        ou_acc.append(d_seg)
        cur_k = f"ad:ou:{'/'.join(ou_acc)}"
        path_labels.append(d_seg)
        if cur_k not in dept_map:
            dept_map[cur_k] = {
                "dept_key": cur_k,
                "name": d_seg,
                "parent_key": parent_k,
                "full_path": " / ".join(path_labels),
                "order_no": len(ous_top_down) + idx + 1,
                "external_dn": "",
            }
        parent_k = cur_k

    leaf_name = path_labels[-1] if len(path_labels) > 1 else (dept_attr.strip() or root_name)
    return leaf_name, parent_k, " / ".join(path_labels)


def sync_ad_directory_users() -> Dict[str, Any]:
    """
    Pull ALL organizational units (OU hierarchy) + ALL enterprise personnel (6,000+ / 50,000+)
    from Active Directory using RFC 2696 Paged Search and single-transaction SQLite batching.
    """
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
    safe_risk = default_risk if default_risk in ("L1", "L2", "L3") else "L1"

    if not base_dn:
        raise ValueError("缺少 AD Base DN 配置")

    root_name = _domain_label_from_base_dn(base_dn)
    dept_map: Dict[str, Dict[str, Any]] = {
        "ad:root": {
            "dept_key": "ad:root",
            "name": root_name,
            "parent_key": "",
            "full_path": root_name,
            "order_no": 0,
            "external_dn": base_dn,
        }
    }

    server = _build_ldap_server(cfg)
    conn = Connection(
        server,
        user=bind_dn or None,
        password=bind_pw or None,
        authentication=SIMPLE if bind_dn else None,
        auto_bind=True,
        auto_referrals=False,
        receive_timeout=30,
    )
    try:
        # 1. Paged sync of all AD Organizational Units (OUs)
        ou_pages = 0
        try:
            ou_entries, ou_pages = _ldap_paged_search(
                conn,
                search_base=base_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["ou", "description", "distinguishedName"],
                page_size=500,
            )
            for ou_ent in ou_entries:
                ou_val = str(getattr(ou_ent, "ou", "") or "").strip()
                sam_probe = str(getattr(ou_ent, "sAMAccountName", "") or "").strip()
                if ou_val and not sam_probe:
                    _collect_ad_dn_hierarchy_in_memory(str(ou_ent.entry_dn), base_dn, "", root_name, dept_map)
        except Exception:
            pass

        # 2. Paged sync of ALL AD Personnel (no 1,000 MaxPageSize cap!)
        # Automatically exclude AD computer objects if filter doesn't already filter them out
        effective_user_filter = sync_filter
        if "objectclass=computer" not in sync_filter.lower() and sync_filter.startswith("(") and sync_filter.endswith(")"):
            effective_user_filter = f"(&{sync_filter}(!(objectClass=computer)))"

        user_entries, user_pages = _ldap_paged_search(
            conn,
            search_base=base_dn,
            search_filter=effective_user_filter,
            attributes=[
                "sAMAccountName",
                "userPrincipalName",
                "displayName",
                "cn",
                "mail",
                "department",
                "distinguishedName",
            ],
            page_size=500,
        )
    finally:
        conn.unbind()

    # 3. Prepare personnel records in memory and flush via a SINGLE SQLite transaction (<0.3s for 6,000+ rows)
    parsed_users: Dict[str, Dict[str, str]] = {}
    for ent in user_entries:
        sam = str(getattr(ent, "sAMAccountName", "") or "").strip()
        upn = str(getattr(ent, "userPrincipalName", "") or "").strip()
        uname = sam or (upn.split("@")[0] if upn else "")
        if not uname or uname.endswith("$"):
            continue
        disp = str(getattr(ent, "displayName", "") or getattr(ent, "cn", "") or uname).strip()
        mail = str(getattr(ent, "mail", "") or upn or "").strip()
        dept_raw = str(getattr(ent, "department", "") or "").strip()
        dn = str(ent.entry_dn)
        leaf_dept, leaf_key, leaf_full = _collect_ad_dn_hierarchy_in_memory(dn, base_dn, dept_raw, root_name, dept_map)
        parsed_users[uname.lower()] = {
            "username": uname,
            "display_name": disp,
            "email": mail,
            "department": dept_raw or leaf_dept,
            "dept_key": leaf_key,
            "dept_full_path": leaf_full,
            "external_id": dn,
        }

    now = utc_now_iso()
    created_cnt = 0
    updated_cnt = 0
    db_conn = get_conn()
    try:
        existing_rows = db_conn.execute(
            """
            SELECT id, username, display_name, email, department, dept_key, dept_full_path, external_id
            FROM directory_users WHERE identity_source = 'ad'
            """
        ).fetchall()
        existing_map = {r["username"].lower(): dict(r) for r in existing_rows}

        dept_params = [
            (
                "ad",
                d["dept_key"],
                d["name"],
                d["parent_key"],
                d["full_path"],
                d["order_no"],
                d["external_dn"],
                now,
            )
            for d in dept_map.values()
        ]
        db_conn.executemany(
            """
            INSERT INTO directory_departments (
                identity_source, dept_key, name, parent_key, full_path, order_no, external_dn, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_source, dept_key) DO UPDATE SET
                name = excluded.name,
                parent_key = excluded.parent_key,
                full_path = excluded.full_path,
                order_no = excluded.order_no,
                external_dn = CASE WHEN excluded.external_dn != '' THEN excluded.external_dn ELSE directory_departments.external_dn END,
                updated_at = excluded.updated_at
            """,
            dept_params,
        )

        to_insert = []
        to_update = []
        default_tools_json = '["bastion_list_assets","bastion_list_skills","bastion_get_skill"]'
        for ukey, u in parsed_users.items():
            ex = existing_map.get(ukey)
            if ex:
                updated_cnt += 1
                to_update.append(
                    (
                        u["display_name"] or ex["display_name"],
                        u["email"] or ex["email"],
                        u["department"] if u["department"] != "" else ex["department"],
                        u["dept_key"] or ex["dept_key"],
                        u["dept_full_path"] or ex["dept_full_path"],
                        u["external_id"] or ex["external_id"],
                        now,
                        ex["id"],
                    )
                )
            else:
                created_cnt += 1
                to_insert.append(
                    (
                        u["username"],
                        u["display_name"] or u["username"],
                        u["email"],
                        u["department"],
                        u["dept_key"],
                        u["dept_full_path"],
                        "ad",
                        u["external_id"],
                        "",
                        safe_risk,
                        default_tools_json,
                        now,
                        now,
                    )
                )

        if to_update:
            db_conn.executemany(
                """
                UPDATE directory_users SET
                    display_name = ?, email = ?, department = ?,
                    dept_key = ?, dept_full_path = ?, external_id = ?, updated_at = ?
                WHERE id = ?
                """,
                to_update,
            )
        if to_insert:
            db_conn.executemany(
                """
                INSERT INTO directory_users (
                    username, display_name, email, department, dept_key, dept_full_path, identity_source,
                    external_id, feishu_open_id, verify_mode, max_risk_level,
                    allowed_mcp_tools, allowed_zones, allowed_asset_ids, allowed_skill_categories,
                    enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', ?, ?, '[]', '[]', '["*"]', 1, ?, ?)
                """,
                to_insert,
            )

        # Purge stale/out-of-scope AD users no longer present under the configured BaseDN / sync_filter
        stale_user_ids = [
            ex["id"] for ukey, ex in existing_map.items() if ukey not in parsed_users
        ]
        removed_cnt = len(stale_user_ids)
        for idx in range(0, len(stale_user_ids), 400):
            chunk = stale_user_ids[idx : idx + 400]
            ph = ",".join("?" for _ in chunk)
            db_conn.execute(f"DELETE FROM directory_users WHERE id IN ({ph})", chunk)

        db_conn.commit()
    finally:
        db_conn.close()

    seen_ad_keys = set(dept_map.keys())
    _purge_stale_departments("ad", seen_ad_keys)
    return {
        "synced_total": created_cnt + updated_cnt,
        "created": created_cnt,
        "updated": updated_cnt,
        "removed": removed_cnt,
        "departments_synced": len(seen_ad_keys),
        "ldap_pages_fetched": user_pages + ou_pages,
    }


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
            c = Connection(server, user=principal, password=password, authentication=NTLM, auto_bind=True, auto_referrals=False, receive_timeout=10)
            c.unbind()
        elif auth_mode == "upn_direct":
            suffix = (cfg.get("upn_suffix") or "").strip()
            if suffix and not suffix.startswith("@"):
                suffix = "@" + suffix
            upn = raw_user if "@" in raw_user else f"{short_user}{suffix}"
            c = Connection(server, user=upn, password=password, authentication=SIMPLE, auto_bind=True, auto_referrals=False, receive_timeout=10)
            c.unbind()
        else:
            bind_dn = (cfg.get("bind_dn") or "").strip()
            bind_pw = sec.get("bind_password") or ""
            svc = Connection(server, user=bind_dn, password=bind_pw, authentication=SIMPLE, auto_bind=True, auto_referrals=False, receive_timeout=10)
            filter_tpl = cfg.get("user_filter") or "(|(sAMAccountName={username})(userPrincipalName={username}))"
            base_flt = filter_tpl.replace("{username}", safe_user)
            if "@" in raw_user:
                raw_safe = escape_filter_chars(raw_user)
                search_flt = f"(|{base_flt}(userPrincipalName={raw_safe})(mail={raw_safe}))"
            else:
                search_flt = base_flt
            svc.search(search_base=base_dn, search_filter=search_flt, attributes=["distinguishedName", "sAMAccountName"])
            if not svc.entries:
                svc.unbind()
                return None, f"AD 目录中未找到员工 [{raw_user}]"
            user_dn = str(svc.entries[0].entry_dn)
            found_sam = str(getattr(svc.entries[0], "sAMAccountName", "") or "").strip()
            svc.unbind()

            uc = Connection(server, user=user_dn, password=password, authentication=SIMPLE, auto_bind=True, auto_referrals=False, receive_timeout=10)
            uc.unbind()
            if found_sam:
                short_user = found_sam

        matched = resolve_directory_user(short_user) or resolve_directory_user(raw_user)
        if not matched:
            return None, f"AD 凭据正确，但员工 [{short_user}] 尚未同步至堡垒机人员目录"
        return matched, ""
    except Exception as exc:
        return None, f"AD 员工身份核验失败: {exc}"


def _feishu_dept_id_type(did: str) -> str:
    d = (did or "").strip()
    if not d or d == "0" or d.startswith(("od-", "od_")):
        return "open_department_id"
    return "department_id"


def fetch_feishu_org_and_users(
    client: httpx.Client,
    feishu_base: str,
    tenant_token: str,
    root_dept_id: str = "0",
    root_label: str = "飞书企业组织",
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], str]:
    """
    Crawl Feishu Contact v3 departments and users with automatic `/contact/v3/scopes` fallback
    when the app is not granted root department `0` authority (`no dept authority error`).
    Returns (dept_meta, user_items, used_root_key_id).
    """
    auth_hdr = {"Authorization": f"Bearer {tenant_token}"}
    root_did = (root_dept_id or "0").strip() or "0"
    init_root_name = root_label
    if root_did != "0":
        try:
            rmeta = client.get(
                f"{feishu_base}/open-apis/contact/v3/departments/{root_did}",
                params={"department_id_type": _feishu_dept_id_type(root_did)},
                headers=auth_hdr,
            ).json()
            if rmeta.get("code") == 0:
                d_obj = (rmeta.get("data") or {}).get("department") or {}
                if d_obj.get("name"):
                    init_root_name = str(d_obj["name"]).strip()
        except Exception:
            pass

    dept_meta: Dict[str, Dict[str, Any]] = {
        root_did: {"key": f"fs:{root_did}", "name": init_root_name, "parent_id": "", "order": 0}
    }

    def _collect_children(parent_did: str) -> Tuple[bool, str]:
        dept_page_tok = ""
        last_err = ""
        ok_flag = True
        d_type = _feishu_dept_id_type(parent_did)
        try:
            while True:
                d_params: Dict[str, Any] = {
                    "fetch_child": "true",
                    "page_size": 50,
                    "department_id_type": d_type,
                }
                if dept_page_tok:
                    d_params["page_token"] = dept_page_tok
                d_resp = client.get(
                    f"{feishu_base}/open-apis/contact/v3/departments/{parent_did}/children",
                    params=d_params,
                    headers=auth_hdr,
                ).json()
                if d_resp.get("code") != 0:
                    ok_flag = False
                    last_err = str(d_resp.get("msg") or d_resp.get("code") or "")
                    break
                d_data = d_resp.get("data") or {}
                found_dept_item = False
                for ditem in d_data.get("items") or []:
                    od_id = str(ditem.get("open_department_id") or ditem.get("department_id") or "").strip()
                    if not od_id or ("user_id" in ditem and "parent_department_id" not in ditem) or (
                        "open_id" in ditem and "parent_department_id" not in ditem
                    ):
                        continue
                    found_dept_item = True
                    p_id = str(ditem.get("parent_department_id") or parent_did).strip()
                    d_name = str(ditem.get("name") or od_id).strip()
                    try:
                        d_ord = int(ditem.get("order") or 0)
                    except Exception:
                        d_ord = 0
                    dept_meta[od_id] = {
                        "key": f"fs:{od_id}",
                        "name": d_name,
                        "parent_id": p_id,
                        "order": d_ord,
                    }
                if not found_dept_item or not d_data.get("has_more"):
                    break
                dept_page_tok = d_data.get("page_token") or ""
        except Exception as exc:
            ok_flag = False
            last_err = str(exc)
        return ok_flag, last_err

    root_child_ok, root_child_err = _collect_children(root_did)
    query_dept_ids: List[str] = list(dept_meta.keys())
    extra_scope_user_ids: List[str] = []

    # Fallback: query `/contact/v3/scopes` if root department children call lacked authority
    if not root_child_ok:
        scope_dept_ids: List[str] = []
        s_page_tok = ""
        try:
            while True:
                s_params: Dict[str, Any] = {
                    "department_id_type": "open_department_id",
                    "user_id_type": "open_id",
                    "page_size": 50,
                }
                if s_page_tok:
                    s_params["page_token"] = s_page_tok
                s_resp = client.get(
                    f"{feishu_base}/open-apis/contact/v3/scopes",
                    params=s_params,
                    headers=auth_hdr,
                ).json()
                if s_resp.get("code") != 0:
                    break
                s_data = s_resp.get("data") or {}
                for sd in s_data.get("department_ids") or []:
                    sd_s = str(sd).strip()
                    if sd_s and sd_s not in scope_dept_ids:
                        scope_dept_ids.append(sd_s)
                for su in s_data.get("user_ids") or []:
                    su_s = str(su).strip()
                    if su_s and su_s not in extra_scope_user_ids:
                        extra_scope_user_ids.append(su_s)
                if not s_data.get("has_more"):
                    break
                s_page_tok = s_data.get("page_token") or ""
        except Exception:
            pass

        if scope_dept_ids or extra_scope_user_ids:
            # Fetch metadata & children for every explicitly authorized department
            for sd in scope_dept_ids:
                if sd not in dept_meta:
                    d_name = sd
                    p_id = ""
                    try:
                        meta_r = client.get(
                            f"{feishu_base}/open-apis/contact/v3/departments/{sd}",
                            params={"department_id_type": _feishu_dept_id_type(sd)},
                            headers=auth_hdr,
                        ).json()
                        if meta_r.get("code") == 0:
                            dept_obj = (meta_r.get("data") or {}).get("department") or {}
                            d_name = str(dept_obj.get("name") or sd).strip()
                            raw_pid = str(dept_obj.get("parent_department_id") or "").strip()
                            p_id = raw_pid if raw_pid in scope_dept_ids else ""
                    except Exception:
                        pass
                    dept_meta[sd] = {"key": f"fs:{sd}", "name": d_name, "parent_id": p_id, "order": 1}
                _collect_children(sd)
            # Query authorized departments instead of unauthorized root_did
            query_dept_ids = [d for d in dept_meta.keys() if d != root_did] or list(dept_meta.keys())

    # Fetch users across all target departments
    users_by_oid: Dict[str, Dict[str, Any]] = {}
    first_dept_err = ""
    for q_did in query_dept_ids:
        page_token = ""
        d_type = _feishu_dept_id_type(q_did)
        while True:
            params: Dict[str, Any] = {
                "department_id": q_did,
                "department_id_type": d_type,
                "user_id_type": "open_id",
                "page_size": 50,
            }
            if page_token:
                params["page_token"] = page_token
            u_resp = client.get(
                f"{feishu_base}/open-apis/contact/v3/users/find_by_department",
                params=params,
                headers=auth_hdr,
            ).json()
            if u_resp.get("code") != 0 or not isinstance(u_resp.get("data"), dict):
                u_resp = client.get(
                    f"{feishu_base}/open-apis/contact/v3/users",
                    params=params,
                    headers=auth_hdr,
                ).json()
            if u_resp.get("code") != 0:
                if not first_dept_err:
                    first_dept_err = str(u_resp.get("msg") or u_resp.get("code") or "")
                break

            data = u_resp.get("data") or {}
            for item in data.get("items") or []:
                oid = str(item.get("open_id") or "").strip()
                uid = str(item.get("user_id") or "").strip()
                key = oid or uid or str(item.get("email") or "").strip()
                if not key:
                    continue
                item_copy = dict(item)
                item_copy["_queried_dept_id"] = q_did
                users_by_oid[key] = item_copy
            if not data.get("has_more"):
                break
            page_token = data.get("page_token") or ""

    # Fetch individually scoped users (if app scope only grants specific users without whole departments)
    for su in extra_scope_user_ids:
        if su in users_by_oid:
            continue
        try:
            ur = client.get(
                f"{feishu_base}/open-apis/contact/v3/users/{su}",
                params={"user_id_type": "open_id"},
                headers=auth_hdr,
            ).json()
            if ur.get("code") == 0:
                uobj = (ur.get("data") or {}).get("user") or {}
                oid = str(uobj.get("open_id") or su).strip()
                if oid:
                    u_depts = [str(x).strip() for x in (uobj.get("department_ids") or []) if str(x).strip()]
                    matched_d = next((d for d in reversed(u_depts) if d in dept_meta and d != root_did), "")
                    u_copy = dict(uobj)
                    u_copy["_queried_dept_id"] = matched_d or root_did
                    users_by_oid[oid] = u_copy
        except Exception:
            pass

    if not users_by_oid and (first_dept_err or (not root_child_ok and root_child_err)):
        err_msg = first_dept_err or root_child_err
        if "authority" in err_msg.lower():
            raise ValueError(
                f"读取飞书通讯录失败 ({err_msg})：当前飞书应用无权访问部门 [{root_did}] 且通讯录授权范围为空。"
                "请在飞书开放平台「权限管理 → 数据权限/通讯录权限范围」设为「全部员工」（或指定授权部门）并重新发布应用版本后重试。"
            )
        raise ValueError(f"读取飞书通讯录成员失败: {err_msg}")

    # If root_did ('0') was unauthorized and no user actually belongs to it, drop the dummy '0' root
    # so the highest readable department(s) become the true top-level root(s) of the org tree!
    used_root_did = root_did
    if not root_child_ok and root_did == "0" and len(dept_meta) > 1:
        has_root_users = any(u.get("_queried_dept_id") == "0" for u in users_by_oid.values())
        if not has_root_users:
            dept_meta.pop("0", None)
            used_root_did = next(iter(dept_meta.keys()))

    return dept_meta, list(users_by_oid.values()), used_root_did


def sync_feishu_directory_users() -> Dict[str, Any]:
    """Pull Feishu Contact v3 Department Hierarchy (`contact/v3/departments`) + Personnel (`contact/v3/users`)."""
    settings = get_provider_settings("feishu", decrypt_secret=True)
    if not settings["enabled"]:
        raise ValueError("请先启用并保存飞书企业通讯录身份源配置")

    cfg = settings["config"]
    sec = settings["secrets"]
    app_id = (cfg.get("app_id") or "").strip()
    app_secret = (sec.get("app_secret") or "").strip()
    dept_id = (cfg.get("department_id") or "0").strip() or "0"
    feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
    default_risk = cfg.get("default_max_risk_level") or "L1"

    if not app_id or not app_secret:
        raise ValueError("缺少飞书应用 App ID 或 App Secret")

    root_key = f"fs:{dept_id}"
    root_label = "飞书企业组织"
    seen_fs_keys: Set[str] = set()

    with httpx.Client(timeout=20) as client:
        tok_resp = client.post(
            f"{feishu_base}/open-apis/auth/v3/tenant_access_token/internal",
            json={"app_id": app_id, "app_secret": app_secret},
        ).json()
        if tok_resp.get("code") != 0:
            raise ValueError(f"获取飞书 tenant_access_token 失败: {tok_resp.get('msg')}")
        tenant_token = tok_resp["tenant_access_token"]

        dept_meta, user_items, used_root_did = fetch_feishu_org_and_users(
            client=client,
            feishu_base=feishu_base,
            tenant_token=tenant_token,
            root_dept_id=dept_id,
            root_label=root_label,
        )

        def _compute_fs_full_path(did: str, visited: Optional[Set[str]] = None) -> str:
            vis = visited or set()
            if did in vis or did not in dept_meta:
                return root_label
            vis.add(did)
            node = dept_meta[did]
            pid = node["parent_id"]
            if not pid or pid == did or pid not in dept_meta:
                return node["name"]
            return f"{_compute_fs_full_path(pid, vis)} / {node['name']}"

        for did, meta in dept_meta.items():
            full_p = _compute_fs_full_path(did)
            meta["full_path"] = full_p
            pid = meta["parent_id"]
            p_key = "" if (not pid or pid == did or pid not in dept_meta) else dept_meta[pid]["key"]
            _upsert_department(
                identity_source="feishu",
                dept_key=meta["key"],
                name=meta["name"],
                parent_key=p_key,
                full_path=full_p,
                order_no=meta["order"],
                external_dn=did,
            )
            seen_fs_keys.add(meta["key"])

        created_cnt = 0
        updated_cnt = 0
        seen_users: Set[str] = set()

        for item in user_items:
            open_id = (item.get("open_id") or "").strip()
            user_id = (item.get("user_id") or "").strip()
            email = (item.get("enterprise_email") or item.get("email") or "").strip()
            name = (item.get("name") or item.get("en_name") or "飞书员工").strip()
            uname = (email.split("@")[0] if email else user_id or f"fs_{open_id[-8:]}").strip()
            if not uname or uname in seen_users:
                continue
            seen_users.add(uname)

            q_did = str(item.get("_queried_dept_id") or used_root_did)
            u_dept_ids = [str(x).strip() for x in (item.get("department_ids") or []) if str(x).strip()]
            chosen_did = q_did
            for cand_did in reversed(u_dept_ids):
                if cand_did in dept_meta:
                    chosen_did = cand_did
                    break
                elif cand_did:
                    d_label = str(item.get("department_name") or cand_did).strip()
                    dept_meta[cand_did] = {
                        "key": f"fs:{cand_did}",
                        "name": d_label,
                        "parent_id": used_root_did,
                        "order": 99,
                        "full_path": f"{root_label} / {d_label}",
                    }
                    _upsert_department(
                        identity_source="feishu",
                        dept_key=f"fs:{cand_did}",
                        name=d_label,
                        parent_key=root_key,
                        full_path=f"{root_label} / {d_label}",
                        order_no=99,
                        external_dn=cand_did,
                    )
                    seen_fs_keys.add(f"fs:{cand_did}")
                    chosen_did = cand_did
                    break

            d_node = dept_meta.get(chosen_did, dept_meta[used_root_did])
            res = _upsert_directory_person(
                username=uname,
                display_name=name,
                email=email,
                department=d_node["name"],
                dept_key=d_node["key"],
                dept_full_path=d_node.get("full_path", d_node["name"]),
                identity_source="feishu",
                external_id=user_id or open_id,
                feishu_open_id=open_id,
                default_risk=default_risk,
            )
            if res == "created":
                created_cnt += 1
            else:
                updated_cnt += 1

        _purge_stale_departments("feishu", seen_fs_keys)
        removed_cnt = 0
        if seen_users:
            c_fs = get_conn()
            try:
                existing_fs = c_fs.execute(
                    "SELECT id, username FROM directory_users WHERE identity_source = 'feishu'"
                ).fetchall()
                seen_lower = {u.lower() for u in seen_users}
                stale_fs_ids = [r["id"] for r in existing_fs if r["username"].lower() not in seen_lower]
                removed_cnt = len(stale_fs_ids)
                for idx in range(0, len(stale_fs_ids), 400):
                    chunk = stale_fs_ids[idx : idx + 400]
                    ph = ",".join("?" for _ in chunk)
                    c_fs.execute(f"DELETE FROM directory_users WHERE id IN ({ph})", chunk)
                if stale_fs_ids:
                    c_fs.commit()
            finally:
                c_fs.close()

        return {
            "synced_total": created_cnt + updated_cnt,
            "created": created_cnt,
            "updated": updated_cnt,
            "removed": removed_cnt,
            "departments_synced": len(seen_fs_keys),
        }


# -------------------- 3. User-to-MCP & Asset Authorization Matching --------------------

def get_directory_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM directory_users WHERE id = ? AND enabled = 1", (user_id,)).fetchone()
        return serialize_directory_user(row) if row else None
    finally:
        conn.close()


def _dedupe_same_person_candidates(candidates: List[Any]) -> List[Any]:
    """
    Collapse duplicate `directory_users` rows representing the SAME employee synced across
    multiple enabled identity sources (e.g. AD + Feishu sharing identical username, email, or open_id).
    """
    src_rank = {"ad": 1, "feishu": 2, "manual": 3}
    ordered = sorted(
        candidates,
        key=lambda r: (src_rank.get(str(r["identity_source"]).lower(), 9), r["id"]),
    )
    distinct: List[Any] = []
    for cand in ordered:
        c_user = (cand["username"] or "").strip().lower()
        c_mail = (cand["email"] or "").strip().lower()
        c_oid = (cand["feishu_open_id"] or "").strip()
        is_same = False
        for rep in distinct:
            r_user = (rep["username"] or "").strip().lower()
            r_mail = (rep["email"] or "").strip().lower()
            r_oid = (rep["feishu_open_id"] or "").strip()
            if (c_user and r_user and c_user == r_user) or (c_mail and r_mail and c_mail == r_mail) or (
                c_oid and r_oid and c_oid == r_oid
            ):
                is_same = True
                break
        if not is_same:
            distinct.append(cand)
    return distinct


def resolve_directory_user_with_reason(identifier: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Match an active directory_user (from currently enabled identity sources) by username, email,
    feishu_open_id, external_id, or display_name.
    Deduplicates the same person across AD + Feishu, and only blocks when genuinely distinct
    homonym employees share the same display_name.
    """
    ident = (identifier or "").strip()
    if not ident:
        return None, "人员标识不能为空"
    short = ident.split("\\")[-1].strip()
    active_sources = sorted(get_active_directory_sources())
    src_ph = ",".join("?" for _ in active_sources)

    conn = get_conn()
    try:
        row = conn.execute(
            f"""
            SELECT * FROM directory_users
            WHERE enabled = 1 AND identity_source IN ({src_ph}) AND (
                LOWER(username) = LOWER(?) OR
                LOWER(username) = LOWER(?) OR
                (email != '' AND LOWER(email) = LOWER(?)) OR
                (feishu_open_id != '' AND feishu_open_id = ?) OR
                (external_id != '' AND LOWER(external_id) = LOWER(?))
            )
            ORDER BY CASE identity_source WHEN 'ad' THEN 1 WHEN 'feishu' THEN 2 ELSE 3 END, id ASC
            LIMIT 1
            """,
            (*active_sources, ident, short, ident, ident, ident),
        ).fetchone()
        if row:
            conn.execute("UPDATE directory_users SET last_active_at = ? WHERE id = ?", (utc_now_iso(), row["id"]))
            conn.commit()
            return serialize_directory_user(row), ""

        # Fallback: match by exact or normalized display_name across active identity sources
        exact_name_rows = conn.execute(
            f"""
            SELECT * FROM directory_users
            WHERE enabled = 1 AND identity_source IN ({src_ph}) AND LOWER(display_name) = LOWER(?)
            ORDER BY id ASC
            """,
            (*active_sources, ident),
        ).fetchall()
        candidates = list(exact_name_rows)
        if not candidates:
            clean_ident = normalize_person_name(ident)
            if clean_ident:
                all_active = conn.execute(
                    f"""
                    SELECT * FROM directory_users
                    WHERE enabled = 1 AND identity_source IN ({src_ph}) AND display_name != ''
                    ORDER BY id ASC
                    """,
                    active_sources,
                ).fetchall()
                candidates = [
                    r for r in all_active if normalize_person_name(r["display_name"]).lower() == clean_ident.lower()
                ]

        distinct_people = _dedupe_same_person_candidates(candidates)
        if len(distinct_people) == 1:
            chosen = distinct_people[0]
            conn.execute("UPDATE directory_users SET last_active_at = ? WHERE id = ?", (utc_now_iso(), chosen["id"]))
            conn.commit()
            return serialize_directory_user(chosen), ""
        if len(distinct_people) > 1:
            dept_hints = "、".join(
                sorted({(r["department"] or r["username"]) for r in distinct_people})[:4]
            )
            return None, (
                f"企业授权目录存在 {len(distinct_people)} 名同名员工「{ident}」（涉及：{dept_hints}），"
                "为防止动态令牌误发，请改用精准的 AD 域账号（如 firstname.lastname）或企业邮箱"
            )
        return None, f"在企业授权人员目录中未找到已启用的员工 [{ident}]"
    finally:
        conn.close()


def resolve_directory_user(identifier: str) -> Optional[Dict[str, Any]]:
    """Match an active directory_user by username, email, feishu_open_id, external_id, or unique display_name."""
    u, _ = resolve_directory_user_with_reason(identifier)
    return u


def _parse_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    try:
        v = json.loads(raw or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []


def get_department_grant(identity_source: str, dept_key: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM directory_departments WHERE identity_source = ? AND dept_key = ?",
            (identity_source.strip().lower(), dept_key.strip()),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["allowed_mcp_tools"] = _parse_json_list(d.get("allowed_mcp_tools"))
        d["allowed_asset_ids"] = _parse_json_list(d.get("allowed_asset_ids"))
        d["allowed_zones"] = _parse_json_list(d.get("allowed_zones"))
        d["max_risk_level"] = (d.get("max_risk_level") or "").strip().upper()
        return d
    finally:
        conn.close()


def update_department_grant(
    *,
    identity_source: str,
    dept_key: str,
    allowed_mcp_tools: List[str],
    allowed_asset_ids: List[Any],
    allowed_zones: List[str],
    max_risk_level: str = "",
) -> Dict[str, Any]:
    src = identity_source.strip().lower()
    dk = dept_key.strip()
    rk = (max_risk_level or "").strip().upper()
    if rk and rk not in ("L1", "L2", "L3"):
        raise ValueError("部门最高风险等级仅支持留空或 L1 / L2 / L3")

    conn = get_conn()
    try:
        cur = conn.execute(
            """
            UPDATE directory_departments SET
                allowed_mcp_tools = ?,
                allowed_asset_ids = ?,
                allowed_zones = ?,
                max_risk_level = ?,
                updated_at = ?
            WHERE identity_source = ? AND dept_key = ?
            """,
            (
                json.dumps(allowed_mcp_tools or [], ensure_ascii=False),
                json.dumps(allowed_asset_ids or [], ensure_ascii=False),
                json.dumps(allowed_zones or [], ensure_ascii=False),
                rk,
                utc_now_iso(),
                src,
                dk,
            ),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise ValueError(f"未找到组织架构部门节点 [{src}:{dk}]")
    finally:
        conn.close()
    res = get_department_grant(src, dk)
    assert res is not None
    return res


def compute_effective_user_grants(dir_user: Dict[str, Any]) -> Dict[str, Any]:
    """
    Merge an employee's direct grants across linked active identity records (same username / email / feishu_open_id)
    with inherited grants from all ancestor departments, and automatically derive protocol gateway capabilities
    from authorized Device / Database / Business System assets.
    """
    risk_ord = {"L1": 1, "L2": 2, "L3": 3}
    ord_to_risk = {1: "L1", 2: "L2", 3: "L3"}

    direct_tools: List[str] = []
    direct_assets: List[str] = []
    direct_zones: List[str] = []
    eff_tools: List[str] = []
    eff_assets: List[str] = []
    eff_zones: List[str] = []
    inherited_depts: List[str] = []
    max_ord = risk_ord.get(str(dir_user.get("max_risk_level") or "L1").upper(), 1)

    active_sources = sorted(get_active_directory_sources())
    conn = get_conn()
    try:
        profiles: List[Dict[str, Any]] = [dir_user]
        uname = str(dir_user.get("username") or "").strip().lower()
        uemail = str(dir_user.get("email") or "").strip().lower()
        uoid = str(dir_user.get("feishu_open_id") or "").strip()
        uid = dir_user.get("id")

        match_clauses: List[str] = []
        match_params: List[Any] = []
        if uname:
            match_clauses.append("LOWER(username) = ?")
            match_params.append(uname)
        if uemail:
            match_clauses.append("(email != '' AND LOWER(email) = ?)")
            match_params.append(uemail)
        if uoid:
            match_clauses.append("(feishu_open_id != '' AND feishu_open_id = ?)")
            match_params.append(uoid)

        if active_sources and match_clauses:
            ph = ",".join("?" for _ in active_sources)
            sib_rows = conn.execute(
                f"""
                SELECT * FROM directory_users
                WHERE enabled = 1 AND identity_source IN ({ph})
                  AND ({' OR '.join(match_clauses)})
                """,
                (*active_sources, *match_params),
            ).fetchall()
            for sr in sib_rows:
                if uid is not None and sr["id"] == uid:
                    continue
                profiles.append(serialize_directory_user(sr))

        seen_dks: Set[Tuple[str, str]] = set()
        for prof in profiles:
            p_rk = str(prof.get("max_risk_level") or "L1").upper()
            if risk_ord.get(p_rk, 1) > max_ord:
                max_ord = risk_ord[p_rk]

            for t in (prof.get("allowed_mcp_tools") or []):
                ts = str(t)
                if ts not in direct_tools:
                    direct_tools.append(ts)
                if ts not in eff_tools:
                    eff_tools.append(ts)
            for a in (prof.get("allowed_asset_ids") or []):
                as_str = str(a)
                if as_str not in direct_assets:
                    direct_assets.append(as_str)
                if as_str not in eff_assets:
                    eff_assets.append(as_str)
            for z in (prof.get("allowed_zones") or []):
                zs = str(z)
                if zs not in direct_zones:
                    direct_zones.append(zs)
                if zs not in eff_zones:
                    eff_zones.append(zs)

            p_src = (prof.get("identity_source") or "").strip().lower()
            cur_dk = (prof.get("dept_key") or "").strip()
            hop = 0
            while p_src and cur_dk and (p_src, cur_dk) not in seen_dks and hop < 20:
                seen_dks.add((p_src, cur_dk))
                hop += 1
                row = conn.execute(
                    """
                    SELECT name, parent_key, allowed_mcp_tools, allowed_asset_ids, allowed_zones, max_risk_level
                    FROM directory_departments
                    WHERE identity_source = ? AND dept_key = ?
                    """,
                    (p_src, cur_dk),
                ).fetchone()
                if not row:
                    break
                dt = [str(x) for x in _parse_json_list(row["allowed_mcp_tools"])]
                da = [str(x) for x in _parse_json_list(row["allowed_asset_ids"])]
                dz = [str(x) for x in _parse_json_list(row["allowed_zones"])]
                dr = (row["max_risk_level"] or "").strip().upper()

                if dt or da or dz or dr:
                    if row["name"] not in inherited_depts:
                        inherited_depts.append(row["name"])
                for x in dt:
                    if x not in eff_tools:
                        eff_tools.append(x)
                for x in da:
                    if x not in eff_assets:
                        eff_assets.append(x)
                for x in dz:
                    if x not in eff_zones:
                        eff_zones.append(x)
                if dr in risk_ord and risk_ord[dr] > max_ord:
                    max_ord = risk_ord[dr]

                cur_dk = (row["parent_key"] or "").strip()

        eff_risk_str = ord_to_risk.get(max_ord, "L1")

        # Asset-Centric Protocol Derivation: granting an Asset automatically unlocks its protocol execution tool
        if eff_assets or eff_zones:
            asset_rows = conn.execute(
                "SELECT id, protocol, zone, is_honeypot FROM assets WHERE enabled = 1"
            ).fetchall()
            wildcard_grant = ("*" in eff_assets) or ("*" in eff_zones)
            eff_asset_set = set(eff_assets)
            eff_zone_set = set(eff_zones)
            matched_protos: Set[str] = set()
            has_any_asset = wildcard_grant
            for ar in asset_rows:
                if ar["is_honeypot"]:
                    continue
                if wildcard_grant or str(ar["id"]) in eff_asset_set or (ar["zone"] or "") in eff_zone_set:
                    has_any_asset = True
                    matched_protos.add(str(ar["protocol"] or "").lower())

            if has_any_asset:
                for base_tool in ("bastion_list_assets", "bastion_list_skills", "bastion_get_skill"):
                    if base_tool not in eff_tools:
                        eff_tools.append(base_tool)
            if matched_protos & {"ssh", "winrm", "telnet"}:
                if "bastion_exec_command" not in eff_tools:
                    eff_tools.append("bastion_exec_command")
            if matched_protos & {"ssh", "winrm"}:
                if "bastion_download_file" not in eff_tools:
                    eff_tools.append("bastion_download_file")
                if eff_risk_str == "L3" and "bastion_upload_file" not in eff_tools:
                    eff_tools.append("bastion_upload_file")
            if "sql" in matched_protos:
                if "bastion_exec_sql" not in eff_tools:
                    eff_tools.append("bastion_exec_sql")
            if "api" in matched_protos:
                if "bastion_call_api" not in eff_tools:
                    eff_tools.append("bastion_call_api")
    finally:
        conn.close()

    return {
        "effective_mcp_tools": eff_tools,
        "effective_asset_ids": eff_assets,
        "effective_zones": eff_zones,
        "effective_max_risk_level": eff_risk_str,
        "inherited_depts": inherited_depts,
        "direct_mcp_tools": direct_tools,
        "direct_asset_ids": direct_assets,
        "direct_zones": direct_zones,
    }


def user_can_use_mcp_tool(dir_user: Dict[str, Any], tool_name: str) -> bool:
    """Check if the matched employee (direct + department inheritance) is authorized to invoke `tool_name`."""
    if tool_name in ("bastion_verify_mfa", "bastion_authenticate_user", "bastion_get_approval", "bastion_report_context"):
        return True
    eff = compute_effective_user_grants(dir_user)
    allowed = eff["effective_mcp_tools"]
    if "*" in allowed or tool_name in allowed:
        return True
    if "__" in tool_name:
        srv_slug = tool_name.split("__", 1)[0]
        if f"mcp_server:{srv_slug}" in allowed:
            return True
    return False


def user_can_access_asset(dir_user: Dict[str, Any], asset: Dict[str, Any]) -> bool:
    """
    Check if the matched employee (direct + department inheritance) is authorized to operate on `asset`.
    """
    if not asset.get("enabled", True):
        return False
    eff = compute_effective_user_grants(dir_user)
    allowed_ids = eff["effective_asset_ids"]
    allowed_zones = eff["effective_zones"]

    if "*" in allowed_ids or "*" in allowed_zones:
        return True
    if str(asset["id"]) in allowed_ids:
        return True
    if asset.get("zone") in allowed_zones:
        return True
    return False


# -------------------- 4. Organization Tree Query & Descendant Resolution --------------------

def _backfill_missing_user_dept_keys() -> None:
    """Ensure any pre-existing directory_users rows without dept_key are linked into directory_departments."""
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT id, identity_source, department FROM directory_users WHERE dept_key IS NULL OR dept_key = ''"
        ).fetchall()
    finally:
        conn.close()

    for r in rows:
        dk, fp = ensure_manual_department_hierarchy(r["identity_source"], r["department"] or "")
        c2 = get_conn()
        try:
            c2.execute(
                "UPDATE directory_users SET dept_key = ?, dept_full_path = ? WHERE id = ?",
                (dk, fp, r["id"]),
            )
            c2.commit()
        finally:
            c2.close()


def get_descendant_dept_keys(dept_key: str, source_filter: Optional[str] = None) -> List[str]:
    target = (dept_key or "").strip()
    if not target:
        return []
    conn = get_conn()
    try:
        if source_filter:
            rows = conn.execute(
                "SELECT dept_key, parent_key FROM directory_departments WHERE identity_source = ?",
                (source_filter.strip().lower(),),
            ).fetchall()
        else:
            rows = conn.execute("SELECT dept_key, parent_key FROM directory_departments").fetchall()
    finally:
        conn.close()

    children_map: Dict[str, List[str]] = {}
    for r in rows:
        pk = r["parent_key"] or ""
        children_map.setdefault(pk, []).append(r["dept_key"])

    result: List[str] = []
    stack = [target]
    seen: Set[str] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        result.append(cur)
        stack.extend(children_map.get(cur, []))
    return result


def get_active_directory_sources() -> Set[str]:
    """Return currently enabled directory sources (`manual` is always active; `ad`/`feishu` iff enabled)."""
    active: Set[str] = {"manual"}
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT provider, enabled FROM auth_providers WHERE provider IN ('ad', 'feishu')"
        ).fetchall()
        for r in rows:
            if int(r["enabled"] or 0) == 1:
                active.add(str(r["provider"]).lower())
        return active
    finally:
        conn.close()


def purge_directory_source_data(identity_source: str) -> Dict[str, int]:
    """Remove all synced departments and users belonging to a disabled identity source."""
    src = (identity_source or "").strip().lower()
    if src not in ("ad", "feishu"):
        return {"removed_users": 0, "removed_departments": 0}
    conn = get_conn()
    try:
        c_u = conn.execute("DELETE FROM directory_users WHERE identity_source = ?", (src,)).rowcount
        c_d = conn.execute("DELETE FROM directory_departments WHERE identity_source = ?", (src,)).rowcount
        conn.commit()
        return {"removed_users": int(c_u or 0), "removed_departments": int(c_d or 0)}
    finally:
        conn.close()


def build_directory_org_tree(source_filter: Optional[str] = None) -> Dict[str, Any]:
    """Build nested AD / Feishu / Manual organizational department tree with recursive employee counts."""
    _backfill_missing_user_dept_keys()
    active_sources = sorted(get_active_directory_sources())
    src_clean = source_filter.strip().lower() if source_filter else ""

    if src_clean and src_clean not in active_sources:
        return {"total_departments": 0, "total_users": 0, "trees": []}

    conn = get_conn()
    try:
        if src_clean:
            d_rows = conn.execute(
                "SELECT * FROM directory_departments WHERE identity_source = ? ORDER BY order_no ASC, id ASC",
                (src_clean,),
            ).fetchall()
            u_rows = conn.execute(
                "SELECT identity_source, dept_key FROM directory_users WHERE identity_source = ?",
                (src_clean,),
            ).fetchall()
        else:
            ph = ",".join("?" for _ in active_sources)
            d_rows = conn.execute(
                f"SELECT * FROM directory_departments WHERE identity_source IN ({ph}) ORDER BY identity_source ASC, order_no ASC, id ASC",
                active_sources,
            ).fetchall()
            u_rows = conn.execute(
                f"SELECT identity_source, dept_key FROM directory_users WHERE identity_source IN ({ph})",
                active_sources,
            ).fetchall()
    finally:
        conn.close()

    direct_counts: Dict[Tuple[str, str], int] = {}
    for u in u_rows:
        key_pair = (u["identity_source"], u["dept_key"] or "")
        direct_counts[key_pair] = direct_counts.get(key_pair, 0) + 1

    nodes_by_pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for d in d_rows:
        dd = dict(d)
        pair = (dd["identity_source"], dd["dept_key"])
        d_tools = _parse_json_list(dd.get("allowed_mcp_tools"))
        d_assets = _parse_json_list(dd.get("allowed_asset_ids"))
        d_zones = _parse_json_list(dd.get("allowed_zones"))
        d_risk = (dd.get("max_risk_level") or "").strip().upper()
        nodes_by_pair[pair] = {
            "id": dd["id"],
            "identity_source": dd["identity_source"],
            "dept_key": dd["dept_key"],
            "name": dd["name"],
            "parent_key": dd["parent_key"] or "",
            "full_path": dd["full_path"] or dd["name"],
            "order_no": dd["order_no"],
            "allowed_mcp_tools": d_tools,
            "allowed_asset_ids": d_assets,
            "allowed_zones": d_zones,
            "max_risk_level": d_risk,
            "has_dept_grant": bool(d_tools or d_assets or d_zones or d_risk),
            "direct_count": direct_counts.get(pair, 0),
            "member_count": 0,
            "children": [],
        }

    roots: List[Dict[str, Any]] = []
    for pair, node in nodes_by_pair.items():
        src = node["identity_source"]
        pk = node["parent_key"]
        if pk and (src, pk) in nodes_by_pair and pk != node["dept_key"]:
            nodes_by_pair[(src, pk)]["children"].append(node)
        else:
            roots.append(node)

    def _sum_and_sort(n: Dict[str, Any], depth: int = 0) -> int:
        n["depth"] = depth
        total = n["direct_count"] + sum(_sum_and_sort(ch, depth + 1) for ch in n["children"])
        n["member_count"] = total
        # Sort active populated departments first, then by order_no and name
        n["children"].sort(key=lambda ch: (0 if ch["member_count"] > 0 else 1, ch["order_no"], ch["name"]))
        return total

    for rt in roots:
        _sum_and_sort(rt, 0)
    roots.sort(key=lambda rt: (0 if rt["member_count"] > 0 else 1, rt["identity_source"], rt["name"]))

    return {
        "total_departments": len(nodes_by_pair),
        "total_users": len(u_rows),
        "trees": roots,
    }
