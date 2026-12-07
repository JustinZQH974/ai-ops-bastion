"""
Enterprise Feishu Self-Built App Bot MFA Engine (`v1.5.0`).

Capabilities:
1. Strictly 1-on-1 private message (DM) OTP delivery via Feishu Self-Built App Bot (`open_id`).
   Legacy group Webhook broadcast mode is completely removed to prevent OTP leakage in group chats.
2. Independent Feishu Contact Lookup Index (`feishu_bot_contacts`) synced via Feishu Contact v3 APIs
   without polluting or duplicating Active Directory (`directory_users`) organizational trees.
3. Smart Name-First Lookup + Normalization + Multi-Dimensional Disambiguation:
   - Cached `feishu_open_id` (`ou_xxx`) fast path
   - Exact Chinese `name` / `en_name` match -> Cleaned name match (stripping parentheses & trailing digits)
   - Homonym (`重名`) secondary disambiguation via Enterprise Email -> Account/Email Prefix -> Feishu `batch_get_id` -> Department Name
   - Zero Blind Push: blocks safely when homonyms remain indistinguishable
   - Automatic write-back of resolved `feishu_open_id` onto `directory_users` / `users`
4. Unified OTP challenge/verification across:
   - Agent MCP Dynamic MFA (`mfa_challenges`)
   - Employee Self-Service Portal Login (`portal_login_codes`)
   - Platform Console Admin Login 2FA (`admin_mfa_codes`)
"""

import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from app.config import get_jwt_secret
from app.database import get_conn, utc_now_iso
from app.iam import (
    get_provider_settings,
    normalize_person_name,
    update_provider_settings,
)


DEFAULT_MCP_MFA_CONFIG: Dict[str, Any] = {
    "trigger_scope": "all_tools",       # all_tools | l2_l3_only
    "verified_ttl_minutes": 30,         # 0 = single-use per action; >0 = session window in minutes
    "otp_expire_seconds": 300,          # 5 minutes OTP validity
    "bot_mode": "app_bot",              # Strictly Feishu Enterprise App Bot 1-on-1 DM
    "feishu_base_url": "https://open.feishu.cn",
    "app_id": "",
    "contact_root_dept_id": "0",
    "auto_sync_on_miss": True,
    "default_recipient": "",            # Optional global fallback owner name/email for shared agents
}

# Lightweight in-process cache for tenant_access_token & contact miss-sync cooldown
_TENANT_TOKEN_CACHE: Dict[Tuple[int, str, str, str], Tuple[str, float]] = {}
_LAST_AUTO_SYNC_EPOCH: float = 0.0


def ensure_default_mfa_provider() -> None:
    """Seed mcp_mfa settings with enabled=0 (OFF by default) and migrate any legacy webhook config to app_bot."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('mcp_mfa', 0, ?, '', ?)
            """,
            (json.dumps(DEFAULT_MCP_MFA_CONFIG, ensure_ascii=False), now),
        )
        row = conn.execute("SELECT config_json FROM auth_providers WHERE provider = 'mcp_mfa'").fetchone()
        if row:
            try:
                cfg = json.loads(row["config_json"] or "{}")
            except Exception:
                cfg = {}
            if cfg.get("bot_mode") != "app_bot":
                cfg["bot_mode"] = "app_bot"
                conn.execute(
                    "UPDATE auth_providers SET config_json = ?, updated_at = ? WHERE provider = 'mcp_mfa'",
                    (json.dumps({**DEFAULT_MCP_MFA_CONFIG, **cfg}, ensure_ascii=False), now),
                )
        conn.commit()
    finally:
        conn.close()


def get_mfa_settings(decrypt_secret: bool = False) -> Dict[str, Any]:
    s = get_provider_settings("mcp_mfa", decrypt_secret=decrypt_secret)
    merged = {**DEFAULT_MCP_MFA_CONFIG, **(s.get("config") or {})}
    merged["bot_mode"] = "app_bot"
    s["config"] = merged

    mfa_has_secret = bool((s.get("secret_summary") or {}).get("has_app_secret")) if not decrypt_secret else bool((s.get("secrets") or {}).get("app_secret"))
    s["effective_app_id"] = (merged.get("app_id") or "").strip()
    s["has_effective_app_secret"] = bool(mfa_has_secret)
    s["contact_index"] = get_feishu_contact_index_stats()
    return s


def save_mfa_settings(enabled: bool, config: Dict[str, Any], secrets_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    clean_cfg = dict(config or {})
    clean_cfg["bot_mode"] = "app_bot"
    clean_cfg.pop("receive_id_type", None)
    clean_sec: Dict[str, Any] = {}
    if secrets_dict and secrets_dict.get("app_secret"):
        clean_sec["app_secret"] = str(secrets_dict["app_secret"]).strip()
    update_provider_settings("mcp_mfa", enabled, clean_cfg, clean_sec)
    return get_mfa_settings(decrypt_secret=False)


def _hash_otp(challenge_id: str, otp_code: str) -> str:
    msg = f"{challenge_id}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(get_jwt_secret().encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _generate_6digit_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000:06d}"


def _resolve_feishu_bot_credentials(
    cfg_override: Optional[Dict[str, Any]] = None,
    sec_override: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, str, str, bool]:
    """Return (feishu_base_url, app_id, app_secret, contact_root_dept_id, auto_sync_on_miss)."""
    stored = get_provider_settings("mcp_mfa", decrypt_secret=True)
    cfg = {**DEFAULT_MCP_MFA_CONFIG, **(stored.get("config") or {}), **(cfg_override or {})}
    sec = {**(stored.get("secrets") or {}), **(sec_override or {})}

    feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
    app_id = (cfg.get("app_id") or "").strip()
    app_secret = (sec.get("app_secret") or "").strip()
    root_dept = str(cfg.get("contact_root_dept_id") or "0").strip() or "0"
    auto_sync = bool(cfg.get("auto_sync_on_miss", True))
    return feishu_base, app_id, app_secret, root_dept, auto_sync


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
    root_label: str = "飞书通讯录索引",
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], str]:
    """
    Crawl Feishu Contact v3 departments and users with automatic `/contact/v3/scopes` fallback
    for the MFA Bot contact lookup index (`feishu_bot_contacts`).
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
            query_dept_ids = [d for d in dept_meta.keys() if d != root_did] or list(dept_meta.keys())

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

    used_root_did = root_did
    if not root_child_ok and root_did == "0" and len(dept_meta) > 1:
        has_root_users = any(u.get("_queried_dept_id") == "0" for u in users_by_oid.values())
        if not has_root_users:
            dept_meta.pop("0", None)
            used_root_did = next(iter(dept_meta.keys()))

    return dept_meta, list(users_by_oid.values()), used_root_did


def _get_feishu_tenant_token(client: httpx.Client, feishu_base: str, app_id: str, app_secret: str) -> Tuple[Optional[str], str]:
    """Obtain Feishu Enterprise App `tenant_access_token` with short-lived per-client caching."""
    if not app_id or not app_secret:
        return None, "飞书企业应用机器人尚未配置 App ID 或 App Secret，请在「系统配置 -> 对接身份源与认证」中填写"

    sec_fp = hashlib.sha256(app_secret.encode("utf-8")).hexdigest()[:16]
    cache_key = (id(client), feishu_base, app_id, sec_fp)
    now = time.time()
    cached = _TENANT_TOKEN_CACHE.get(cache_key)
    if cached and cached[1] > now:
        return cached[0], ""

    resp = client.post(
        f"{feishu_base}/open-apis/auth/v3/tenant_access_token/internal",
        json={"app_id": app_id, "app_secret": app_secret},
    ).json()
    if resp.get("code") != 0:
        return None, f"获取飞书应用 tenant_access_token 失败: {resp.get('msg') or resp}"
    tok = resp.get("tenant_access_token") or resp.get("app_access_token") or ""
    if not tok:
        return None, "飞书未返回有效的 tenant_access_token"
    ttl = max(60, int(resp.get("expire") or 7200) - 300)
    _TENANT_TOKEN_CACHE[cache_key] = (tok, now + ttl)
    return tok, ""


# -------------------- 1. Independent Feishu Bot Contact Lookup Index --------------------

def get_feishu_contact_index_stats() -> Dict[str, Any]:
    conn = get_conn()
    try:
        c_row = conn.execute(
            "SELECT COUNT(*) AS cnt, MAX(updated_at) AS last_sync FROM feishu_bot_contacts"
        ).fetchone()
        ad_total = conn.execute(
            "SELECT COUNT(*) AS cnt FROM directory_users WHERE enabled = 1 AND identity_source = 'ad'"
        ).fetchone()["cnt"]
        ad_bound = conn.execute(
            "SELECT COUNT(*) AS cnt FROM directory_users WHERE enabled = 1 AND identity_source = 'ad' AND feishu_open_id != ''"
        ).fetchone()["cnt"]
        all_bound = conn.execute(
            "SELECT COUNT(*) AS cnt FROM directory_users WHERE enabled = 1 AND feishu_open_id != ''"
        ).fetchone()["cnt"]
        return {
            "cached_contacts": int(c_row["cnt"] or 0),
            "last_synced_at": c_row["last_sync"] or "",
            "ad_total_users": int(ad_total or 0),
            "ad_bound_open_id_users": int(ad_bound or 0),
            "all_bound_open_id_users": int(all_bound or 0),
        }
    finally:
        conn.close()


def _sync_contacts_with_client(
    client: httpx.Client,
    feishu_base: str,
    tenant_token: str,
    root_dept_id: str = "0",
) -> Dict[str, Any]:
    """Pull Feishu Contact v3 departments + users into `feishu_bot_contacts` (never touches `directory_users`)."""
    dept_meta, user_items, used_root_did = fetch_feishu_org_and_users(
        client=client,
        feishu_base=feishu_base,
        tenant_token=tenant_token,
        root_dept_id=root_dept_id,
        root_label="飞书企业组织",
    )

    def _dept_path(did: str, vis: Optional[Set[str]] = None) -> str:
        seen = vis or set()
        if did in seen or did not in dept_meta:
            return ""
        seen.add(did)
        node = dept_meta[did]
        pid = node["parent_id"]
        if not pid or pid == did or pid not in dept_meta or pid == used_root_did:
            return node["name"]
        parent_p = _dept_path(pid, seen)
        return f"{parent_p} / {node['name']}" if parent_p else node["name"]

    contacts_by_oid: Dict[str, Tuple[Any, ...]] = {}
    now = utc_now_iso()
    for item in user_items:
        oid = str(item.get("open_id") or "").strip()
        if not oid:
            continue
        uid = str(item.get("user_id") or "").strip()
        name = str(item.get("name") or "").strip()
        en_name = str(item.get("en_name") or "").strip()
        email = str(item.get("email") or "").strip()
        ent_email = str(item.get("enterprise_email") or "").strip()
        primary_mail = ent_email or email
        prefix = primary_mail.split("@")[0].strip().lower() if "@" in primary_mail else ""
        mobile = str(item.get("mobile") or "").strip()

        q_did = str(item.get("_queried_dept_id") or used_root_did)
        u_depts = [str(x).strip() for x in (item.get("department_ids") or []) if str(x).strip()]
        leaf_did = u_depts[-1] if u_depts else q_did
        d_name = str(item.get("department_name") or dept_meta.get(leaf_did, {}).get("name") or "").strip()
        d_path = _dept_path(leaf_did) or d_name

        contacts_by_oid[oid] = (
            oid,
            uid,
            name,
            normalize_person_name(name or en_name),
            en_name,
            email,
            ent_email,
            prefix,
            mobile,
            d_name,
            d_path,
            now,
        )

    conn = get_conn()
    try:
        if contacts_by_oid:
            conn.executemany(
                """
                INSERT INTO feishu_bot_contacts (
                    open_id, user_id, name, name_clean, en_name,
                    email, enterprise_email, email_prefix, mobile,
                    department_name, department_path, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(open_id) DO UPDATE SET
                    user_id = excluded.user_id,
                    name = excluded.name,
                    name_clean = excluded.name_clean,
                    en_name = excluded.en_name,
                    email = excluded.email,
                    enterprise_email = excluded.enterprise_email,
                    email_prefix = excluded.email_prefix,
                    mobile = excluded.mobile,
                    department_name = excluded.department_name,
                    department_path = excluded.department_path,
                    updated_at = excluded.updated_at
                """,
                list(contacts_by_oid.values()),
            )
            # Remove departed contacts not present in this full sync
            existing_oids = [r["open_id"] for r in conn.execute("SELECT open_id FROM feishu_bot_contacts").fetchall()]
            stale_oids = [oid for oid in existing_oids if oid not in contacts_by_oid]
            for i in range(0, len(stale_oids), 400):
                chunk = stale_oids[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(f"DELETE FROM feishu_bot_contacts WHERE open_id IN ({ph})", chunk)
            conn.commit()
    finally:
        conn.close()

    global _LAST_AUTO_SYNC_EPOCH
    _LAST_AUTO_SYNC_EPOCH = time.time()
    return {
        "synced_contacts": len(contacts_by_oid),
        "departments_scanned": len(dept_meta),
        "synced_at": now,
    }


def sync_feishu_bot_contacts(
    cfg_override: Optional[Dict[str, Any]] = None,
    sec_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Public admin action to synchronize the Feishu Bot Contact Lookup Index."""
    feishu_base, app_id, app_secret, root_dept, _ = _resolve_feishu_bot_credentials(cfg_override, sec_override)
    with httpx.Client(timeout=20) as client:
        tok, err = _get_feishu_tenant_token(client, feishu_base, app_id, app_secret)
        if not tok:
            raise ValueError(err)
        res = _sync_contacts_with_client(client, feishu_base, tok, root_dept)
    res["stats"] = get_feishu_contact_index_stats()
    return res


# -------------------- 2. Smart Name-Based Feishu User Lookup & Homonym Disambiguation --------------------

def _batch_get_open_id_by_email(
    client: httpx.Client,
    feishu_base: str,
    tenant_token: str,
    email: str,
) -> Optional[str]:
    clean_mail = (email or "").strip()
    if "@" not in clean_mail:
        return None
    try:
        resp = client.post(
            f"{feishu_base}/open-apis/contact/v3/users/batch_get_id",
            params={"user_id_type": "open_id"},
            headers={"Authorization": f"Bearer {tenant_token}"},
            json={"emails": [clean_mail]},
        ).json()
        if resp.get("code") == 0:
            ulist = (resp.get("data") or {}).get("user_list") or []
            for item in ulist:
                uid = str(item.get("user_id") or "").strip()
                if uid:
                    return uid
    except Exception:
        pass
    return None


def _search_local_feishu_candidates_by_name(target_name: str) -> List[Dict[str, Any]]:
    raw = (target_name or "").strip()
    if not raw:
        return []
    conn = get_conn()
    try:
        # 2a. Exact match on Chinese name or English name
        rows = conn.execute(
            """
            SELECT * FROM feishu_bot_contacts
            WHERE LOWER(name) = LOWER(?) OR (en_name != '' AND LOWER(en_name) = LOWER(?))
            """,
            (raw, raw),
        ).fetchall()
        if rows:
            return [dict(r) for r in rows]

        # 2b. Cleaned name match (strip parentheses & trailing digits, e.g. '张三（研发）' / '张三1' -> '张三')
        cleaned = normalize_person_name(raw)
        if cleaned:
            rows2 = conn.execute(
                """
                SELECT * FROM feishu_bot_contacts
                WHERE (name_clean != '' AND LOWER(name_clean) = LOWER(?))
                   OR LOWER(name) = LOWER(?)
                   OR (en_name != '' AND LOWER(en_name) = LOWER(?))
                """,
                (cleaned, cleaned, cleaned),
            ).fetchall()
            if rows2:
                return [dict(r) for r in rows2]
        return []
    finally:
        conn.close()


def _search_local_feishu_by_email_or_prefix(email_clean: str, prefix_clean: str) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        if email_clean and "@" in email_clean:
            rows = conn.execute(
                """
                SELECT * FROM feishu_bot_contacts
                WHERE (email != '' AND LOWER(email) = LOWER(?))
                   OR (enterprise_email != '' AND LOWER(enterprise_email) = LOWER(?))
                """,
                (email_clean, email_clean),
            ).fetchall()
            if rows:
                return [dict(r) for r in rows]
        if prefix_clean:
            rows_p = conn.execute(
                """
                SELECT * FROM feishu_bot_contacts
                WHERE (email_prefix != '' AND LOWER(email_prefix) = LOWER(?))
                   OR (user_id != '' AND LOWER(user_id) = LOWER(?))
                """,
                (prefix_clean, prefix_clean),
            ).fetchall()
            if rows_p:
                return [dict(r) for r in rows_p]
        return []
    finally:
        conn.close()


def _persist_bound_open_id(open_id: str, dir_user_id: Optional[int], admin_user_id: Optional[int]) -> None:
    if not open_id or not (dir_user_id or admin_user_id):
        return
    now = utc_now_iso()
    conn = get_conn()
    try:
        if dir_user_id:
            conn.execute(
                "UPDATE directory_users SET feishu_open_id = ?, updated_at = ? WHERE id = ?",
                (open_id, now, dir_user_id),
            )
        if admin_user_id:
            conn.execute(
                "UPDATE users SET feishu_open_id = ?, updated_at = ? WHERE id = ?",
                (open_id, now, admin_user_id),
            )
        conn.commit()
    finally:
        conn.close()


def resolve_feishu_open_id_for_person(
    *,
    client: Optional[httpx.Client] = None,
    feishu_base: str = "https://open.feishu.cn",
    tenant_token: str = "",
    root_dept_id: str = "0",
    auto_sync_on_miss: bool = True,
    display_name: str = "",
    username: str = "",
    email: str = "",
    department: str = "",
    bound_open_id: str = "",
    raw_query: str = "",
    dir_user_id: Optional[int] = None,
    admin_user_id: Optional[int] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Resolve a person's unique Feishu `open_id` using:
    1) Bound/explicit `ou_xxx` fast path
    2) Name / English Name exact -> Normalized Name match in `feishu_bot_contacts`
    3) Multi-dimensional homonym disambiguation (Email -> Feishu batch_get_id -> Email Prefix/AD Username -> Leaf Department)
    4) Email / Prefix / Feishu `batch_get_id` fallback if Name differs across AD & Feishu
    5) Safe Zero-Blind-Push block on unresolved homonyms + auto write-back of `open_id` on unique match
    """
    global _LAST_AUTO_SYNC_EPOCH

    direct_oid = (bound_open_id or "").strip()
    if direct_oid.startswith("ou_"):
        return True, {
            "open_id": direct_oid,
            "name": display_name or username or direct_oid,
            "matched_by": "cached_open_id",
        }, ""

    rq = (raw_query or "").strip()
    if rq.startswith("ou_"):
        _persist_bound_open_id(rq, dir_user_id, admin_user_id)
        return True, {"open_id": rq, "name": display_name or rq, "matched_by": "explicit_open_id"}, ""

    # If raw_query was provided (e.g., admin test box or agent mfa_recipient) and caller didn't pass dir_user fields,
    # also check if raw_query matches a known `directory_users` entry to enrich email/username/department!
    if rq and not display_name and not username and not email:
        if "@" in rq:
            email = rq
        else:
            display_name = rq
            conn = get_conn()
            try:
                du_rows = conn.execute(
                    """
                    SELECT id, username, display_name, email, department, dept_full_path, feishu_open_id
                    FROM directory_users
                    WHERE enabled = 1 AND (LOWER(username) = LOWER(?) OR LOWER(display_name) = LOWER(?))
                    """,
                    (rq, rq),
                ).fetchall()
                if len(du_rows) == 1:
                    du = du_rows[0]
                    display_name = du["display_name"] or rq
                    username = du["username"] or ""
                    email = du["email"] or ""
                    department = du["dept_full_path"] or du["department"] or ""
                    if dir_user_id is None:
                        dir_user_id = du["id"]
                    if (du["feishu_open_id"] or "").startswith("ou_"):
                        return True, {
                            "open_id": du["feishu_open_id"],
                            "name": display_name,
                            "matched_by": "directory_cached_open_id",
                        }, ""
            finally:
                conn.close()

    email_clean = (email or (rq if "@" in rq else "")).strip().lower()
    uname_clean = (username or "").split("\\")[-1].split("@")[0].strip().lower()
    prefix_clean = uname_clean or (email_clean.split("@")[0] if "@" in email_clean else "")
    target_name = (display_name or (rq if "@" not in rq else "")).strip()

    # Ensure local Feishu contact index is populated if currently empty
    stats = get_feishu_contact_index_stats()
    did_sync_this_call = False
    if stats["cached_contacts"] == 0 and auto_sync_on_miss and client is not None and tenant_token:
        try:
            _sync_contacts_with_client(client, feishu_base, tenant_token, root_dept_id)
            did_sync_this_call = True
        except Exception:
            pass

    candidates = _search_local_feishu_candidates_by_name(target_name) if target_name else []

    # On cache miss, refresh once if cooldown (>300s) has elapsed
    if (
        not candidates
        and not did_sync_this_call
        and auto_sync_on_miss
        and client is not None
        and tenant_token
        and (time.time() - _LAST_AUTO_SYNC_EPOCH > 300)
    ):
        try:
            _sync_contacts_with_client(client, feishu_base, tenant_token, root_dept_id)
            did_sync_this_call = True
            if target_name:
                candidates = _search_local_feishu_candidates_by_name(target_name)
        except Exception:
            pass

    chosen: Optional[Dict[str, Any]] = None
    matched_by = ""

    # Case A: Multiple Feishu users share the same name -> Multi-dimensional disambiguation
    if len(candidates) > 1:
        # A1. Exact enterprise/personal email match among homonym candidates
        if email_clean:
            by_mail = [
                c for c in candidates
                if email_clean in {c["email"].lower(), c["enterprise_email"].lower()} - {""}
            ]
            if len(by_mail) == 1:
                chosen = by_mail[0]
                matched_by = "name+email_disambiguated"

        # A2. Live Feishu batch_get_id by email
        if not chosen and email_clean and client is not None and tenant_token:
            api_oid = _batch_get_open_id_by_email(client, feishu_base, tenant_token, email_clean)
            if api_oid:
                by_oid = [c for c in candidates if c["open_id"] == api_oid]
                if len(by_oid) == 1:
                    chosen = by_oid[0]
                    matched_by = "name+feishu_api_email"
                else:
                    chosen = {"open_id": api_oid, "name": target_name or email_clean, "department_path": ""}
                    matched_by = "feishu_api_email"

        # A3. Account username / email prefix match (e.g. AD username `firstname.lastname`)
        if not chosen and prefix_clean:
            by_pfx = [
                c for c in candidates
                if (c["email_prefix"] and c["email_prefix"].lower() == prefix_clean)
                or (c["user_id"] and c["user_id"].lower() == prefix_clean)
            ]
            if len(by_pfx) == 1:
                chosen = by_pfx[0]
                matched_by = "name+account_prefix_disambiguated"

        # A4. Leaf department name match
        if not chosen and department:
            leaf_dept = [seg.strip() for seg in department.replace("\\", "/").split("/") if seg.strip()][-1].lower()
            if leaf_dept:
                by_dept = [
                    c for c in candidates
                    if leaf_dept in (c["department_name"] or "").lower()
                    or leaf_dept in (c["department_path"] or "").lower()
                ]
                if len(by_dept) == 1:
                    chosen = by_dept[0]
                    matched_by = "name+department_disambiguated"

        # A5. Still ambiguous -> SAFE BLOCK (never push OTP blindly to homonyms!)
        if not chosen:
            dept_list = "、".join(
                sorted({(c["department_path"] or c["department_name"] or c["email_prefix"] or "未知部门") for c in candidates})[:5]
            )
            return False, None, (
                f"飞书通讯录存在 {len(candidates)} 名同名用户「{target_name}」（涉及部门：{dept_list}），"
                "无法唯一区分接收人，已安全阻断动态令牌发送；请在人员授权管理中核对该员工企业邮箱或手工绑定飞书 OpenID"
            )

    # Case B: Exactly 1 candidate matched by Name
    elif len(candidates) == 1:
        cand = candidates[0]
        cand_mails = {m.lower() for m in (cand["email"], cand["enterprise_email"]) if m}
        # Cross-verify if both sides have emails/prefixes that conflict (protects against partial homonym sync)
        if (
            email_clean
            and cand_mails
            and email_clean not in cand_mails
            and prefix_clean
            and cand["email_prefix"]
            and cand["email_prefix"].lower() != prefix_clean
        ):
            if client is not None and tenant_token:
                api_oid = _batch_get_open_id_by_email(client, feishu_base, tenant_token, email_clean)
                if api_oid:
                    chosen = {"open_id": api_oid, "name": target_name or cand["name"], "department_path": department}
                    matched_by = "feishu_api_email_override"
            if not chosen:
                return False, None, (
                    f"飞书中名为「{cand['name']}」的账号邮箱前缀（{cand['email_prefix']}）与当前员工（{prefix_clean}）不一致，"
                    "疑似同名人员冲突，已安全阻断推送；请核实企业邮箱或绑定飞书 OpenID"
                )
        else:
            chosen = cand
            matched_by = "name_exact" if cand["name"].lower() == target_name.lower() else "name_normalized"

    # Case C: Name did not hit (e.g. AD uses English/Pinyin name while Feishu uses Chinese name) -> Email / Prefix fallback
    if not chosen:
        fb_rows = _search_local_feishu_by_email_or_prefix(email_clean, prefix_clean)
        if len(fb_rows) == 1:
            chosen = fb_rows[0]
            matched_by = "email_or_prefix_fallback"
        elif len(fb_rows) > 1:
            dept_list = "、".join(sorted({(c["name"] + "@" + (c["department_name"] or "-")) for c in fb_rows})[:4])
            return False, None, f"飞书邮箱前缀 [{prefix_clean}] 命中多名候选用户（{dept_list}），请绑定精确飞书 OpenID"
        elif email_clean and client is not None and tenant_token:
            api_oid = _batch_get_open_id_by_email(client, feishu_base, tenant_token, email_clean)
            if api_oid:
                chosen = {"open_id": api_oid, "name": target_name or email_clean, "department_path": department}
                matched_by = "feishu_api_email_fallback"

    if not chosen or not chosen.get("open_id"):
        who = target_name or email_clean or prefix_clean or "未知用户"
        return False, None, (
            f"未能在飞书通讯录中找到用户「{who}」，请确认该员工已在飞书激活（或点击「同步飞书姓名索引库」刷新通讯录）"
        )

    oid = chosen["open_id"]
    _persist_bound_open_id(oid, dir_user_id, admin_user_id)
    return True, {
        "open_id": oid,
        "name": chosen.get("name") or target_name or oid,
        "department": chosen.get("department_path") or chosen.get("department_name") or department,
        "matched_by": matched_by,
    }, ""


def batch_bind_directory_users_feishu_open_id() -> Dict[str, Any]:
    """Batch-match unbound `directory_users` against the local `feishu_bot_contacts` index without per-user HTTP calls."""
    stats = get_feishu_contact_index_stats()
    if stats["cached_contacts"] == 0:
        sync_feishu_bot_contacts()

    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT id, username, display_name, email, department, dept_full_path, feishu_open_id
            FROM directory_users
            WHERE enabled = 1 AND (feishu_open_id IS NULL OR feishu_open_id = '')
            """
        ).fetchall()
    finally:
        conn.close()

    matched_updates: List[Tuple[str, str, int]] = []
    ambiguous_samples: List[str] = []
    ambiguous_cnt = 0
    unmatched_cnt = 0
    now = utc_now_iso()

    for r in rows:
        ok, info, err = resolve_feishu_open_id_for_person(
            client=None,
            auto_sync_on_miss=False,
            display_name=r["display_name"] or "",
            username=r["username"] or "",
            email=r["email"] or "",
            department=r["dept_full_path"] or r["department"] or "",
            bound_open_id="",
            dir_user_id=None,  # Batch commit below for speed
        )
        if ok and info and info.get("open_id"):
            matched_updates.append((info["open_id"], now, r["id"]))
        elif "同名" in err or "冲突" in err or "多名" in err:
            ambiguous_cnt += 1
            if len(ambiguous_samples) < 10:
                ambiguous_samples.append(f"{r['display_name']}({r['username']})")
        else:
            unmatched_cnt += 1

    if matched_updates:
        c2 = get_conn()
        try:
            c2.executemany(
                "UPDATE directory_users SET feishu_open_id = ?, updated_at = ? WHERE id = ?",
                matched_updates,
            )
            c2.commit()
        finally:
            c2.close()

    return {
        "scanned_unbound": len(rows),
        "matched_count": len(matched_updates),
        "ambiguous_count": ambiguous_cnt,
        "unmatched_count": unmatched_cnt,
        "ambiguous_samples": ambiguous_samples,
        "stats": get_feishu_contact_index_stats(),
    }


# -------------------- 3. Feishu Interactive Card Builder & 1-on-1 DM Push --------------------

def _build_feishu_mfa_card(
    *,
    otp_code: str,
    challenge_id: str,
    agent_name: str,
    tool_name: str,
    action_summary: str,
    recipient_label: str,
    expire_seconds: int,
    scene_title: str = "🛡️ AI Ops Bastion — 动态令牌安全验证",
) -> Dict[str, Any]:
    expire_min = max(1, round(expire_seconds / 60))
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": scene_title},
        },
        "elements": [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": (
                        f"**认证用户**：`{recipient_label}`\n"
                        f"**请求来源**：`{agent_name}`\n"
                        f"**关联动作**：`{tool_name}` — `{action_summary[:160]}`\n"
                        f"**验证单号**：`{challenge_id}`"
                    ),
                },
            },
            {"tag": "hr"},
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": (
                        f"您的 6 位飞书一对一动态令牌为：\n"
                        f"**`{otp_code}`**\n"
                        f"*(有效期 {expire_min} 分钟，仅限您本人使用；如非本人发起操作，请勿泄露该验证码)*"
                    ),
                },
            },
        ],
    }


def send_feishu_mfa_notification(
    *,
    otp_code: str,
    challenge_id: str,
    agent_name: str,
    tool_name: str,
    action_summary: str,
    recipient_override: str = "",
    person_ctx: Optional[Dict[str, Any]] = None,
    cfg_override: Optional[Dict[str, Any]] = None,
    sec_override: Optional[Dict[str, Any]] = None,
    scene_title: str = "🛡️ AI Ops Bastion — 动态令牌安全验证",
) -> Tuple[bool, str]:
    """
    Resolve target user in Feishu by Name / Email / OpenID and push a 6-digit OTP interactive card
    strictly via Feishu Enterprise App Bot 1-on-1 private message (`receive_id_type=open_id`).
    """
    stored = get_mfa_settings(decrypt_secret=True)
    cfg = {**stored["config"], **(cfg_override or {})}
    expire_seconds = int(cfg.get("otp_expire_seconds") or 300)

    feishu_base, app_id, app_secret, root_dept, auto_sync = _resolve_feishu_bot_credentials(
        cfg_override=cfg_override,
        sec_override=sec_override,
    )

    p_ctx = person_ctx or {}
    fallback_query = (recipient_override or cfg.get("default_recipient") or "").strip()
    if not p_ctx and not fallback_query:
        return False, "未指定动态令牌接收用户姓名，请传入操作人姓名或在人员管理中绑定飞书账号"

    try:
        with httpx.Client(timeout=15) as client:
            tenant_token, tok_err = _get_feishu_tenant_token(client, feishu_base, app_id, app_secret)
            if not tenant_token:
                return False, tok_err

            ok_res, resolved, res_err = resolve_feishu_open_id_for_person(
                client=client,
                feishu_base=feishu_base,
                tenant_token=tenant_token,
                root_dept_id=root_dept,
                auto_sync_on_miss=auto_sync,
                display_name=str(p_ctx.get("display_name") or ""),
                username=str(p_ctx.get("username") or ""),
                email=str(p_ctx.get("email") or ""),
                department=str(p_ctx.get("dept_full_path") or p_ctx.get("department") or ""),
                bound_open_id=str(p_ctx.get("feishu_open_id") or ""),
                raw_query=fallback_query,
                dir_user_id=p_ctx.get("dir_user_id"),
                admin_user_id=p_ctx.get("admin_user_id"),
            )
            if not ok_res or not resolved:
                return False, res_err

            open_id = resolved["open_id"]
            rec_name = resolved.get("name") or p_ctx.get("display_name") or fallback_query or open_id
            rec_dept = resolved.get("department") or ""
            label_with_dept = f"{rec_name} ({rec_dept})" if rec_dept else rec_name

            card = _build_feishu_mfa_card(
                otp_code=otp_code,
                challenge_id=challenge_id,
                agent_name=agent_name,
                tool_name=tool_name,
                action_summary=action_summary,
                recipient_label=label_with_dept,
                expire_seconds=expire_seconds,
                scene_title=scene_title,
            )

            msg_resp = client.post(
                f"{feishu_base}/open-apis/im/v1/messages",
                params={"receive_id_type": "open_id"},
                headers={"Authorization": f"Bearer {tenant_token}"},
                json={
                    "receive_id": open_id,
                    "msg_type": "interactive",
                    "content": json.dumps(card, ensure_ascii=False),
                },
            ).json()
            if msg_resp.get("code") != 0:
                return False, (
                    f"飞书应用机器人向 [{rec_name}] 私聊推送失败: {msg_resp.get('msg') or msg_resp} "
                    "（请确认应用已启用机器人能力、开通 im:message:send_as_bot 权限且该员工在应用可见范围内）"
                )
            return True, f"已通过飞书机器人向用户「{rec_name}」私聊推送 6 位动态令牌（匹配方式: {resolved.get('matched_by')}）"
    except Exception as exc:
        return False, f"飞书应用机器人通信异常: {exc}"


# -------------------- 4. Agent MCP Runtime Dynamic MFA Challenge & Verification --------------------

def is_mfa_required_for_call(agent: Dict[str, Any], estimated_risk_level: str = "L1") -> Tuple[bool, Dict[str, Any]]:
    """Determine if MFA check applies to this agent and tool call."""
    settings = get_mfa_settings(decrypt_secret=False)
    policy = (agent.get("mfa_policy") or "inherit").lower()

    if policy == "disabled":
        return False, settings
    if policy == "inherit" and not settings["enabled"]:
        return False, settings

    scope = (settings["config"].get("trigger_scope") or "all_tools").lower()
    if scope == "l2_l3_only" and estimated_risk_level == "L1":
        return False, settings
    return True, settings


def check_or_issue_mfa_challenge(
    *,
    agent: Dict[str, Any],
    session_id: str,
    client_ip: str,
    tool_name: str,
    action_summary: str,
    estimated_risk_level: str = "L1",
    dir_user: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Return (True, None) if MFA is not required or session/user is already MFA-verified.
    Return (False, challenge_info) if blocked pending user identity declaration or Feishu OTP verification.
    """
    needed, settings = is_mfa_required_for_call(agent, estimated_risk_level=estimated_risk_level)
    if not needed:
        return True, None

    cfg = settings["config"]
    explicit_owner = (agent.get("mfa_recipient") or cfg.get("default_recipient") or "").strip()

    # Shared Agent Token without identified session user and without fixed owner -> ask agent to collect user's name first!
    if not dir_user and not explicit_owner:
        return False, {
            "status": "MFA_USER_IDENT_REQUIRED",
            "message": (
                "【需要确认操作人姓名以推送飞书动态令牌】当前公共智能体已开启飞书一对一动态 MFA 二次认证，"
                "但本次会话尚未声明操作员工身份。请先向对话用户询问其【真实姓名或企业域账号】，"
                "并调用 bastion_authenticate_user(username='用户姓名或域账号')（或在调用参数中传入 operator_user），"
                "系统将自动在飞书中查找该用户并向其私聊推送 6 位动态令牌。"
            ),
        }

    matched_uname = (dir_user["username"] if dir_user else explicit_owner).strip().lower()
    now_ep = int(time.time())
    ttl_min = int(cfg.get("verified_ttl_minutes") if cfg.get("verified_ttl_minutes") is not None else 30)
    otp_exp_sec = max(60, int(cfg.get("otp_expire_seconds") or 300))

    conn = get_conn()
    try:
        if ttl_min > 0:
            grant = conn.execute(
                """
                SELECT challenge_id, verified_until_epoch FROM mfa_challenges
                WHERE agent_id = ? AND status = 'verified' AND verified_until_epoch > ?
                  AND (matched_username = '' OR matched_username = ?)
                  AND (session_id = ? OR (client_ip != '' AND client_ip = ?))
                ORDER BY verified_until_epoch DESC LIMIT 1
                """,
                (agent["id"], now_ep, matched_uname, session_id, client_ip),
            ).fetchone()
            if grant:
                return True, None
        else:
            grant = conn.execute(
                """
                SELECT challenge_id FROM mfa_challenges
                WHERE agent_id = ? AND status = 'verified' AND single_use_consumed = 0
                  AND verified_until_epoch > ?
                  AND (matched_username = '' OR matched_username = ?)
                  AND (session_id = ? OR (client_ip != '' AND client_ip = ?))
                ORDER BY verified_at DESC LIMIT 1
                """,
                (agent["id"], now_ep, matched_uname, session_id, client_ip),
            ).fetchone()
            if grant:
                conn.execute(
                    "UPDATE mfa_challenges SET single_use_consumed = 1 WHERE challenge_id = ?",
                    (grant["challenge_id"],),
                )
                conn.commit()
                return True, None

        # Anti-flood: reuse pending challenge issued within the last 60 seconds for the same session & user
        recent_pending = conn.execute(
            """
            SELECT challenge_id, expires_epoch FROM mfa_challenges
            WHERE agent_id = ? AND session_id = ? AND matched_username = ?
              AND status = 'pending' AND expires_epoch > ?
            ORDER BY expires_epoch DESC LIMIT 1
            """,
            (agent["id"], session_id, matched_uname, now_ep + otp_exp_sec - 60),
        ).fetchone()
        if recent_pending:
            cid = recent_pending["challenge_id"]
            rem_sec = max(1, int(recent_pending["expires_epoch"]) - now_ep)
            target_disp = dir_user["display_name"] if dir_user else explicit_owner
            return False, {
                "status": "MFA_REQUIRED",
                "challenge_id": cid,
                "recipient_user": target_disp,
                "expires_in_seconds": rem_sec,
                "delivery": f"已向「{target_disp}」飞书私聊发送（60秒防重发保护期内，请直接使用最新收到的 6 位动态令牌）",
                "message": (
                    f"【需要飞书 MFA 二次认证】当前操作已被安全挂起（挑战单号: {cid}）。"
                    f"系统已通过飞书机器人向「{target_disp}」私聊推送 6 位动态令牌（剩余有效期 {rem_sec} 秒）。"
                    "请立即向对话用户索取该 6 位验证码，并调用 bastion_verify_mfa 工具完成认证后再重试本次调用。"
                ),
            }

        cid = f"mfa_{secrets.token_hex(6)}"
        otp_code = _generate_6digit_otp()
        otp_h = _hash_otp(cid, otp_code)
        exp_ep = now_ep + otp_exp_sec
    finally:
        conn.close()

    person_ctx: Optional[Dict[str, Any]] = None
    if dir_user:
        person_ctx = {
            "dir_user_id": dir_user.get("id"),
            "display_name": dir_user.get("display_name") or "",
            "username": dir_user.get("username") or "",
            "email": dir_user.get("email") or "",
            "department": dir_user.get("department") or "",
            "dept_full_path": dir_user.get("dept_full_path") or "",
            "feishu_open_id": dir_user.get("feishu_open_id") or "",
        }

    sent_ok, delivery_msg = send_feishu_mfa_notification(
        otp_code=otp_code,
        challenge_id=cid,
        agent_name=agent["name"],
        tool_name=tool_name,
        action_summary=action_summary,
        recipient_override="" if person_ctx else explicit_owner,
        person_ctx=person_ctx,
        scene_title="🛡️ AI Ops Bastion — 智能体 MCP 动态二次认证",
    )

    if not sent_ok:
        return False, {
            "status": "MFA_DELIVERY_FAILED",
            "challenge_id": cid,
            "error": delivery_msg,
            "message": f"【MFA 动态令牌发送失败】{delivery_msg}",
        }

    # Only persist pending challenge AFTER successful delivery so failed sends never trigger 60s anti-flood lock!
    c_save = get_conn()
    try:
        c_save.execute(
            """
            INSERT INTO mfa_challenges (
                challenge_id, session_id, agent_id, agent_name, client_ip,
                tool_name, action_summary, otp_hash, attempts, max_attempts,
                status, expires_epoch, verified_until_epoch, single_use_consumed,
                matched_username, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 5, 'pending', ?, 0, 0, ?, ?)
            """,
            (
                cid,
                session_id,
                agent["id"],
                agent["name"],
                client_ip,
                tool_name,
                action_summary[:300],
                otp_h,
                exp_ep,
                matched_uname,
                utc_now_iso(),
            ),
        )
        c_save.commit()
    finally:
        c_save.close()

    return False, {
        "status": "MFA_REQUIRED",
        "challenge_id": cid,
        "expires_in_seconds": otp_exp_sec,
        "delivery": delivery_msg,
        "message": (
            f"【需要飞书 MFA 二次认证】{delivery_msg}（挑战单号: {cid}，有效期 {otp_exp_sec} 秒）。"
            "请向用户询问飞书私聊收到的 6 位数字动态令牌，然后调用 bastion_verify_mfa(challenge_id, otp_code) 完成验证后再执行原操作。"
        ),
    }


def verify_mfa_challenge_code(
    *,
    agent: Dict[str, Any],
    session_id: str,
    client_ip: str,
    otp_code: str,
    challenge_id: str = "",
) -> Tuple[bool, Dict[str, Any]]:
    """Verify user-supplied 6-digit OTP code and unlock MCP access window."""
    clean_code = (otp_code or "").strip()
    if not clean_code:
        return False, {"status": "INVALID_INPUT", "message": "动态令牌不能为空"}

    now_ep = int(time.time())
    settings = get_mfa_settings(decrypt_secret=False)
    ttl_min = int(
        settings["config"].get("verified_ttl_minutes")
        if settings["config"].get("verified_ttl_minutes") is not None
        else 30
    )

    conn = get_conn()
    try:
        if challenge_id:
            row = conn.execute(
                "SELECT * FROM mfa_challenges WHERE challenge_id = ? AND agent_id = ?",
                (challenge_id.strip(), agent["id"]),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT * FROM mfa_challenges
                WHERE agent_id = ? AND status = 'pending'
                ORDER BY expires_epoch DESC LIMIT 1
                """,
                (agent["id"],),
            ).fetchone()

        if not row:
            return False, {"status": "NOT_FOUND", "message": "未找到待验证的 MFA 挑战单，请重新触发操作以获取新动态令牌"}

        cid = row["challenge_id"]
        if row["status"] == "verified":
            return True, {"status": "ALREADY_VERIFIED", "challenge_id": cid, "message": "该挑战单已完成验证，可直接继续执行操作"}
        if row["status"] == "locked" or int(row["attempts"]) >= int(row["max_attempts"]):
            conn.execute("UPDATE mfa_challenges SET status = 'locked' WHERE challenge_id = ?", (cid,))
            conn.commit()
            return False, {"status": "LOCKED", "challenge_id": cid, "message": "动态令牌连续输错次数过多，该挑战单已锁定失效，请重新发起操作获取新验证码"}
        if now_ep > int(row["expires_epoch"]):
            conn.execute("UPDATE mfa_challenges SET status = 'expired' WHERE challenge_id = ?", (cid,))
            conn.commit()
            return False, {"status": "EXPIRED", "challenge_id": cid, "message": "动态令牌已超时过期，请重新发起操作获取新验证码"}

        expected_hash = _hash_otp(cid, clean_code)
        if not hmac.compare_digest(expected_hash, row["otp_hash"]):
            new_attempts = int(row["attempts"]) + 1
            new_status = "locked" if new_attempts >= int(row["max_attempts"]) else "pending"
            conn.execute(
                "UPDATE mfa_challenges SET attempts = ?, status = ? WHERE challenge_id = ?",
                (new_attempts, new_status, cid),
            )
            conn.commit()
            rem = max(0, int(row["max_attempts"]) - new_attempts)
            return False, {
                "status": "WRONG_CODE",
                "challenge_id": cid,
                "remaining_attempts": rem,
                "message": f"动态令牌不正确（剩余可重试次数: {rem} 次）",
            }

        grant_seconds = (ttl_min * 60) if ttl_min > 0 else 300
        verified_until = now_ep + grant_seconds
        now_iso = utc_now_iso()
        conn.execute(
            """
            UPDATE mfa_challenges SET
                status = 'verified',
                session_id = ?,
                client_ip = ?,
                verified_until_epoch = ?,
                verified_at = ?
            WHERE challenge_id = ?
            """,
            (session_id or row["session_id"], client_ip or row["client_ip"], verified_until, now_iso, cid),
        )
        conn.commit()

        mode_desc = f"{ttl_min} 分钟内当前会话免重复验证" if ttl_min > 0 else "单次执行有效（下一次敏感调用需重新验证）"
        return True, {
            "status": "MFA_VERIFIED",
            "challenge_id": cid,
            "verified_ttl_minutes": ttl_min,
            "message": f"飞书动态令牌二次认证通过！（授权策略：{mode_desc}）。现在您可以立即重新调用刚才被挂起的 MCP 工具完成任务。",
        }
    finally:
        conn.close()


def revoke_all_active_mfa_grants() -> int:
    """Allow admin to immediately clear all active MFA verified sessions."""
    now_ep = int(time.time())
    conn = get_conn()
    try:
        cur = conn.execute(
            "UPDATE mfa_challenges SET status = 'expired', verified_until_epoch = 0 WHERE status IN ('verified', 'pending') AND (verified_until_epoch > ? OR expires_epoch > ?)",
            (now_ep, now_ep),
        )
        conn.commit()
        return int(cur.rowcount)
    finally:
        conn.close()


# -------------------- 5. Platform Console Admin Login Feishu MFA Helpers --------------------

def _hash_admin_mfa_code(user_id: int, code: str) -> str:
    msg = f"admin_feishu_mfa:{user_id}:{code.strip()}".encode("utf-8")
    return hmac.new(get_jwt_secret().encode("utf-8"), msg, hashlib.sha256).hexdigest()


def issue_admin_login_feishu_code(user: Dict[str, Any]) -> Tuple[bool, str]:
    """Send a 6-digit Feishu 1-on-1 OTP for Console Local Admin 2FA login by resolving the admin's Feishu name."""
    uid = int(user["id"])
    target_name = (user.get("feishu_target_name") or user.get("display_name") or "").strip()
    if target_name in ("", "平台系统管理员"):
        target_name = (user.get("feishu_target_name") or user.get("email") or "").strip()
    bound_oid = (user.get("feishu_open_id") or "").strip()

    if not target_name and not bound_oid and not user.get("email"):
        return False, f"管理员账号 [{user['username']}] 已开启飞书 MFA，但尚未配置关联的飞书真实姓名或企业邮箱"

    otp_code = _generate_6digit_otp()
    code_h = _hash_admin_mfa_code(uid, otp_code)
    exp_ep = int(time.time()) + 300

    ok, msg = send_feishu_mfa_notification(
        otp_code=otp_code,
        challenge_id=f"admin_login_{uid}_{secrets.token_hex(3)}",
        agent_name=f"后台管控台登录 ({user['username']} / {user.get('role', 'admin')})",
        tool_name="console_admin_login",
        action_summary="平台管理员登录后台管控台二次认证",
        person_ctx={
            "admin_user_id": uid,
            "display_name": target_name,
            "username": user["username"] if user["username"] != "admin" else "",
            "email": user.get("email") or "",
            "feishu_open_id": bound_oid,
        },
        scene_title="🛡️ AI Ops Bastion — 管控台管理员登录动态验证",
    )
    if not ok:
        return False, msg

    conn = get_conn()
    try:
        conn.execute("UPDATE admin_mfa_codes SET used = 1 WHERE user_id = ? AND used = 0", (uid,))
        conn.execute(
            """
            INSERT INTO admin_mfa_codes (user_id, code_hash, attempts, expires_epoch, used, recipient_desc, created_at)
            VALUES (?, ?, 0, ?, 0, ?, ?)
            """,
            (uid, code_h, exp_ep, msg, utc_now_iso()),
        )
        conn.commit()
    finally:
        conn.close()
    return True, msg


def verify_admin_login_feishu_code(user_id: int, otp_code: str) -> Tuple[bool, str]:
    clean = (otp_code or "").strip()
    if not clean:
        return False, "请输入飞书收到的 6 位数字动态令牌"
    now_ep = int(time.time())
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT * FROM admin_mfa_codes
            WHERE user_id = ? AND used = 0 AND expires_epoch > ?
            ORDER BY id DESC LIMIT 1
            """,
            (user_id, now_ep),
        ).fetchone()
        if not row:
            return False, "飞书动态令牌不存在或已过期（5分钟有效），请重新登录或点击重发"
        if int(row["attempts"]) >= 5:
            return False, "动态令牌连续输错次数过多已失效，请重新登录获取新令牌"

        expected = _hash_admin_mfa_code(user_id, clean)
        if not hmac.compare_digest(expected, row["code_hash"]):
            conn.execute("UPDATE admin_mfa_codes SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
            conn.commit()
            rem = max(0, 5 - (int(row["attempts"]) + 1))
            return False, f"飞书 6 位动态令牌不正确（剩余可重试 {rem} 次）"

        conn.execute("UPDATE admin_mfa_codes SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()
        return True, ""
    finally:
        conn.close()
