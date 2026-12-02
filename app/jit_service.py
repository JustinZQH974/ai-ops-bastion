"""
Just-In-Time (JIT) Ephemeral Privilege Elevation & Pre/Post-Change Configuration Diff Snapshots.
"""

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from app.ai_defense import compute_unified_diff
from app.database import get_conn, utc_now_iso
from app.policy import redact_sensitive_output


def serialize_jit_grant(row: Any) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["asset_ids"] = json.loads(d.pop("asset_ids_json", '["*"]') or '["*"]')
    except Exception:
        d["asset_ids"] = ["*"]
    d["bypass_change_window"] = bool(d.get("bypass_change_window"))
    d["revoked"] = bool(d.get("revoked"))
    now_ts = int(time.time())
    if d["revoked"]:
        d["status"] = "revoked"
    elif int(d["expires_epoch"]) <= now_ts:
        d["status"] = "expired"
    else:
        d["status"] = "active"
        d["remaining_seconds"] = int(d["expires_epoch"]) - now_ts
    return d


def create_jit_grant(
    *,
    ticket_no: str,
    grantee_type: str,
    grantee_ident: str,
    asset_ids: List[Any],
    elevated_risk_level: str,
    duration_minutes: int,
    bypass_change_window: bool,
    reason: str,
    granted_by: str,
) -> Dict[str, Any]:
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(minutes=max(1, min(duration_minutes, 1440)))
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_iso = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_epoch = int(exp_dt.timestamp())

    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO jit_grants (
                ticket_no, grantee_type, grantee_ident, asset_ids_json,
                elevated_risk_level, bypass_change_window, reason, granted_by,
                expires_epoch, expires_at, revoked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                ticket_no.strip(),
                grantee_type.strip().lower(),
                grantee_ident.strip(),
                json.dumps(asset_ids or ["*"], ensure_ascii=False),
                elevated_risk_level.upper(),
                1 if bypass_change_window else 0,
                reason.strip(),
                granted_by,
                exp_epoch,
                exp_iso,
                now_iso,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM jit_grants WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_jit_grant(row)
    finally:
        conn.close()


def revoke_jit_grant(grant_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("UPDATE jit_grants SET revoked = 1 WHERE id = ?", (grant_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def list_jit_grants(active_only: bool = False) -> List[Dict[str, Any]]:
    now_ts = int(time.time())
    conn = get_conn()
    try:
        if active_only:
            rows = conn.execute(
                "SELECT * FROM jit_grants WHERE revoked = 0 AND expires_epoch > ? ORDER BY id DESC",
                (now_ts,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM jit_grants ORDER BY id DESC LIMIT 150").fetchall()
        return [serialize_jit_grant(r) for r in rows]
    finally:
        conn.close()


def find_active_jit_grant(
    *,
    agent_id: int,
    dir_username: str = "",
    asset_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Find a currently valid (non-expired, non-revoked) JIT elevation grant for this user or agent."""
    now_ts = int(time.time())
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT * FROM jit_grants
            WHERE revoked = 0 AND expires_epoch > ?
            ORDER BY id DESC
            """,
            (now_ts,),
        ).fetchall()
        for r in rows:
            g = serialize_jit_grant(r)
            g_type = g["grantee_type"]
            g_ident = g["grantee_ident"]
            matched_actor = (
                (g_type == "agent" and str(agent_id) == str(g_ident))
                or (g_type == "user" and dir_username and g_ident.lower() == dir_username.lower())
            )
            if not matched_actor:
                continue
            a_ids = [str(x) for x in (g["asset_ids"] or [])]
            if asset_id is not None and "*" not in a_ids and str(asset_id) not in a_ids:
                continue
            return g
        return None
    finally:
        conn.close()


def record_config_snapshot(
    *,
    approval_id: Optional[int],
    session_id: str = "",
    asset_id: int,
    asset_name: str,
    target_path: str,
    before_content: str,
    after_content: str,
) -> Dict[str, Any]:
    safe_before = redact_sensitive_output(before_content or "")[:32000]
    safe_after = redact_sensitive_output(after_content or "")[:32000]
    diff_txt = compute_unified_diff(safe_before, safe_after, target_path)
    now_iso = utc_now_iso()

    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO config_snapshots (
                approval_id, session_id, asset_id, asset_name, target_path,
                before_content, after_content, unified_diff, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                approval_id,
                session_id or "",
                asset_id,
                asset_name,
                target_path[:500],
                safe_before,
                safe_after,
                diff_txt,
                now_iso,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM config_snapshots WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def list_config_snapshots(limit: int = 80) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM config_snapshots ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
