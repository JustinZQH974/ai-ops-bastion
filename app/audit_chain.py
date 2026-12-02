"""
MLPS 2.0 (等保 2.0 三级) Tamper-Evident Cryptographic Hash-Chain Audit Engine.

Features:
1. Sequential SHA-256 hash chaining (`prev_hash` -> `entry_hash`) across all login, command,
   SQL, API, file transfer, four-eyes approval, and RBAC/IAM events.
2. Keyed `HMAC-SHA256` signature (`hmac_sig`) bound to `BASTION_MASTER_KEY` so even an attacker
   with raw filesystem access to SQLite cannot forge or recompute valid chain hashes.
3. Database-level WORM (Write-Once-Read-Many) triggers (`BEFORE UPDATE` & `BEFORE DELETE`)
   blocking any in-place modification or deletion of historical audit records.
4. Full-chain integrity verifier (`verify_audit_hash_chain`) for compliance inspection.
"""

import hashlib
import hmac
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from app.config import get_audit_hmac_key

GENESIS_HASH = "GENESIS_" + ("0" * 56)
AUDIT_CHAIN_LOCK = threading.Lock()

VALID_EVENT_CATEGORIES = {
    "login",          # 控制台登录/登出、TOTP双因子、AD员工核验、飞书动态MFA、MCP鉴权
    "command",        # SSH / WinRM / Telnet 命令、SQL 查询与变更、云/安全 REST API 操作
    "file_transfer",  # SFTP / WinRM 文件上传与下载传输留痕（含 SHA-256 文件校验摘要）
    "approval",       # 高危操作四眼复核（一审初核、二审终审、驳回、代执行）
    "iam_rbac",       # 自定义 RBAC 角色变更、平台账号管理、AD/飞书人员资产授权变更
    "context",        # 智能体同一对话上下文摘要留痕
}


def infer_event_category(tool_name: str, explicit_category: str = "") -> str:
    if explicit_category and explicit_category in VALID_EVENT_CATEGORIES:
        return explicit_category
    t = (tool_name or "").lower().strip()
    if (
        t.startswith("console_login")
        or t.startswith("console_logout")
        or t.startswith("console_totp")
        or t in ("bastion_authenticate_user", "bastion_verify_mfa", "mcp_connect_auth", "mcp_sse_connect", "mcp_initialize")
    ):
        return "login"
    if t in ("bastion_upload_file", "bastion_download_file") or "file_transfer" in t or "sftp" in t:
        return "file_transfer"
    if t.startswith("approval_"):
        return "approval"
    if t.startswith("directory_") or t.startswith("rbac_") or t.startswith("iam_"):
        return "iam_rbac"
    if t == "bastion_report_context":
        return "context"
    return "command"


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    created_at: str,
    event_category: str,
    session_id: str,
    conversation_id: str,
    agent_name: str,
    asset_name: str,
    protocol: str,
    tool_name: str,
    action_summary: str,
    request_payload: str,
    risk_level: str,
    decision: str,
    status_code: int,
    output_excerpt: str,
    client_ip: str,
) -> Tuple[str, str]:
    """Compute deterministic SHA-256 chain hash + keyed HMAC-SHA256 signature."""
    canonical = "|".join(
        [
            prev_hash or GENESIS_HASH,
            created_at or "",
            event_category or "command",
            session_id or "",
            conversation_id or "",
            agent_name or "",
            asset_name or "-",
            protocol or "-",
            tool_name or "",
            action_summary or "",
            request_payload or "",
            risk_level or "",
            decision or "",
            str(int(status_code or 0)),
            output_excerpt or "",
            client_ip or "",
        ]
    )
    entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    hmac_sig = hmac.new(get_audit_hmac_key(), entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
    return entry_hash, hmac_sig


def backfill_and_arm_worm_triggers(conn: sqlite3.Connection) -> None:
    """
    Backfill cryptographic hash chain for any pre-v0.9.0 legacy audit rows,
    then install immutable WORM SQLite triggers blocking UPDATE and DELETE.
    """
    unchained = conn.execute(
        "SELECT COUNT(*) AS c FROM audit_logs WHERE entry_hash IS NULL OR entry_hash = ''"
    ).fetchone()["c"]

    if unchained > 0:
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_update")
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_delete")

        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        running_prev = GENESIS_HASH
        for r in rows:
            cat = infer_event_category(r["tool_name"], r["event_category"] if "event_category" in r.keys() else "")
            conv_id = r["conversation_id"] if "conversation_id" in r.keys() else ""
            eh, sig = compute_audit_entry_hash(
                prev_hash=running_prev,
                created_at=r["created_at"],
                event_category=cat,
                session_id=r["session_id"] or "",
                conversation_id=conv_id or "",
                agent_name=r["agent_name"],
                asset_name=r["asset_name"],
                protocol=r["protocol"],
                tool_name=r["tool_name"],
                action_summary=r["action_summary"],
                request_payload=r["request_payload"] or "",
                risk_level=r["risk_level"],
                decision=r["decision"],
                status_code=int(r["status_code"] or 0),
                output_excerpt=r["output_excerpt"] or "",
                client_ip=r["client_ip"] or "",
            )
            conn.execute(
                """
                UPDATE audit_logs
                SET event_category = ?, prev_hash = ?, entry_hash = ?, hmac_sig = ?
                WHERE id = ?
                """,
                (cat, running_prev, eh, sig, r["id"]),
            )
            running_prev = eh

    conn.executescript(
        """
        CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
        BEFORE UPDATE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'MLPS2.0_WORM_VIOLATION: 审计日志受等保2.0哈希链防篡改保护，严禁修改任何历史记录');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
        BEFORE DELETE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'MLPS2.0_WORM_VIOLATION: 审计日志受等保2.0哈希链防篡改保护，严禁删除任何历史记录');
        END;
        """
    )


def verify_audit_hash_chain(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Verify every link and HMAC signature across the entire audit_logs ledger."""
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    triggers = {
        r["name"]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_logs'"
        ).fetchall()
    }
    worm_active = {"trg_audit_logs_no_update", "trg_audit_logs_no_delete"}.issubset(triggers)

    expected_prev = GENESIS_HASH
    tampered: List[Dict[str, Any]] = []
    category_counts: Dict[str, int] = {k: 0 for k in VALID_EVENT_CATEGORIES}
    last_hash = GENESIS_HASH

    for idx, r in enumerate(rows):
        cat = r["event_category"] or "command"
        category_counts[cat] = category_counts.get(cat, 0) + 1

        stored_prev = r["prev_hash"] or ""
        stored_hash = r["entry_hash"] or ""
        stored_sig = r["hmac_sig"] or ""

        calc_hash, calc_sig = compute_audit_entry_hash(
            prev_hash=stored_prev,
            created_at=r["created_at"],
            event_category=cat,
            session_id=r["session_id"] or "",
            conversation_id=r["conversation_id"] or "",
            agent_name=r["agent_name"],
            asset_name=r["asset_name"],
            protocol=r["protocol"],
            tool_name=r["tool_name"],
            action_summary=r["action_summary"],
            request_payload=r["request_payload"] or "",
            risk_level=r["risk_level"],
            decision=r["decision"],
            status_code=int(r["status_code"] or 0),
            output_excerpt=r["output_excerpt"] or "",
            client_ip=r["client_ip"] or "",
        )

        reasons: List[str] = []
        if stored_prev != expected_prev:
            reasons.append(f"前序哈希断链 (期望 {expected_prev[:14]}..., 实际 {stored_prev[:14]}...)")
        if not hmac.compare_digest(stored_hash, calc_hash):
            reasons.append("条目内容哈希不匹配（疑似字段被篡改）")
        if not hmac.compare_digest(stored_sig, calc_sig):
            reasons.append("HMAC-SHA256 密钥签名校验失败（疑似外部伪造重算）")

        if reasons:
            tampered.append({"id": r["id"], "seq_index": idx + 1, "created_at": r["created_at"], "reasons": reasons})

        expected_prev = stored_hash
        last_hash = stored_hash

    return {
        "valid": len(tampered) == 0 and worm_active,
        "compliance_standard": "GB/T 22239-2019 网络安全等级保护 2.0（安全审计防篡改）",
        "algorithm": "SHA-256 Hash Chain + HMAC-SHA256 Signature + SQLite WORM Triggers",
        "worm_triggers_active": worm_active,
        "total_entries": len(rows),
        "verified_entries": len(rows) - len(tampered),
        "genesis_hash": GENESIS_HASH,
        "head_hash": last_hash,
        "category_breakdown": category_counts,
        "tampered_count": len(tampered),
        "tampered_records": tampered[:20],
        "verified_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
