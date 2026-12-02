"""Main FastAPI application for AI Ops Bastion — Admin Control Plane + MCP Gateway."""

import asyncio
import csv
import io
import json
import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import create_admin_jwt, require_admin, verify_admin_credentials
from app.config import APP_DESCRIPTION, APP_NAME, APP_TAG, APP_VERSION
from app.connectors import CONNECTORS, get_connector
from app.crypto import decrypt_credentials, encrypt_credentials
from app.database import (
    append_session_event,
    generate_agent_token,
    get_asset_with_decrypted_creds,
    get_conn,
    hash_agent_token,
    init_db,
    record_audit_log,
    serialize_agent,
    serialize_asset,
    utc_now_iso,
)
from app.mcp_gateway import mcp_router
from app.policy import classify_api_call, classify_command, redact_sensitive_output


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=APP_DESCRIPTION,
    lifespan=lifespan,
)

app.include_router(mcp_router)


# -------------------- Pydantic Request Schemas --------------------

class LoginRequest(BaseModel):
    username: str
    password: str


class AssetCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    category: str = Field(default="linux", description="linux | windows | network | security | cloud | virtualization")
    protocol: str = Field(..., description="ssh | winrm | telnet | api")
    host: str = Field(..., min_length=1)
    port: int = Field(default=22, ge=1, le=65535)
    zone: str = Field(default="default")
    credentials: Dict[str, Any] = Field(default_factory=dict)
    extra_config: Dict[str, Any] = Field(default_factory=dict)
    tags: str = ""
    description: str = ""
    enabled: bool = True


class AssetUpdateRequest(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    protocol: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    zone: Optional[str] = None
    credentials: Optional[Dict[str, Any]] = None
    extra_config: Optional[Dict[str, Any]] = None
    tags: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    max_risk_level: str = Field(default="L1", pattern="^(L1|L2|L3)$")
    require_l3_approval: bool = True
    allowed_zones: List[str] = Field(default_factory=lambda: ["*"])
    allowed_asset_ids: List[Any] = Field(default_factory=lambda: ["*"])
    allowed_skill_categories: List[str] = Field(default_factory=lambda: ["*"])
    rate_limit_per_min: int = Field(default=30, ge=1, le=600)
    description: str = ""
    enabled: bool = True


class AgentUpdateRequest(BaseModel):
    name: Optional[str] = None
    max_risk_level: Optional[str] = Field(default=None, pattern="^(L1|L2|L3)$")
    require_l3_approval: Optional[bool] = None
    allowed_zones: Optional[List[str]] = None
    allowed_asset_ids: Optional[List[Any]] = None
    allowed_skill_categories: Optional[List[str]] = None
    rate_limit_per_min: Optional[int] = Field(default=None, ge=1, le=600)
    description: Optional[str] = None
    enabled: Optional[bool] = None


class SkillUpsertRequest(BaseModel):
    slug: str = Field(..., min_length=2, max_length=80)
    title: str = Field(..., min_length=2, max_length=150)
    category: str = Field(default="general")
    description: str = ""
    content: str = Field(..., min_length=5)
    enabled: bool = True


class ApprovalReviewRequest(BaseModel):
    action: str = Field(..., pattern="^(approve|reject)$")
    review_note: str = ""


class PolicySimulateRequest(BaseModel):
    protocol: str = "ssh"
    action_type: str = "command"  # command | api
    command: str = ""
    method: str = "GET"
    endpoint_path: str = "/"


# -------------------- Public & Auth Endpoints --------------------

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "name": APP_NAME,
        "version": APP_VERSION,
        "tag": APP_TAG,
        "protocols": list(CONNECTORS.keys()),
        "mcp_endpoints": {
            "streamable_http": "/mcp",
            "sse": "/mcp/sse",
        },
    }


@app.post("/api/auth/login")
def admin_login(req: LoginRequest):
    if not verify_admin_credentials(req.username, req.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="管理员用户名或密码错误")
    token = create_admin_jwt(req.username)
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": req.username,
        "version": APP_TAG,
    }


# -------------------- Dashboard & Policy Simulator --------------------

@app.get("/api/dashboard/stats")
def dashboard_stats(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        total_assets = conn.execute("SELECT COUNT(*) AS c FROM assets").fetchone()["c"]
        proto_rows = conn.execute("SELECT protocol, COUNT(*) AS c FROM assets GROUP BY protocol").fetchall()
        cat_rows = conn.execute("SELECT category, COUNT(*) AS c FROM assets GROUP BY category").fetchall()
        total_agents = conn.execute("SELECT COUNT(*) AS c FROM agents WHERE enabled = 1").fetchone()["c"]
        total_skills = conn.execute("SELECT COUNT(*) AS c FROM skills WHERE enabled = 1").fetchone()["c"]
        pending_approvals = conn.execute("SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'").fetchone()["c"]
        total_audits = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
        total_sessions = conn.execute("SELECT COUNT(*) AS c FROM mcp_sessions").fetchone()["c"]
        blocked_audits = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE decision IN ('blocked', 'unauthorized', 'rate_limited')"
        ).fetchone()["c"]
        recent_logs = [
            dict(r)
            for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 10").fetchall()
        ]
        return {
            "version": APP_TAG,
            "assets_total": total_assets,
            "by_protocol": {r["protocol"]: r["c"] for r in proto_rows},
            "by_category": {r["category"]: r["c"] for r in cat_rows},
            "active_agents": total_agents,
            "active_skills": total_skills,
            "pending_approvals": pending_approvals,
            "total_calls": total_audits,
            "mcp_sessions_total": total_sessions,
            "blocked_calls": blocked_audits,
            "recent_logs": recent_logs,
        }
    finally:
        conn.close()


@app.post("/api/policy/simulate")
def simulate_policy(req: PolicySimulateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    if req.action_type == "api" or req.protocol.lower() == "api":
        lvl, reason = classify_api_call(req.method, req.endpoint_path)
    else:
        lvl, reason = classify_command(req.protocol, req.command)
    return {"risk_level": lvl, "reason": reason}


# -------------------- Assets Management --------------------

@app.get("/api/assets")
def list_assets(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        return [serialize_asset(r, include_cred_meta=True) for r in rows]
    finally:
        conn.close()


@app.post("/api/assets", status_code=201)
def create_asset(req: AssetCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    proto = req.protocol.lower().strip()
    if proto not in CONNECTORS:
        raise HTTPException(status_code=400, detail=f"不支持的协议: {proto}")
    enc_creds = encrypt_credentials(req.credentials)
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO assets (
                name, category, protocol, host, port, zone,
                encrypted_credentials, extra_config, tags, description, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                req.category.strip(),
                proto,
                req.host.strip(),
                req.port,
                req.zone.strip() or "default",
                enc_creds,
                json.dumps(req.extra_config or {}, ensure_ascii=False),
                req.tags.strip(),
                req.description.strip(),
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (cur.lastrowid,)).fetchone()
        return serialize_asset(row)
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"资产名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/assets/{asset_id}")
def update_asset(asset_id: int, req: AssetUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="资产不存在")
        current = dict(row)

        existing_creds = decrypt_credentials(current["encrypted_credentials"])
        if req.credentials is not None:
            for k, v in req.credentials.items():
                if v != "" and v is not None:
                    existing_creds[k] = v
        new_enc = encrypt_credentials(existing_creds)

        new_proto = (req.protocol or current["protocol"]).lower().strip()
        if new_proto not in CONNECTORS:
            raise HTTPException(status_code=400, detail=f"不支持的协议: {new_proto}")

        new_extra = json.dumps(req.extra_config, ensure_ascii=False) if req.extra_config is not None else current["extra_config"]
        conn.execute(
            """
            UPDATE assets SET
                name = ?, category = ?, protocol = ?, host = ?, port = ?, zone = ?,
                encrypted_credentials = ?, extra_config = ?, tags = ?, description = ?,
                enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                (req.name if req.name is not None else current["name"]).strip(),
                (req.category if req.category is not None else current["category"]).strip(),
                new_proto,
                (req.host if req.host is not None else current["host"]).strip(),
                req.port if req.port is not None else current["port"],
                (req.zone if req.zone is not None else current["zone"]).strip(),
                new_enc,
                new_extra,
                req.tags if req.tags is not None else current["tags"],
                req.description if req.description is not None else current["description"],
                (1 if req.enabled else 0) if req.enabled is not None else current["enabled"],
                utc_now_iso(),
                asset_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        return serialize_asset(updated)
    finally:
        conn.close()


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="资产不存在")
        return {"deleted": True, "id": asset_id}
    finally:
        conn.close()


@app.post("/api/assets/{asset_id}/test")
async def test_asset_connectivity(asset_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    fetched = get_asset_with_decrypted_creds(asset_id)
    if not fetched:
        raise HTTPException(status_code=404, detail="资产不存在")
    asset, creds = fetched
    connector = get_connector(asset["protocol"])
    res = await asyncio.to_thread(connector.test_connection, asset, creds)
    return {
        "success": res.success,
        "exit_code": res.exit_code,
        "output": redact_sensitive_output(res.output),
        "error": redact_sensitive_output(res.error),
        "duration_ms": res.duration_ms,
    }


# -------------------- Agents (MCP Clients) Management --------------------

@app.get("/api/agents")
def list_agents(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM agents ORDER BY id DESC").fetchall()
        return [serialize_agent(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/agents", status_code=201)
def create_agent(req: AgentCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO agents (
                name, token_hash, token_prefix, max_risk_level, require_l3_approval,
                allowed_zones, allowed_asset_ids, allowed_skill_categories,
                rate_limit_per_min, enabled, description, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.name.strip(),
                th,
                prefix,
                req.max_risk_level,
                1 if req.require_l3_approval else 0,
                json.dumps(req.allowed_zones or ["*"], ensure_ascii=False),
                json.dumps(req.allowed_asset_ids or ["*"], ensure_ascii=False),
                json.dumps(req.allowed_skill_categories or ["*"], ensure_ascii=False),
                req.rate_limit_per_min,
                1 if req.enabled else 0,
                req.description.strip(),
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (cur.lastrowid,)).fetchone()
        data = serialize_agent(row)
        data["plain_token"] = raw_token  # Shown once upon creation
        return data
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"智能体名称 [{req.name}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/agents/{agent_id}")
def update_agent(agent_id: int, req: AgentUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="智能体不存在")
        c = dict(row)
        conn.execute(
            """
            UPDATE agents SET
                name = ?, max_risk_level = ?, require_l3_approval = ?,
                allowed_zones = ?, allowed_asset_ids = ?, allowed_skill_categories = ?,
                rate_limit_per_min = ?, enabled = ?, description = ?
            WHERE id = ?
            """,
            (
                (req.name if req.name is not None else c["name"]).strip(),
                req.max_risk_level if req.max_risk_level is not None else c["max_risk_level"],
                (1 if req.require_l3_approval else 0) if req.require_l3_approval is not None else c["require_l3_approval"],
                json.dumps(req.allowed_zones, ensure_ascii=False) if req.allowed_zones is not None else c["allowed_zones"],
                json.dumps(req.allowed_asset_ids, ensure_ascii=False) if req.allowed_asset_ids is not None else c["allowed_asset_ids"],
                json.dumps(req.allowed_skill_categories, ensure_ascii=False) if req.allowed_skill_categories is not None else c["allowed_skill_categories"],
                req.rate_limit_per_min if req.rate_limit_per_min is not None else c["rate_limit_per_min"],
                (1 if req.enabled else 0) if req.enabled is not None else c["enabled"],
                req.description if req.description is not None else c["description"],
                agent_id,
            ),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        return serialize_agent(updated)
    finally:
        conn.close()


@app.post("/api/agents/{agent_id}/rotate-token")
def rotate_agent_token(agent_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    raw_token = generate_agent_token()
    th = hash_agent_token(raw_token)
    prefix = raw_token[:14] + "..."
    conn = get_conn()
    try:
        cur = conn.execute(
            "UPDATE agents SET token_hash = ?, token_prefix = ? WHERE id = ?",
            (th, prefix, agent_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="智能体不存在")
        return {"id": agent_id, "token_prefix": prefix, "plain_token": raw_token}
    finally:
        conn.close()


@app.delete("/api/agents/{agent_id}")
def delete_agent(agent_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="智能体不存在")
        return {"deleted": True, "id": agent_id}
    finally:
        conn.close()


# -------------------- Skills Management --------------------

@app.get("/api/skills")
def list_skills(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM skills ORDER BY id ASC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out
    finally:
        conn.close()


@app.post("/api/skills", status_code=201)
def create_skill(req: SkillUpsertRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    now = utc_now_iso()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO skills (slug, title, category, description, content, enabled, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.slug.strip(),
                req.title.strip(),
                req.category.strip(),
                req.description.strip(),
                req.content,
                1 if req.enabled else 0,
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (cur.lastrowid,)).fetchone()
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise HTTPException(status_code=409, detail=f"Skill 标识 [{req.slug}] 已存在")
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.put("/api/skills/{skill_id}")
def update_skill(skill_id: int, req: SkillUpsertRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            UPDATE skills SET slug = ?, title = ?, category = ?, description = ?, content = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                req.slug.strip(),
                req.title.strip(),
                req.category.strip(),
                req.description.strip(),
                req.content,
                1 if req.enabled else 0,
                utc_now_iso(),
                skill_id,
            ),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Skill 不存在")
        row = conn.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d
    finally:
        conn.close()


@app.delete("/api/skills/{skill_id}")
def delete_skill(skill_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM skills WHERE id = ?", (skill_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Skill 不存在")
        return {"deleted": True, "id": skill_id}
    finally:
        conn.close()


# -------------------- L3 Out-of-Band Approvals --------------------

@app.get("/api/approvals")
def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _admin: Dict[str, Any] = Depends(require_admin),
):
    conn = get_conn()
    try:
        if status_filter:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY id DESC LIMIT 100",
                (status_filter,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT 100").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            try:
                d["payload"] = json.loads(d.pop("payload_json", "{}"))
            except Exception:
                d["payload"] = {}
            result.append(d)
        return result
    finally:
        conn.close()


@app.post("/api/approvals/{approval_id}/review")
async def review_approval(
    approval_id: int,
    req: ApprovalReviewRequest,
    admin: Dict[str, Any] = Depends(require_admin),
):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审批单不存在")
        ticket = dict(row)
        if ticket["status"] != "pending":
            raise HTTPException(status_code=400, detail=f"该审批单已处于 [{ticket['status']}] 状态，不可重复审批")
    finally:
        conn.close()

    reviewer = admin.get("sub", "admin")
    now = utc_now_iso()
    sess_id = ticket.get("session_id") or ""

    if req.action == "reject":
        conn = get_conn()
        try:
            conn.execute(
                """
                UPDATE approvals SET status = 'rejected', reviewer = ?, review_note = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (reviewer, req.review_note or "管理员驳回变更请求", now, approval_id),
            )
            conn.commit()
        finally:
            conn.close()

        if sess_id:
            append_session_event(
                session_id=sess_id,
                direction="admin_review",
                event_type="human_approval",
                method_or_tool=f"Approval #{approval_id}",
                risk_level="BLOCKED",
                summary=f"管理员 [{reviewer}] 驳回 L3 变更工单 #{approval_id}",
                payload_obj={"approval_id": approval_id, "reviewer": reviewer, "action": "reject", "note": req.review_note},
                is_blocked=True,
            )

        record_audit_log(
            session_id=sess_id,
            agent_id=ticket["agent_id"],
            agent_name=ticket["agent_name"],
            asset_id=ticket["asset_id"],
            asset_name=ticket["asset_name"],
            protocol=ticket["protocol"],
            tool_name="approval_review",
            action_summary=f"驳回审批单 #{approval_id}",
            risk_level=ticket["risk_level"],
            decision="blocked",
            status_code=403,
            output_excerpt=req.review_note or "Rejected by admin",
        )
        return {"id": approval_id, "status": "rejected"}

    # Approved -> execute deterministically via gateway connector bypassing LLM
    fetched = get_asset_with_decrypted_creds(ticket["asset_id"])
    if not fetched:
        raise HTTPException(status_code=404, detail="关联的目标资产已被删除，无法执行")
    asset, creds = fetched
    payload = json.loads(ticket["payload_json"])
    connector = get_connector(asset["protocol"])
    exec_res = await asyncio.to_thread(connector.execute, asset, creds, payload)
    sanitized_out = redact_sensitive_output(
        (exec_res.output + ("\n" + exec_res.error if exec_res.error else "")).strip()
    )
    final_status = "executed" if exec_res.success else "failed"

    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE approvals SET
                status = ?, reviewer = ?, review_note = ?, execution_output = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (final_status, reviewer, req.review_note or "管理员批准并由堡垒机代执行", sanitized_out, now, approval_id),
        )
        conn.commit()
    finally:
        conn.close()

    if sess_id:
        append_session_event(
            session_id=sess_id,
            direction="admin_review",
            event_type="human_approval",
            method_or_tool=f"Approval #{approval_id} -> {asset['name']}",
            risk_level="L3",
            summary=f"管理员 [{reviewer}] 批准并代执行工单 #{approval_id} ({final_status}, {exec_res.duration_ms}ms)",
            payload_obj={
                "approval_id": approval_id,
                "reviewer": reviewer,
                "status": final_status,
                "payload": payload,
                "execution_output": sanitized_out[:8000],
            },
            duration_ms=exec_res.duration_ms,
        )

    record_audit_log(
        session_id=sess_id,
        agent_id=ticket["agent_id"],
        agent_name=ticket["agent_name"],
        asset_id=asset["id"],
        asset_name=asset["name"],
        protocol=asset["protocol"],
        tool_name="approval_execute",
        action_summary=f"批准执行审批单 #{approval_id}: {json.dumps(payload, ensure_ascii=False)[:200]}",
        request_payload=json.dumps(payload, ensure_ascii=False),
        risk_level="L3",
        decision="approved_exec",
        status_code=exec_res.exit_code,
        output_excerpt=sanitized_out[:2000],
        duration_ms=exec_res.duration_ms,
    )
    return {
        "id": approval_id,
        "status": final_status,
        "exit_code": exec_res.exit_code,
        "execution_output": sanitized_out,
        "duration_ms": exec_res.duration_ms,
    }


# -------------------- MCP Sessions & Audit Replay --------------------

@app.get("/api/mcp-sessions")
def list_mcp_sessions(
    limit: int = Query(default=100, ge=1, le=500),
    agent_name: Optional[str] = Query(default=None),
    transport: Optional[str] = Query(default=None),
    has_blocked: Optional[bool] = Query(default=None),
    _admin: Dict[str, Any] = Depends(require_admin),
):
    clauses: List[str] = []
    params: List[Any] = []
    if agent_name:
        clauses.append("agent_name LIKE ?")
        params.append(f"%{agent_name.strip()}%")
    if transport:
        clauses.append("transport = ?")
        params.append(transport.strip())
    if has_blocked is True:
        clauses.append("blocked_count > 0")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = get_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM mcp_sessions {where_sql} ORDER BY started_epoch_ms DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/mcp-sessions/{session_id}/replay")
def get_mcp_session_replay(session_id: str, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        s_row = conn.execute("SELECT * FROM mcp_sessions WHERE session_id = ?", (session_id,)).fetchone()
        if not s_row:
            raise HTTPException(status_code=404, detail="MCP 会话记录不存在")
        e_rows = conn.execute(
            "SELECT * FROM mcp_session_events WHERE session_id = ? ORDER BY seq_no ASC",
            (session_id,),
        ).fetchall()
        events = []
        for r in e_rows:
            d = dict(r)
            raw_p = d.pop("payload_json", "")
            if raw_p:
                try:
                    d["payload"] = json.loads(raw_p)
                except Exception:
                    d["payload"] = raw_p
            else:
                d["payload"] = None
            events.append(d)
        total_span_ms = events[-1]["offset_ms"] if events else 0
        return {
            "session": dict(s_row),
            "total_duration_ms": total_span_ms,
            "event_count": len(events),
            "events": events,
        }
    finally:
        conn.close()


# -------------------- Audit Logs & Compliance Export --------------------

@app.get("/api/audit-logs")
def list_audit_logs(
    limit: int = Query(default=150, ge=1, le=1000),
    decision: Optional[str] = Query(default=None),
    agent_name: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    keyword: Optional[str] = Query(default=None),
    _admin: Dict[str, Any] = Depends(require_admin),
):
    clauses: List[str] = []
    params: List[Any] = []
    if decision:
        clauses.append("decision = ?")
        params.append(decision.strip())
    if agent_name:
        clauses.append("agent_name LIKE ?")
        params.append(f"%{agent_name.strip()}%")
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id.strip())
    if keyword:
        kw = f"%{keyword.strip()}%"
        clauses.append("(action_summary LIKE ? OR asset_name LIKE ? OR tool_name LIKE ?)")
        params.extend([kw, kw, kw])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = get_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.get("/api/audit-logs/export/csv")
def export_audit_logs_csv(
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=5000),
    _admin: Dict[str, Any] = Depends(require_admin),
):
    conn = get_conn()
    try:
        if decision:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE decision = ? ORDER BY id DESC LIMIT ?",
                (decision, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

        buf = io.StringIO()
        buf.write("\ufeff")  # UTF-8 BOM for Excel compatibility
        writer = csv.writer(buf)
        writer.writerow([
            "ID", "CreatedAt(UTC)", "SessionID", "AgentName", "ClientIP",
            "AssetName", "Protocol", "ToolName", "RiskLevel", "Decision",
            "StatusCode", "DurationMs", "ActionSummary", "OutputExcerpt",
        ])
        for r in rows:
            writer.writerow([
                r["id"], r["created_at"], r["session_id"], r["agent_name"], r["client_ip"],
                r["asset_name"], r["protocol"], r["tool_name"], r["risk_level"], r["decision"],
                r["status_code"], r["duration_ms"], r["action_summary"], r["output_excerpt"],
            ])
        csv_bytes = buf.getvalue().encode("utf-8")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="bastion_mcp_audit_logs.csv"'},
        )
    finally:
        conn.close()


@app.get("/api/audit-logs/{log_id}")
def get_audit_log_detail(log_id: int, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM audit_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="审计记录不存在")
        return dict(row)
    finally:
        conn.close()


# -------------------- Static Web Console --------------------

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def serve_console():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))
