"""End-to-end tests for AI Ops Bastion v0.2.0: Crypto, Policy Engine, Multi-Protocol + SQL, and MCP Gateway."""

import json
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

_TMP_DIR = tempfile.mkdtemp(prefix="bastion_test_")
os.environ["BASTION_DATA_DIR"] = _TMP_DIR
os.environ["BASTION_DB_PATH"] = os.path.join(_TMP_DIR, "test_bastion.db")
os.environ["BASTION_ADMIN_USER"] = "admin"
os.environ["BASTION_ADMIN_PASSWORD"] = "TestAdminPass123!"
os.environ["BASTION_MASTER_KEY"] = "unit-test-master-secret-key-32bytes!"

from app.connectors.base import ExecutionResult
from app.connectors.sql_conn import SQLConnector
from app.crypto import decrypt_credentials, encrypt_credentials, mask_credential_summary
from app.main import app
from app.policy import classify_api_call, classify_command, classify_sql_query, redact_sensitive_output


def test_credential_encryption_and_masking():
    raw = {"username": "ops", "password": "SuperSecretValue123"}
    cipher = encrypt_credentials(raw)
    assert "SuperSecretValue123" not in cipher
    recovered = decrypt_credentials(cipher)
    assert recovered == raw
    masked = mask_credential_summary(recovered)
    assert masked["username"] == "ops"
    assert masked["has_password"] is True
    assert "password" not in masked


def test_policy_classification_and_sql_guardrails():
    # CLI & API checks
    assert classify_command("ssh", "ps aux | grep nginx | head -n 5")[0] == "L1"
    assert classify_command("winrm", "Get-Service | Where-Object {$_.Status -eq 'Running'}")[0] == "L1"
    assert classify_command("ssh", "rm -rf /")[0] == "BLOCKED"
    assert classify_api_call("POST", "/api/v1/firewall/rules")[0] == "L3"

    # SQL L1 / L2 / L3 / BLOCKED across MySQL, PostgreSQL, SQL Server, Oracle
    assert classify_sql_query("SELECT id, username FROM users WHERE status = 1 LIMIT 20")[0] == "L1"
    assert classify_sql_query("WITH cte AS (SELECT 1 AS a FROM dual) SELECT * FROM cte")[0] == "L1"
    assert classify_sql_query("SHOW FULL PROCESSLIST")[0] == "L1"
    assert classify_sql_query("EXPLAIN SELECT * FROM orders WHERE id = 10")[0] == "L2"
    assert classify_sql_query("UPDATE orders SET status = 'cancelled' WHERE order_id = 9001")[0] == "L3"

    # SQL Red-line Blocks
    assert classify_sql_query("SELECT 1; DROP TABLE users")[0] == "BLOCKED"
    assert classify_sql_query("DROP TABLE audit_logs")[0] == "BLOCKED"
    assert classify_sql_query("TRUNCATE TABLE orders")[0] == "BLOCKED"
    assert classify_sql_query("DELETE FROM orders")[0] == "BLOCKED"
    assert classify_sql_query("UPDATE users SET role = 'admin' WHERE 1=1")[0] == "BLOCKED"
    assert classify_sql_query("EXEC xp_cmdshell 'whoami'")[0] == "BLOCKED"
    assert classify_sql_query("SELECT * FROM users INTO OUTFILE '/tmp/dump.txt'")[0] == "BLOCKED"
    assert classify_sql_query("COPY (SELECT 1) TO PROGRAM 'id'")[0] == "BLOCKED"
    assert classify_sql_query("BEGIN UTL_HTTP.REQUEST('http://example.com'); END")[0] == "BLOCKED"

    # Sensitive output redaction
    dirty = "db_password = 'MySecretPassword99'\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc"
    cleaned = redact_sensitive_output(dirty)
    assert "MySecretPassword99" not in cleaned
    assert "[REDACTED" in cleaned


def test_sql_connector_column_masking_and_row_truncation():
    connector = SQLConnector()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_cur.description = [("id",), ("username",), ("user_password",), ("api_token",)]
    mock_cur.fetchmany.return_value = [
        (1, "alice", "PlainPass1", "tok_live_111"),
        (2, "bob", "PlainPass2", "tok_live_222"),
        (3, "charlie", "PlainPass3", "tok_live_333"),
    ]
    mock_conn.cursor.return_value = mock_cur

    with patch.object(SQLConnector, "_open_connection", return_value=mock_conn):
        res = connector.execute(
            asset={"host": "198.51.100.50", "port": 5432, "extra_config": {"db_engine": "postgresql", "database": "appdb"}},
            credentials={"username": "readonly_user", "password": "secret"},
            payload={"sql": "SELECT id, username, user_password, api_token FROM accounts", "max_rows": 2, "readonly": True},
        )
        assert res.success is True
        doc = json.loads(res.output)
        assert doc["row_count"] == 2
        assert doc["truncated"] is True
        assert doc["rows"][0]["username"] == "alice"
        assert doc["rows"][0]["user_password"] == "******[REDACTED_COLUMN]******"
        assert doc["rows"][0]["api_token"] == "******[REDACTED_COLUMN]******"
        assert "PlainPass1" not in res.output
        mock_conn.rollback.assert_called_once()


def test_control_plane_and_mcp_sql_workflow():
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["version"] == "0.2.0"
        assert set(h.json()["protocols"]) == {"ssh", "winrm", "telnet", "api", "sql"}

        login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        jwt_hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

        skills = client.get("/api/skills", headers=jwt_hdr).json()
        slugs = {s["slug"] for s in skills}
        assert "database-sql-diag" in slugs
        assert len(skills) >= 6

        # Register Oracle & PostgreSQL SQL assets
        pg_asset = client.post(
            "/api/assets",
            headers=jwt_hdr,
            json={
                "name": "prod-pg-cluster",
                "category": "database",
                "protocol": "sql",
                "host": "198.51.100.30",
                "port": 5432,
                "zone": "prod-db",
                "credentials": {"username": "dba_ro", "password": "HiddenDbPassword"},
                "extra_config": {"db_engine": "postgresql", "database": "orders_db"},
            },
        )
        assert pg_asset.status_code == 201
        pg_id = pg_asset.json()["id"]

        # Create L3 DBA Agent with mandatory approval
        ag_dba = client.post(
            "/api/agents",
            headers=jwt_hdr,
            json={
                "name": "dba-copilot",
                "max_risk_level": "L3",
                "require_l3_approval": True,
                "allowed_zones": ["prod-db"],
            },
        ).json()
        dba_hdr = {"Authorization": f"Bearer {ag_dba['plain_token']}"}

        # Verify bastion_exec_sql is listed in MCP tools
        tools_resp = client.post("/mcp", headers=dba_hdr, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp.json()["result"]["tools"]}
        assert "bastion_exec_sql" in tool_names

        # L1 Read-only SQL auto-allowed
        with patch("app.connectors.sql_conn.SQLConnector.execute") as mock_sql:
            mock_sql.return_value = ExecutionResult(
                True, 0, '{"engine":"postgresql","row_count":1,"rows":[{"cnt":42}]}', "", 12
            )
            q_res = client.post(
                "/mcp",
                headers=dba_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "bastion_exec_sql",
                        "arguments": {"asset_id": pg_id, "sql": "SELECT COUNT(*) AS cnt FROM orders"},
                    },
                },
            ).json()["result"]
            assert q_res["isError"] is False
            assert '"cnt":42' in q_res["content"][0]["text"]

        # Unconditional DELETE hard-blocked even for L3 agent
        blk_res = client.post(
            "/mcp",
            headers=dba_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "bastion_exec_sql",
                    "arguments": {"asset_id": pg_id, "sql": "DELETE FROM orders"},
                },
            },
        ).json()["result"]
        assert blk_res["isError"] is True
        assert "触发安全红线拦截" in blk_res["content"][0]["text"]

        # Conditional UPDATE enters L3 Pending Approval -> Admin approves -> Executed with readonly=False
        upd_res = client.post(
            "/mcp",
            headers=dba_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "bastion_exec_sql",
                    "arguments": {
                        "asset_id": pg_id,
                        "sql": "UPDATE orders SET status = 'closed' WHERE id = 10086",
                        "reason": "修复异常卡单状态",
                    },
                },
            },
        ).json()["result"]
        upd_data = json.loads(upd_res["content"][0]["text"])
        assert upd_data["status"] == "PENDING_APPROVAL"
        ticket_id = upd_data["approval_id"]

        with patch("app.connectors.sql_conn.SQLConnector.execute") as mock_sql_exec:
            mock_sql_exec.return_value = ExecutionResult(
                True, 0, '{"engine":"postgresql","status":"COMMITTED","affected_rows":1}', "", 19
            )
            rev = client.post(
                f"/api/approvals/{ticket_id}/review",
                headers=jwt_hdr,
                json={"action": "approve", "review_note": "DBA 审核通过"},
            )
            assert rev.status_code == 200
            assert rev.json()["status"] == "executed"
            called_payload = mock_sql_exec.call_args[0][2]
            assert called_payload["readonly"] is False
