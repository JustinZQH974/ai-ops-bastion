"""End-to-end tests for AI Ops Bastion v0.3.0: Crypto, Policy, SQL, MCP Session Recording & Audit Replay."""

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
    assert classify_command("ssh", "ps aux | grep nginx | head -n 5")[0] == "L1"
    assert classify_command("winrm", "Get-Service | Where-Object {$_.Status -eq 'Running'}")[0] == "L1"
    assert classify_command("ssh", "rm -rf /")[0] == "BLOCKED"
    assert classify_api_call("POST", "/api/v1/firewall/rules")[0] == "L3"

    assert classify_sql_query("SELECT id, username FROM users WHERE status = 1 LIMIT 20")[0] == "L1"
    assert classify_sql_query("WITH cte AS (SELECT 1 AS a FROM dual) SELECT * FROM cte")[0] == "L1"
    assert classify_sql_query("EXPLAIN SELECT * FROM orders WHERE id = 10")[0] == "L2"
    assert classify_sql_query("UPDATE orders SET status = 'cancelled' WHERE order_id = 9001")[0] == "L3"

    assert classify_sql_query("SELECT 1; DROP TABLE users")[0] == "BLOCKED"
    assert classify_sql_query("DROP TABLE audit_logs")[0] == "BLOCKED"
    assert classify_sql_query("DELETE FROM orders")[0] == "BLOCKED"
    assert classify_sql_query("UPDATE users SET role = 'admin' WHERE 1=1")[0] == "BLOCKED"
    assert classify_sql_query("EXEC xp_cmdshell 'whoami'")[0] == "BLOCKED"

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
        assert doc["rows"][0]["user_password"] == "******[REDACTED_COLUMN]******"
        mock_conn.rollback.assert_called_once()


def test_mcp_session_recording_replay_and_audit_export():
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["version"] == "0.4.0"

        login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        jwt_hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # 1. Verify unauthorized MCP probe is audited and recorded as auth_failed session
        bad_probe = client.post(
            "/mcp",
            headers={"Authorization": "Bearer mcp_bst_invalid_forged_token_999"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert bad_probe.status_code == 401

        blocked_sessions = client.get("/api/mcp-sessions?has_blocked=true", headers=jwt_hdr).json()
        assert len(blocked_sessions) >= 1
        assert blocked_sessions[0]["status"] == "auth_failed"

        # 2. Register PostgreSQL asset & DBA agent
        pg_id = client.post(
            "/api/assets",
            headers=jwt_hdr,
            json={
                "name": "prod-pg-replay",
                "category": "database",
                "protocol": "sql",
                "host": "198.51.100.30",
                "port": 5432,
                "zone": "prod-db",
                "credentials": {"username": "dba_ro", "password": "HiddenDbPassword"},
                "extra_config": {"db_engine": "postgresql", "database": "orders_db"},
            },
        ).json()["id"]

        ag_dba = client.post(
            "/api/agents",
            headers=jwt_hdr,
            json={
                "name": "replay-dba-agent",
                "max_risk_level": "L3",
                "require_l3_approval": True,
                "allowed_zones": ["prod-db"],
            },
        ).json()
        dba_hdr = {"Authorization": f"Bearer {ag_dba['plain_token']}"}

        # 3. Full MCP session lifecycle: initialize -> notification -> L1 SQL -> L3 SQL + Admin Approval
        init_res = client.post(
            "/mcp",
            headers=dba_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "OpsCopilotClient", "version": "1.2.0"},
                },
            },
        )
        assert init_res.status_code == 200
        mcp_sid = init_res.headers.get("Mcp-Session-Id")
        assert mcp_sid and mcp_sid.startswith("ms_")

        sess_hdr = {**dba_hdr, "Mcp-Session-Id": mcp_sid}

        # Send initialized notification
        notif_res = client.post("/mcp", headers=sess_hdr, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert notif_res.status_code == 202

        with patch("app.connectors.sql_conn.SQLConnector.execute") as mock_sql:
            mock_sql.return_value = ExecutionResult(
                True, 0, '{"engine":"postgresql","row_count":1,"rows":[{"cnt":88}]}', "", 11
            )
            client.post(
                "/mcp",
                headers=sess_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "bastion_exec_sql", "arguments": {"asset_id": pg_id, "sql": "SELECT COUNT(*) AS cnt FROM orders"}},
                },
            )

        upd_res = client.post(
            "/mcp",
            headers=sess_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "bastion_exec_sql",
                    "arguments": {"asset_id": pg_id, "sql": "UPDATE orders SET status = 'done' WHERE id = 77"},
                },
            },
        ).json()["result"]
        ticket_id = json.loads(upd_res["content"][0]["text"])["approval_id"]

        with patch("app.connectors.sql_conn.SQLConnector.execute") as mock_sql_exec:
            mock_sql_exec.return_value = ExecutionResult(
                True, 0, '{"engine":"postgresql","status":"COMMITTED","affected_rows":1}', "", 16
            )
            client.post(
                f"/api/approvals/{ticket_id}/review",
                headers=jwt_hdr,
                json={"action": "approve", "review_note": "Approved for replay test"},
            )

        # 4. Inspect full session replay trace
        replay = client.get(f"/api/mcp-sessions/{mcp_sid}/replay", headers=jwt_hdr).json()
        assert replay["session"]["agent_name"] == "replay-dba-agent"
        assert "OpsCopilotClient" in replay["session"]["client_name"]
        assert replay["session"]["tool_call_count"] == 2
        assert replay["session"]["approval_count"] == 1

        event_types = [e["event_type"] for e in replay["events"]]
        directions = {e["direction"] for e in replay["events"]}
        assert "conn_open" in event_types
        assert "rpc_request" in event_types
        assert "policy_decision" in event_types
        assert "connector_exec" in event_types
        assert "rpc_response" in event_types
        assert "human_approval" in event_types
        assert {"agent_to_bastion", "bastion_guardrail", "bastion_to_asset", "bastion_to_agent", "admin_review"}.issubset(directions)

        # 5. Verify audit log detail & CSV export
        logs = client.get(f"/api/audit-logs?session_id={mcp_sid}", headers=jwt_hdr).json()
        assert len(logs) >= 3
        detail = client.get(f"/api/audit-logs/{logs[0]['id']}", headers=jwt_hdr).json()
        assert detail["session_id"] == mcp_sid

        csv_resp = client.get("/api/audit-logs/export/csv", headers=jwt_hdr)
        assert csv_resp.status_code == 200
        assert "SessionID" in csv_resp.text
        assert mcp_sid in csv_resp.text


def test_multi_source_iam_local_ad_feishu_and_rbac():
    from urllib.parse import parse_qs, urlparse

    with TestClient(app) as client:
        admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        assert admin_login.status_code == 200
        admin_hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # 1. Prevent locking out sole admin
        me = client.get("/api/auth/me", headers=admin_hdr).json()
        lockout_try = client.put(f"/api/iam/users/{me['id']}", headers=admin_hdr, json={"enabled": False})
        assert lockout_try.status_code == 400

        # 2. Local user creation & Auditor RBAC enforcement
        aud_create = client.post(
            "/api/iam/users",
            headers=admin_hdr,
            json={
                "username": "sec_auditor",
                "display_name": "安全审计员",
                "password": "AuditorPass99!",
                "role": "auditor",
            },
        )
        assert aud_create.status_code == 201

        aud_login = client.post(
            "/api/auth/login",
            json={"username": "sec_auditor", "password": "AuditorPass99!", "auth_source": "local"},
        )
        assert aud_login.status_code == 200
        aud_hdr = {"Authorization": f"Bearer {aud_login.json()['access_token']}"}

        # Auditor can read sessions & audits, but CANNOT create assets or manage IAM
        assert client.get("/api/mcp-sessions", headers=aud_hdr).status_code == 200
        assert client.get("/api/iam/users", headers=aud_hdr).status_code == 403
        assert client.post(
            "/api/assets",
            headers=aud_hdr,
            json={"name": "unauth-asset", "protocol": "ssh", "host": "198.51.100.99", "port": 22},
        ).status_code == 403

        # 3. Active Directory Search+Bind Login & Admin Group Promotion
        client.put(
            "/api/iam/providers/ad",
            headers=admin_hdr,
            json={
                "enabled": True,
                "config": {
                    "server_url": "ldap://ad.example.com:389",
                    "auth_mode": "search_bind",
                    "bind_dn": "CN=svc_ldap,CN=Users,DC=example,DC=com",
                    "base_dn": "DC=example,DC=com",
                    "admin_group_dn": "CN=BastionAdmins,OU=Groups,DC=example,DC=com",
                    "default_role": "operator",
                },
                "secrets": {"bind_password": "SvcBindSecretPassword"},
            },
        )

        mock_entry = MagicMock()
        mock_entry.entry_dn = "CN=Wang Wei,OU=IT,DC=example,DC=com"
        mock_entry.displayName = "王伟 (AD域控)"
        mock_entry.mail = "wangwei@example.com"
        mock_entry.memberOf = ["CN=BastionAdmins,OU=Groups,DC=example,DC=com"]

        mock_svc_conn = MagicMock()
        mock_svc_conn.entries = [mock_entry]
        mock_user_conn = MagicMock()

        with patch("app.iam._build_ldap_server", return_value=MagicMock()), patch(
            "app.iam.Connection", side_effect=[mock_svc_conn, mock_user_conn]
        ):
            ad_login = client.post(
                "/api/auth/login",
                json={"username": "CORP\\wangwei", "password": "DomainPass123!", "auth_source": "ad"},
            )
            assert ad_login.status_code == 200
            ad_data = ad_login.json()
            assert ad_data["auth_source"] == "ad"
            assert ad_data["role"] == "admin"  # Promoted via AD admin_group_dn

        # 4. Feishu OAuth2 SSO Flow + Tenant Whitelist Verification
        client.put(
            "/api/iam/providers/feishu",
            headers=admin_hdr,
            json={
                "enabled": True,
                "config": {
                    "app_id": "cli_test_app_12345",
                    "allowed_tenant_key": "tenant_corp_001",
                    "default_role": "operator",
                },
                "secrets": {"app_secret": "feishu_secret_xyz"},
            },
        )

        url_res = client.get("/api/auth/feishu/authorize-url")
        assert url_res.status_code == 200
        parsed_qs = parse_qs(urlparse(url_res.json()["authorize_url"]).query)
        valid_state = parsed_qs["state"][0]

        mock_http_client = MagicMock()
        mock_http_client.__enter__.return_value = mock_http_client
        mock_http_client.post.side_effect = [
            MagicMock(json=lambda: {"code": 0, "app_access_token": "aat_mock_1"}),
            MagicMock(json=lambda: {"code": 0, "data": {"access_token": "uat_mock_1"}}),
        ]
        mock_http_client.get.return_value = MagicMock(
            json=lambda: {
                "code": 0,
                "data": {
                    "open_id": "ou_feishu_88889999",
                    "name": "李明 (飞书)",
                    "email": "liming@example.com",
                    "tenant_key": "tenant_corp_001",
                },
            }
        )

        with patch("app.iam.httpx.Client", return_value=mock_http_client):
            cb_res = client.get(f"/api/auth/feishu/callback?code=mock_code_abc&state={valid_state}")
            assert cb_res.status_code == 200
            assert "localStorage.setItem" in cb_res.text

        # Verify all 4 users (admin, sec_auditor, wangwei[ad], liming[feishu]) are tracked in IAM
        all_users = client.get("/api/iam/users", headers=admin_hdr).json()
        sources = {u["auth_source"] for u in all_users}
        assert sources == {"local", "ad", "feishu"}
