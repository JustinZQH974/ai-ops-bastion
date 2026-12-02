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
from app.database import init_db
from app.guardrail import ensure_default_danger_guard
from app.iam import ensure_default_admin_and_providers
from app.main import app
from app.mfa import ensure_default_mfa_provider
from app.policy import classify_api_call, classify_command, classify_sql_query, redact_sensitive_output

init_db()
ensure_default_admin_and_providers()
ensure_default_mfa_provider()
ensure_default_danger_guard()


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
        assert h.json()["version"] == "0.7.0"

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


def test_mcp_dynamic_feishu_mfa_default_off_and_challenge_flow():
    import re

    with TestClient(app) as client:
        admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        admin_hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # 1. Verify MCP MFA is OFF by default
        prov = client.get("/api/iam/providers", headers=admin_hdr).json()
        assert prov["mcp_mfa"]["enabled"] is False

        ag = client.post(
            "/api/agents",
            headers=admin_hdr,
            json={"name": "mfa-test-agent", "max_risk_level": "L1", "mfa_policy": "inherit"},
        ).json()
        ag_hdr = {"Authorization": f"Bearer {ag['plain_token']}"}

        init_r = client.post("/mcp", headers=ag_hdr, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        sid = init_r.headers["Mcp-Session-Id"]
        sess_hdr = {**ag_hdr, "Mcp-Session-Id": sid}

        # While MFA is OFF, tool call succeeds directly without OTP challenge
        direct_call = client.post(
            "/mcp",
            headers=sess_hdr,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bastion_list_assets", "arguments": {}}},
        ).json()["result"]
        assert "authorized_assets" in direct_call["content"][0]["text"]

        # 2. Admin enables Feishu Bot Dynamic MFA
        client.put(
            "/api/iam/providers/mcp_mfa",
            headers=admin_hdr,
            json={
                "enabled": True,
                "config": {"trigger_scope": "all_tools", "verified_ttl_minutes": 30, "bot_mode": "webhook"},
                "secrets": {
                    "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/mock_hook_001",
                    "webhook_sign_secret": "mock_sign_secret_key",
                },
            },
        )

        captured_cards = []

        def fake_feishu_post(url, json=None, **kwargs):
            captured_cards.append(json)
            m = MagicMock()
            m.json.return_value = {"code": 0, "msg": "success"}
            return m

        mock_http = MagicMock()
        mock_http.__enter__.return_value = mock_http
        mock_http.post.side_effect = fake_feishu_post

        # 3. Agent calls MCP tool -> intercepted with MFA_REQUIRED and Feishu Bot pushes 6-digit OTP
        with patch("app.mfa.httpx.Client", return_value=mock_http):
            chal_res = client.post(
                "/mcp",
                headers=sess_hdr,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bastion_list_assets", "arguments": {}}},
            ).json()["result"]

        chal_payload = json.loads(chal_res["content"][0]["text"])
        assert chal_payload["status"] == "MFA_REQUIRED"
        cid = chal_payload["challenge_id"]
        assert len(captured_cards) == 1
        assert "sign" in captured_cards[0]  # Webhook signature calculated

        # Extract the 6-digit OTP sent to Feishu card
        card_str = json.dumps(captured_cards[0], ensure_ascii=False)
        otp_match = re.search(r"\*\*`(\d{6})`\*\*", card_str)
        assert otp_match is not None
        real_otp = otp_match.group(1)

        # 4. Wrong OTP rejected
        wrong_try = client.post(
            "/mcp",
            headers=sess_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "bastion_verify_mfa", "arguments": {"challenge_id": cid, "otp_code": "000000"}},
            },
        ).json()["result"]
        assert wrong_try["isError"] is True
        assert "WRONG_CODE" in wrong_try["content"][0]["text"]

        # 5. Correct OTP unlocks session
        ok_verify = client.post(
            "/mcp",
            headers=sess_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "bastion_verify_mfa", "arguments": {"challenge_id": cid, "otp_code": real_otp}},
            },
        ).json()["result"]
        assert ok_verify["isError"] is False
        assert "MFA_VERIFIED" in ok_verify["content"][0]["text"]

        # Ensure raw OTP was redacted from audit logs and replay events
        audits_txt = json.dumps(client.get(f"/api/audit-logs?session_id={sid}", headers=admin_hdr).json())
        assert real_otp not in audits_txt

        # 6. Retrying the MCP tool now succeeds within authorized MFA window!
        unlocked_call = client.post(
            "/mcp",
            headers=sess_hdr,
            json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "bastion_list_assets", "arguments": {}}},
        ).json()["result"]
        assert "authorized_assets" in unlocked_call["content"][0]["text"]

        # 7. Admin revokes all active MFA sessions & turns MFA back OFF
        rev_res = client.post("/api/iam/providers/mcp_mfa/revoke-sessions", headers=admin_hdr).json()
        assert rev_res["revoked_count"] >= 1
        client.put("/api/iam/providers/mcp_mfa", headers=admin_hdr, json={"enabled": False, "config": {}, "secrets": {}})


def test_configurable_danger_guardrail_toggle_and_custom_rules():
    with TestClient(app) as client:
        admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        admin_hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # 1. Verify built-in guardrail rules are seeded
        ov = client.get("/api/guardrails/settings", headers=admin_hdr).json()
        assert ov["enabled"] is True
        assert ov["stats"]["builtin_rules"] >= 14

        # 2. Create SSH asset & L3 agent
        ssh_id = client.post(
            "/api/assets",
            headers=admin_hdr,
            json={"name": "prod-pay-node", "category": "linux", "protocol": "ssh", "host": "198.51.100.88", "port": 22, "zone": "pay"},
        ).json()["id"]
        ag = client.post(
            "/api/agents",
            headers=admin_hdr,
            json={"name": "pay-ops-agent", "max_risk_level": "L3", "require_l3_approval": True, "allowed_zones": ["pay"]},
        ).json()
        ag_hdr = {"Authorization": f"Bearer {ag['plain_token']}"}

        # 3. Admin adds custom high-risk rule blocking stop/restart of payment-core
        custom_rule = client.post(
            "/api/guardrails/rules",
            headers=admin_hdr,
            json={
                "rule_code": "CUS-PAY-001",
                "name": "禁止停止核心支付清算服务",
                "scope_protocol": "ssh",
                "match_type": "regex",
                "pattern": r"systemctl\s+(stop|restart)\s+payment-core",
                "severity": "critical",
                "action": "block",
                "reason": "核心支付服务禁止由智能体停止或重启",
            },
        ).json()
        rule_id = custom_rule["id"]

        # 4. Agent tries to stop payment-core -> Automatically BLOCKED and hit_count increments!
        blk_call = client.post(
            "/mcp",
            headers=ag_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "bastion_exec_command", "arguments": {"asset_id": ssh_id, "command": "systemctl stop payment-core"}},
            },
        ).json()["result"]
        assert blk_call["isError"] is True
        assert "CUS-PAY-001" in blk_call["content"][0]["text"]

        rules_after = client.get("/api/guardrails/rules?protocol=ssh", headers=admin_hdr).json()
        matched_r = next(r for r in rules_after if r["id"] == rule_id)
        assert matched_r["hit_count"] == 1

        # 5. Admin enables Lockdown mode (block_all_l3=True) -> even normal L3 command is immediately auto-blocked
        client.put(
            "/api/guardrails/settings",
            headers=admin_hdr,
            json={"enabled": True, "config": {"block_all_l3": True, "block_sql_no_where": True, "block_sql_stacked": True}},
        )
        lockdown_call = client.post(
            "/mcp",
            headers=ag_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "bastion_exec_command", "arguments": {"asset_id": ssh_id, "command": "systemctl reload nginx"}},
            },
        ).json()["result"]
        assert lockdown_call["isError"] is True
        assert "封网高危自动拦截模式" in lockdown_call["content"][0]["text"]

        # 6. Admin toggles global Danger Guardrail OFF -> command falls back to L3 pending approval instead of hard block
        client.put(
            "/api/guardrails/settings",
            headers=admin_hdr,
            json={"enabled": False, "config": {"block_all_l3": False}},
        )
        fallback_call = client.post(
            "/mcp",
            headers=ag_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "bastion_exec_command", "arguments": {"asset_id": ssh_id, "command": "systemctl stop payment-core"}},
            },
        ).json()["result"]
        assert fallback_call["isError"] is False
        assert "PENDING_APPROVAL" in fallback_call["content"][0]["text"]

        # Re-enable guardrail
        client.put("/api/guardrails/settings", headers=admin_hdr, json={"enabled": True, "config": {"block_all_l3": False}})


def test_executive_dashboard_analytics_and_multi_theme_ui():
    with TestClient(app) as client:
        admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        admin_hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        analytics = client.get("/api/dashboard/analytics", headers=admin_hdr)
        assert analytics.status_code == 200
        data = analytics.json()
        assert data["version"] == "v0.7.0"
        assert len(data["hourly_trend"]) == 12
        assert set(data["by_protocol"].keys()) == {"ssh", "winrm", "sql", "api", "telnet"}
        assert set(data["by_risk_level"].keys()) == {"L1", "L2", "L3", "BLOCKED"}
        assert "danger_guard_enabled" in data["posture"]

        html_page = client.get("/").text
        css_sheet = client.get("/static/styles.css").text
        assert 'id="tab-dashboard"' in html_page
        for theme_id in ("tactical-dark", "enterprise-light", "aurora-glass", "cyber-matrix"):
            assert theme_id in html_page
            assert f'[data-theme="{theme_id}"]' in css_sheet
