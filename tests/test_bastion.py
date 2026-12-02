"""End-to-end tests for AI Ops Bastion: Crypto, Policy Engine, Multi-Protocol Assets, and MCP Gateway."""

import json
import os
import tempfile
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

# Point DB to isolated temp file before importing app modules
_TMP_DIR = tempfile.mkdtemp(prefix="bastion_test_")
os.environ["BASTION_DATA_DIR"] = _TMP_DIR
os.environ["BASTION_DB_PATH"] = os.path.join(_TMP_DIR, "test_bastion.db")
os.environ["BASTION_ADMIN_USER"] = "admin"
os.environ["BASTION_ADMIN_PASSWORD"] = "TestAdminPass123!"
os.environ["BASTION_MASTER_KEY"] = "unit-test-master-secret-key-32bytes!"

from app.connectors.base import ExecutionResult
from app.crypto import decrypt_credentials, encrypt_credentials, mask_credential_summary
from app.main import app
from app.policy import classify_api_call, classify_command, redact_sensitive_output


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


def test_policy_classification_and_redaction():
    # L1 read-only across protocols
    assert classify_command("ssh", "ps aux | grep nginx | head -n 5")[0] == "L1"
    assert classify_command("ssh", "display bgp peer")[0] == "L1"
    assert classify_command("winrm", "Get-Service | Where-Object {$_.Status -eq 'Running'}")[0] == "L1"
    assert classify_command("telnet", "show ip interface brief")[0] == "L1"

    # L2 probe
    assert classify_command("ssh", "ping -c 3 8.8.8.8")[0] == "L2"
    assert classify_command("ssh", "nginx -t")[0] == "L2"

    # L3 state-changing
    assert classify_command("ssh", "systemctl restart nginx")[0] == "L3"
    assert classify_api_call("POST", "/api/v1/firewall/rules")[0] == "L3"
    assert classify_api_call("GET", "/api/v1/clusters")[0] == "L1"

    # Hard-blocked dangerous commands & injection bypasses
    assert classify_command("ssh", "rm -rf /")[0] == "BLOCKED"
    assert classify_command("ssh", "ls /tmp | bash")[0] == "BLOCKED"
    assert classify_command("ssh", "echo $(cat /etc/passwd)")[0] == "BLOCKED"
    assert classify_command("winrm", "Format-Volume -DriveLetter C")[0] == "BLOCKED"
    assert classify_command("telnet", "write erase")[0] == "BLOCKED"
    assert classify_api_call("GET", "http://evil.example.com/ssrf")[0] == "BLOCKED"

    # Sensitive output redaction
    dirty = "db_password = 'MySecretPassword99'\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc\ncipher %^%#SecretHash%^%#"
    cleaned = redact_sensitive_output(dirty)
    assert "MySecretPassword99" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "SecretHash" not in cleaned
    assert "[REDACTED" in cleaned


def test_control_plane_and_mcp_gateway_workflow():
    with TestClient(app) as client:
        # 1. Health check
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["version"] == "0.1.0"
        assert set(h.json()["protocols"]) == {"ssh", "winrm", "telnet", "api"}

        # 2. Admin login
        login = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass123!"})
        assert login.status_code == 200
        jwt_hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # 3. Built-in Skills seeded
        skills = client.get("/api/skills", headers=jwt_hdr).json()
        assert len(skills) >= 5

        # 4. Register multi-protocol assets (SSH + WinRM + API + Telnet)
        ssh_asset = client.post(
            "/api/assets",
            headers=jwt_hdr,
            json={
                "name": "prod-linux-01",
                "category": "linux",
                "protocol": "ssh",
                "host": "198.51.100.10",
                "port": 22,
                "zone": "prod-core",
                "credentials": {"username": "ops", "password": "HiddenSshPassword"},
            },
        )
        assert ssh_asset.status_code == 201
        ssh_id = ssh_asset.json()["id"]
        assert "HiddenSshPassword" not in json.dumps(ssh_asset.json())

        api_asset = client.post(
            "/api/assets",
            headers=jwt_hdr,
            json={
                "name": "cloud-fw-gateway",
                "category": "security",
                "protocol": "api",
                "host": "198.51.100.20",
                "port": 443,
                "zone": "dmz",
                "credentials": {"auth_type": "bearer", "token": "HiddenApiToken"},
                "extra_config": {"scheme": "https", "verify_ssl": False},
            },
        )
        assert api_asset.status_code == 201
        api_id = api_asset.json()["id"]

        # 5. Create two MCP Agents: one L1 Read-Only (prod-core only), one L3 with HITL approval
        ag_readonly = client.post(
            "/api/agents",
            headers=jwt_hdr,
            json={
                "name": "readonly-inspector",
                "max_risk_level": "L1",
                "allowed_zones": ["prod-core"],
            },
        ).json()
        ro_token = ag_readonly["plain_token"]

        ag_ops = client.post(
            "/api/agents",
            headers=jwt_hdr,
            json={
                "name": "secops-responder",
                "max_risk_level": "L3",
                "require_l3_approval": True,
                "allowed_zones": ["*"],
            },
        ).json()
        ops_token = ag_ops["plain_token"]

        # 6. MCP Initialize & Tools List via Streamable HTTP
        ro_hdr = {"Authorization": f"Bearer {ro_token}"}
        init_resp = client.post(
            "/mcp",
            headers=ro_hdr,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        )
        assert init_resp.status_code == 200
        assert init_resp.json()["result"]["serverInfo"]["version"] == "0.1.0"

        tools_resp = client.post("/mcp", headers=ro_hdr, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp.json()["result"]["tools"]}
        assert "bastion_exec_command" in tool_names
        assert "bastion_call_api" in tool_names

        # 7. Zone isolation: readonly-inspector only sees prod-core, not dmz
        list_res = client.post(
            "/mcp",
            headers=ro_hdr,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bastion_list_assets", "arguments": {}}},
        ).json()["result"]
        assets_seen = json.loads(list_res["content"][0]["text"])["authorized_assets"]
        assert len(assets_seen) == 1
        assert assets_seen[0]["name"] == "prod-linux-01"

        # 8. L1 Read-Only command execution with output redaction
        with patch("app.connectors.ssh_conn.SSHConnector.execute") as mock_ssh:
            mock_ssh.return_value = ExecutionResult(
                True, 0, "up 42 days\napi_key=ShouldBeRedacted12345", "", 15
            )
            exec_res = client.post(
                "/mcp",
                headers=ro_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "bastion_exec_command", "arguments": {"asset_id": ssh_id, "command": "uptime"}},
                },
            ).json()["result"]
            assert exec_res["isError"] is False
            assert "ShouldBeRedacted12345" not in exec_res["content"][0]["text"]
            assert "[REDACTED]" in exec_res["content"][0]["text"]

        # 9. L1 agent blocked from L3 command
        denied_res = client.post(
            "/mcp",
            headers=ro_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "bastion_exec_command", "arguments": {"asset_id": ssh_id, "command": "systemctl restart nginx"}},
            },
        ).json()["result"]
        assert denied_res["isError"] is True
        assert "权限不足" in denied_res["content"][0]["text"]

        # 10. L3 agent triggers Out-of-Band Approval workflow -> Admin approves -> Gateway executes
        ops_hdr = {"Authorization": f"Bearer {ops_token}"}
        pending_res = client.post(
            "/mcp",
            headers=ops_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "bastion_call_api",
                    "arguments": {
                        "asset_id": api_id,
                        "method": "POST",
                        "endpoint_path": "/api/v1/blacklist",
                        "json_body": {"ip": "203.0.113.99", "ttl": 3600},
                        "reason": "封禁高频扫描外部攻击源",
                    },
                },
            },
        ).json()["result"]
        pending_data = json.loads(pending_res["content"][0]["text"])
        assert pending_data["status"] == "PENDING_APPROVAL"
        ticket_id = pending_data["approval_id"]

        with patch("app.connectors.api_conn.APIConnector.execute") as mock_api:
            mock_api.return_value = ExecutionResult(True, 200, '{"result":"blocked_ok"}', "", 28)
            rev = client.post(
                f"/api/approvals/{ticket_id}/review",
                headers=jwt_hdr,
                json={"action": "approve", "review_note": "已核实为外网恶意扫描源，同意封禁"},
            )
            assert rev.status_code == 200
            assert rev.json()["status"] == "executed"

        # Agent queries approval ticket status
        chk = client.post(
            "/mcp",
            headers=ops_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "bastion_get_approval", "arguments": {"approval_id": ticket_id}},
            },
        ).json()["result"]
        chk_data = json.loads(chk["content"][0]["text"])
        assert chk_data["status"] == "executed"
        assert "blocked_ok" in chk_data["execution_output"]
