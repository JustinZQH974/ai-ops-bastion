"""
Governed File Transfer Connector & Security Guardrails (SFTP over SSH / WinRM PowerShell)
with SHA-256 Integrity Checksum & Full MLPS 2.0 Audit Trail.
"""

import base64
import hashlib
import io
import posixpath
import re
import time
from typing import Any, Dict, Optional, Tuple

import paramiko
import winrm

from app.connectors.base import ExecutionResult
from app.database import get_conn, utc_now_iso
from app.policy import redact_sensitive_output

MAX_TRANSFER_BYTES = 2 * 1024 * 1024  # 2 MB cap per MCP transfer

BLOCKED_FILE_PATTERNS = [
    (re.compile(r"(^|/)(etc/(shadow|gshadow|sudoers|passwd)|boot/|proc/|sys/|dev/)", re.I), "禁止读写操作系统核心认证与内核目录"),
    (re.compile(r"\.ssh/(authorized_keys|id_rsa|id_ed25519|id_ecdsa)", re.I), "禁止读写 SSH 免密公钥与私钥文件"),
    (re.compile(r"(system32[\\/]+config[\\/]+(sam|system|security)|ntds\.dit)", re.I), "禁止读写 Windows SAM/AD 核心凭据库"),
    (re.compile(r"(^|[\\/])\.\.([\\/]|$)"), "禁止包含目录穿越序列 (..) 的高危路径操作"),
]


def classify_file_transfer(direction: str, remote_path: str, size_bytes: int = 0) -> Tuple[str, str]:
    """
    Classify file upload/download operation:
    - Critical credential/system paths or path traversal -> BLOCKED
    - Oversized payload -> BLOCKED
    - File download -> L2 (read inspection with SHA-256 logging & sensitive redaction)
    - File upload -> L3 (remote filesystem modification, subject to Four-Eyes approval)
    """
    path_clean = (remote_path or "").strip()
    if not path_clean:
        return "BLOCKED", "远程文件路径不能为空"

    if size_bytes > MAX_TRANSFER_BYTES:
        return "BLOCKED", f"文件大小 ({size_bytes} bytes) 超出单次受控传输上限 ({MAX_TRANSFER_BYTES} bytes)"

    for rx, reason in BLOCKED_FILE_PATTERNS:
        if rx.search(path_clean):
            return "BLOCKED", f"触发文件传输安全红线：{reason} ({path_clean})"

    if direction == "download":
        return "L2", f"受控文件读取下载: {path_clean}"
    return "L3", f"受控文件写入上传（生产文件变更）: {path_clean}"


def decode_file_payload(content: str, encoding: str = "utf-8") -> bytes:
    if (encoding or "utf-8").lower() == "base64":
        return base64.b64decode(content.encode("ascii"))
    return content.encode("utf-8")


def _open_ssh_client(asset: Dict[str, Any], creds: Dict[str, Any]) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey_str = (creds.get("private_key") or "").strip()
    pkey = None
    if pkey_str:
        for key_cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try:
                pkey = key_cls.from_private_key(io.StringIO(pkey_str))
                break
            except Exception:
                continue
    client.connect(
        hostname=asset["host"],
        port=int(asset.get("port") or 22),
        username=creds.get("username") or "root",
        password=creds.get("password") or None,
        pkey=pkey,
        timeout=12,
        banner_timeout=12,
        auth_timeout=12,
        look_for_keys=False,
        allow_agent=False,
    )
    return client


def execute_file_transfer(
    asset: Dict[str, Any],
    creds: Dict[str, Any],
    payload: Dict[str, Any],
) -> Tuple[ExecutionResult, int, str]:
    """
    Execute governed file upload or download on SSH (SFTP) or WinRM asset.
    Returns (ExecutionResult, file_size_bytes, sha256_hex).
    """
    t0 = time.perf_counter()
    proto = (asset.get("protocol") or "").lower()
    direction = (payload.get("direction") or "download").lower()
    remote_path = (payload.get("remote_path") or "").strip()
    encoding = (payload.get("encoding") or "utf-8").lower()

    try:
        if proto == "ssh":
            norm_path = posixpath.normpath(remote_path) if remote_path.startswith("/") else remote_path
            ssh = _open_ssh_client(asset, creds)
            try:
                sftp = ssh.open_sftp()
                try:
                    if direction == "upload":
                        raw_bytes = decode_file_payload(payload.get("content") or "", encoding)
                        if len(raw_bytes) > MAX_TRANSFER_BYTES:
                            return ExecutionResult(False, 1, "", "文件超出受控大小上限", 0), len(raw_bytes), ""
                        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                        with sftp.file(norm_path, "wb") as rf:
                            rf.write(raw_bytes)
                        ms = int((time.perf_counter() - t0) * 1000)
                        msg = f"SFTP 上传成功: {norm_path} ({len(raw_bytes)} bytes, SHA256={sha256_hex})"
                        return ExecutionResult(True, 0, msg, "", ms), len(raw_bytes), sha256_hex

                    # Download via SFTP
                    st = sftp.stat(norm_path)
                    if st.st_size > MAX_TRANSFER_BYTES:
                        return (
                            ExecutionResult(False, 1, "", f"远程文件大小 ({st.st_size} bytes) 超过安全下载上限", 0),
                            int(st.st_size),
                            "",
                        )
                    with sftp.file(norm_path, "rb") as rf:
                        data = rf.read(MAX_TRANSFER_BYTES + 1)
                    sha256_hex = hashlib.sha256(data).hexdigest()
                    ms = int((time.perf_counter() - t0) * 1000)
                    try:
                        text_preview = redact_sensitive_output(data.decode("utf-8"))
                        out = f"[文件: {norm_path} | 大小: {len(data)} bytes | SHA256: {sha256_hex}]\n{text_preview}"
                    except UnicodeDecodeError:
                        b64 = base64.b64encode(data).decode("ascii")
                        out = f"[二进制文件: {norm_path} | 大小: {len(data)} bytes | SHA256: {sha256_hex} | Base64]\n{b64}"
                    return ExecutionResult(True, 0, out, "", ms), len(data), sha256_hex
                finally:
                    sftp.close()
            finally:
                ssh.close()

        elif proto == "winrm":
            extra = asset.get("extra_config") or {}
            scheme = "https" if extra.get("use_ssl") else "http"
            endpoint = f"{scheme}://{asset['host']}:{asset.get('port') or 5985}/wsman"
            sess = winrm.Session(
                endpoint,
                auth=(creds.get("username") or "Administrator", creds.get("password") or ""),
                transport=extra.get("transport") or "ntlm",
                server_cert_validation="ignore",
            )
            safe_ps_path = remote_path.replace("'", "''")
            if direction == "upload":
                raw_bytes = decode_file_payload(payload.get("content") or "", encoding)
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                b64_payload = base64.b64encode(raw_bytes).decode("ascii")
                ps_script = f"[IO.File]::WriteAllBytes('{safe_ps_path}', [Convert]::FromBase64String('{b64_payload}'))"
                r = sess.run_ps(ps_script)
                ms = int((time.perf_counter() - t0) * 1000)
                if r.status_code != 0:
                    return ExecutionResult(False, r.status_code, "", r.std_err.decode("utf-8", "replace"), ms), len(raw_bytes), sha256_hex
                return (
                    ExecutionResult(True, 0, f"WinRM 文件上传成功: {remote_path} ({len(raw_bytes)} bytes, SHA256={sha256_hex})", "", ms),
                    len(raw_bytes),
                    sha256_hex,
                )
            else:
                ps_script = (
                    f"$b = [IO.File]::ReadAllBytes('{safe_ps_path}'); "
                    f"if ($b.Length -gt {MAX_TRANSFER_BYTES}) {{ throw 'FILE_TOO_LARGE' }}; "
                    f"[Convert]::ToBase64String($b)"
                )
                r = sess.run_ps(ps_script)
                ms = int((time.perf_counter() - t0) * 1000)
                if r.status_code != 0:
                    return ExecutionResult(False, r.status_code, "", r.std_err.decode("utf-8", "replace"), ms), 0, ""
                data = base64.b64decode(r.std_out.decode("ascii", "ignore").strip())
                sha256_hex = hashlib.sha256(data).hexdigest()
                try:
                    text_preview = redact_sensitive_output(data.decode("utf-8"))
                    out = f"[文件: {remote_path} | 大小: {len(data)} bytes | SHA256: {sha256_hex}]\n{text_preview}"
                except UnicodeDecodeError:
                    out = f"[二进制文件: {remote_path} | 大小: {len(data)} bytes | SHA256: {sha256_hex} | Base64]\n{base64.b64encode(data).decode('ascii')}"
                return ExecutionResult(True, 0, out, "", ms), len(data), sha256_hex

        else:
            return ExecutionResult(False, 1, "", f"协议 [{proto}] 不支持文件传输（仅支持 ssh/SFTP 与 winrm）", 0), 0, ""
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        return ExecutionResult(False, 1, "", str(exc), ms), 0, ""


def record_file_transfer_ledger(
    *,
    session_id: str = "",
    conversation_id: str = "",
    agent_id: Optional[int],
    agent_name: str,
    matched_username: str = "",
    asset_id: int,
    asset_name: str,
    protocol: str,
    direction: str,
    remote_path: str,
    file_size: int,
    sha256_hash: str,
    status: str,
    approval_id: Optional[int] = None,
    client_ip: str = "",
) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO file_transfers (
                session_id, conversation_id, agent_id, agent_name, matched_username,
                asset_id, asset_name, protocol, direction, remote_path,
                file_size, sha256_hash, status, approval_id, client_ip, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id or "",
                conversation_id or "",
                agent_id,
                agent_name,
                matched_username or "",
                asset_id,
                asset_name,
                protocol,
                direction,
                remote_path[:500],
                int(file_size or 0),
                sha256_hash or "",
                status,
                approval_id,
                client_ip or "",
                utc_now_iso(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()
