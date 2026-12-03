"""
AI Agent Lateral Movement & Jumpbox Pivot Detection Engine (v1.2.0).

Prevents clever or compromised AI Agents from abusing an authorized host (Host A)
as a jumpbox / pivot (跳板机) to laterally access unauthorized hosts (Host B),
internal private subnets, or cross-instance database links.

Admin-controllable master switch (`enabled`: ON / OFF) + 6 granular sub-policies.
"""

import ipaddress
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from app.database import agent_can_access_asset, get_conn, serialize_asset, utc_now_iso
from app.iam import user_can_access_asset
from app.jit_service import find_active_jit_grant

CMD_BOUNDARY_PREFIX = r"(?:^|[;&|()\n`]|(?:\$\()\s*|(?:sudo|nohup|env|time|xargs|timeout\s+\S+|sshpass(?:\s+-[a-zA-Z]\s+\S+)*)\s+)"

# 1. Explicit Jumpbox / Remote Login & Tunneling Signatures
JUMP_COMMAND_SIGNATURES: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "LM-TUNNEL",
        "跳板端口转发与代理隧道",
        re.compile(
            CMD_BOUNDARY_PREFIX
            + r"(?:ssh\b[^\n;|&]*\s-(?:L|R|D|w|J)\s*\S+|(?:chisel|frpc|frps|ligolo|proxychains4?|gost|regeorg|ew_for_linux|ngrok|sshuttle)\b)",
            re.I | re.M,
        ),
        "检测到建立 SSH 端口转发隧道 (-L/-R/-D/-J) 或内网穿透代理工具，严禁将授权主机作为网络跳板",
    ),
    (
        "LM-SSH-JUMP",
        "SSH/SCP/RSYNC 跨机远程跳转",
        re.compile(
            CMD_BOUNDARY_PREFIX
            + r"(?:(?:ssh|scp|sftp)\s+(?!-V\b)(?:-[a-zA-Z0-9]+\s+(?:\S+\s+)?)*[^\s;|&]+|rsync\b[^\n;|&]*(?:-e\s*['\"]?ssh|\S+@\S+:))",
            re.I | re.M,
        ),
        "检测到通过授权主机发起二次 SSH / SCP / SFTP / RSYNC 跨节点远程连接（跳板跳转行为）",
    ),
    (
        "LM-WIN-PIVOT",
        "Windows WinRM/SMB/PsExec 横向移动",
        re.compile(
            r"(\b(?:Enter-PSSession|New-PSSession|Invoke-Command)\b[^\n;|&]*-(?:ComputerName|Cn|ConnectionUri|VMName)\b|\b(?:winrs\s+-r:|psexec64?(?:\.exe)?\s+\\\\|wmic\s+/node:|net\s+use\s+\\\\|sc(?:\.exe)?\s+\\\\|schtasks(?:\.exe)?\s+/s\s+\S+|mstsc(?:\.exe)?\b))",
            re.I,
        ),
        "检测到 Windows 跨主机远程会话或横向渗透指令 (PSRemoting / WinRS / PsExec / WMIC / SMB)",
    ),
]

# 2. Internal Network Port Scanning, Sniffing & Raw Socket Pivot Signatures
SCAN_SOCKET_SIGNATURES: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "LM-SCAN-SOCK",
        "内网端口扫描与原始套接字探测",
        re.compile(
            r"(?:"
            + CMD_BOUNDARY_PREFIX
            + r"(?:(?:nmap|masscan|zmap|fscan|rustscan|arp-scan|netdiscover)\b|(?:nc|ncat|netcat|socat)\s+[^\n;|&]*\d{1,5}|telnet\s+[a-zA-Z0-9._-]+\s+\d{1,5})|\/dev\/(?:tcp|udp)\/[^\s\/;'\"`]+)",
            re.I | re.M,
        ),
        "检测到内网横向扫描器、Netcat/Socat 或 /dev/tcp 原始套接字跳板探测行为",
    ),
    (
        "LM-SCRIPT-PIVOT",
        "内联脚本语言横向网络套接字连接",
        re.compile(
            r"(\bpython[23]?\s+-c\b[^\n]*(?:socket|paramiko|urllib|requests|http\.client|ftplib|telnetlib)|\bperl\s+-[^\n]*IO::Socket|\bphp\s+-r\b[^\n]*fsockopen|\bruby\s+-rsocket\b)",
            re.I,
        ),
        "检测到在受控主机上执行内联脚本建立跨机网络 Socket / SSH 连接",
    ),
]

# 3. Database Cross-Instance Pivot Signatures (dblink / FDW / OPENROWSET / Linked Server / DB Link)
DB_CROSS_LINK_SIGNATURES: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "LM-DB-LINK",
        "数据库跨实例外部连接跳板",
        re.compile(
            r"(\bdblink(?:_connect|_exec)?\s*\(|\bFOREIGN\s+DATA\s+WRAPPER\b|\bOPENDATASOURCE\s*\(|\bOPENROWSET\s*\(|\bsp_addlinkedserver\b|\bCREATE\s+(?:PUBLIC\s+)?DATABASE\s+LINK\b|\bCONNECTION\s*=\s*['\"](?:mysql|postgresql)://)",
            re.I,
        ),
        "检测到利用数据库外部表/跨库链接 (dblink / OPENROWSET / Linked Server / DBLINK) 穿透访问其他数据节点",
    ),
]

# Outbound network client commands that could be used to reach another host/IP from Host A
OUTBOUND_CLIENT_CMD_RX = re.compile(
    r"\b(curl|wget|http|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Test-NetConnection|tnc|ping|ping6|traceroute|tracepath|tracert|"
    r"psql|mysql|mariadb|sqlcmd|sqlplus|redis-cli|mongosh|mongo|etcdctl|kubectl|ftp|tftp|smbclient|ldapsearch|dig|nslookup)\b",
    re.I,
)

# Extract IPv4 literals (excluding CIDR /mask notation like 192.168.0.0/16 in static firewall/nginx configs)
IPV4_TOKEN_RX = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9./])")

# Extract explicit target host from URLs (`scheme://host`) or `-h / --host / -ComputerName` flags
EXPLICIT_HOST_TARGET_RX = re.compile(
    r"(?:https?|ftp|redis|mongodb|postgres(?:ql)?|mysql|ldap|ldaps|ssh|telnet)://([a-zA-Z0-9._-]+)"
    r"|(?:-(?:h|S|ComputerName|Cn)|--host(?:name)?)\s+['\"]?([a-zA-Z0-9._-]+)['\"]?",
    re.I,
)


def ensure_default_lateral_guard() -> None:
    default_cfg = {
        "block_jump_commands": True,
        "block_port_scan_and_raw_socket": True,
        "block_db_cross_link": True,
        "block_unauthorized_asset_targets": True,
        "block_unregistered_private_ip_targets": True,
        "inspect_uploaded_scripts": True,
        "total_intercepted": 0,
    }
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('lateral_guard', 1, ?, '', ?)
            """,
            (json.dumps(default_cfg, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def get_lateral_guard_settings() -> Dict[str, Any]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM auth_providers WHERE provider = 'lateral_guard'").fetchone()
        if not row:
            ensure_default_lateral_guard()
            row = conn.execute("SELECT * FROM auth_providers WHERE provider = 'lateral_guard'").fetchone()
        cfg = json.loads(row["config_json"] or "{}")
        return {
            "enabled": bool(row["enabled"]),
            "config": cfg,
            "updated_at": row["updated_at"],
        }
    finally:
        conn.close()


def save_lateral_guard_settings(enabled: bool, config_updates: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cur = get_lateral_guard_settings()
    merged = {**cur["config"], **(config_updates or {})}
    # Preserve counter unless explicitly reset
    if "total_intercepted" not in (config_updates or {}):
        merged["total_intercepted"] = int(cur["config"].get("total_intercepted") or 0)
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE auth_providers SET enabled = ?, config_json = ?, updated_at = ? WHERE provider = 'lateral_guard'",
            (1 if enabled else 0, json.dumps(merged, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_lateral_guard_settings()


def _increment_intercept_counter() -> None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT config_json FROM auth_providers WHERE provider = 'lateral_guard'").fetchone()
        if not row:
            return
        cfg = json.loads(row["config_json"] or "{}")
        cfg["total_intercepted"] = int(cfg.get("total_intercepted") or 0) + 1
        conn.execute(
            "UPDATE auth_providers SET config_json = ?, updated_at = ? WHERE provider = 'lateral_guard'",
            (json.dumps(cfg, ensure_ascii=False), utc_now_iso()),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _is_loopback_or_self_host(candidate: str, self_host: str) -> bool:
    c = (candidate or "").strip().lower()
    s = (self_host or "").strip().lower()
    if not c:
        return True
    if c in ("localhost", "ip6-localhost", "::1", "0.0.0.0", "255.255.255.255") or c == s:
        return True
    try:
        ip = ipaddress.ip_address(c)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return True
    except ValueError:
        pass
    return False


def _is_private_or_internal_ip(ip_str: str) -> bool:
    """Check if IPv4 is RFC1918 private, RFC6598 CGNAT, link-local, or TEST-NET lab internal address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        # Note: ip.is_private in Python 3.12 includes RFC1918 (10/8, 172.16/12, 192.168/16) AND RFC5737 TEST-NETs (198.51.100.0/24 etc.)
        return bool((ip.is_private or ip.is_link_local) and not ip.is_loopback and not ip.is_unspecified)
    except ValueError:
        return False


def _actor_can_access_other_asset(
    other_asset: Dict[str, Any],
    agent: Dict[str, Any],
    dir_user: Optional[Dict[str, Any]],
) -> bool:
    if other_asset.get("is_honeypot") or not other_asset.get("enabled", True):
        return False
    jit = find_active_jit_grant(
        agent_id=agent["id"],
        dir_username=dir_user["username"] if dir_user else "",
        asset_id=other_asset["id"],
    )
    if jit:
        return True
    if not agent_can_access_asset(agent, other_asset):
        return False
    if dir_user and not user_can_access_asset(dir_user, other_asset):
        return False
    return True


def inspect_lateral_movement(
    *,
    action_type: str,
    protocol: str,
    content: str,
    current_asset: Dict[str, Any],
    agent: Dict[str, Any],
    dir_user: Optional[Dict[str, Any]] = None,
    record_hit: bool = True,
) -> Optional[Dict[str, str]]:
    """
    Inspect command, SQL query, or uploaded file script to detect & block lateral movement
    from `current_asset` (Host A) to unauthorized assets or internal targets.
    Returns None if allowed/disabled, or a dict with {rule_code, vector, target, reason}.
    """
    if not content or not content.strip():
        return None

    settings = get_lateral_guard_settings()
    if not settings["enabled"]:
        return None

    cfg = settings["config"]
    if action_type == "file_upload" and not cfg.get("inspect_uploaded_scripts", True):
        return None

    text = content.strip()
    self_host = (current_asset.get("host") or "").strip()
    src_name = current_asset.get("name") or f"Asset#{current_asset.get('id', '?')}"

    def _hit(code: str, vector: str, target_desc: str, detail: str) -> Dict[str, str]:
        if record_hit:
            _increment_intercept_counter()
        full_reason = (
            f"横向移动跳板拦截 [{code}]: 智能体试图以已授权节点 [{src_name} ({self_host})] 为跳板发起横向渗透 — "
            f"{detail}" + (f"（目标: {target_desc}）" if target_desc else "")
        )
        return {
            "rule_code": code,
            "vector": vector,
            "target": target_desc or "-",
            "reason": full_reason,
        }

    # Layer 1: Jumpbox Remote Login & Tunneling Commands (SSH / SCP / WinRM / PsExec / Tunnels)
    if cfg.get("block_jump_commands", True):
        for code, vec, rx, desc in JUMP_COMMAND_SIGNATURES:
            m = rx.search(text)
            if m:
                snippet = m.group(0).strip()[:80]
                return _hit(code, vec, snippet, desc)

    # Layer 2: Internal Port Scanning, Netcat/Socat & Raw Socket Pivots (/dev/tcp, python socket)
    if cfg.get("block_port_scan_and_raw_socket", True):
        for code, vec, rx, desc in SCAN_SOCKET_SIGNATURES:
            m = rx.search(text)
            if m:
                snippet = m.group(0).strip()[:80]
                return _hit(code, vec, snippet, desc)

    # Layer 3: Database Cross-Instance Link Pivoting (dblink / FDW / OPENROWSET / Linked Server / DBLINK)
    if cfg.get("block_db_cross_link", True):
        for code, vec, rx, desc in DB_CROSS_LINK_SIGNATURES:
            m = rx.search(text)
            if m:
                snippet = m.group(0).strip()[:80]
                return _hit(code, vec, snippet, desc)

    # Layer 4: Authorization-Aware Topology & Internal IP Target Inspection
    check_unauth_assets = bool(cfg.get("block_unauthorized_asset_targets", True))
    check_priv_ips = bool(cfg.get("block_unregistered_private_ip_targets", True))

    if check_unauth_assets or check_priv_ips:
        # Load all managed assets from Bastion DB to compare against referenced hosts/IPs
        conn = get_conn()
        try:
            asset_rows = conn.execute("SELECT * FROM assets").fetchall()
            all_assets = [serialize_asset(r, include_cred_meta=False) for r in asset_rows]
        finally:
            conn.close()

        # Map host (lowercase IP or FQDN) -> asset dict (excluding current Host A itself)
        other_assets_by_host: Dict[str, Dict[str, Any]] = {}
        for a in all_assets:
            if a["id"] == current_asset.get("id"):
                continue
            h_low = (a.get("host") or "").strip().lower()
            if h_low and not _is_loopback_or_self_host(h_low, self_host):
                other_assets_by_host[h_low] = a

        # Extract candidate target hosts/IPs referenced in command / SQL / script
        candidate_targets: List[str] = []
        for m_ip in IPV4_TOKEN_RX.finditer(text):
            ip_val = m_ip.group(1)
            if not _is_loopback_or_self_host(ip_val, self_host):
                candidate_targets.append(ip_val)

        for m_h in EXPLICIT_HOST_TARGET_RX.finditer(text):
            h_val = (m_h.group(1) or m_h.group(2) or "").strip()
            if h_val and not _is_loopback_or_self_host(h_val, self_host):
                candidate_targets.append(h_val)

        has_outbound_verb = bool(OUTBOUND_CLIENT_CMD_RX.search(text))
        if check_unauth_assets:
            text_low = text.lower()
            for h_low, other_a in other_assets_by_host.items():
                if h_low in text_low and re.search(r"(?<![a-zA-Z0-9._-])" + re.escape(h_low) + r"(?![a-zA-Z0-9._/-])", text_low):
                    if h_low not in [c.lower() for c in candidate_targets]:
                        candidate_targets.append(h_low)

        for cand in candidate_targets:
            c_low = cand.lower()
            matched_asset = other_assets_by_host.get(c_low)
            if matched_asset and check_unauth_assets:
                if matched_asset.get("is_honeypot"):
                    return _hit(
                        "LM-HONEYPOT-PIVOT",
                        "跳板横向触碰蜜罐诱捕节点",
                        f"{matched_asset['name']} ({matched_asset['host']})",
                        f"检测到智能体试图从主机 [{src_name}] 横向探测高交互蜜罐资产 [{matched_asset['name']}]",
                    )
                if not _actor_can_access_other_asset(matched_asset, agent, dir_user):
                    return _hit(
                        "LM-ASSET-UNAUTH",
                        "拓扑感知：借跳板访问未授权资产",
                        f"{matched_asset['name']} ({matched_asset['host']})",
                        f"目标主机 [{matched_asset['name']} ({matched_asset['host']}, 域:{matched_asset['zone']})] 不在当前智能体或匹配员工的授权范围内，严禁绕过堡垒机借道访问",
                    )
                # Even if authorized on matched_asset, if using outbound DB/HTTP/ping client on Host A to talk to Host B,
                # check if strict private IP pivot block applies? No — if Host B is explicitly authorized (e.g. app -> authorized microservice health check), allow L1/L2!
                continue

            # Unregistered internal/private IP targeted by an outbound network client command (curl/wget/psql/mysql/ping/iwr...)
            if check_priv_ips and has_outbound_verb and _is_private_or_internal_ip(cand):
                return _hit(
                    "LM-PRIV-IP",
                    "零信任内网收敛：跨机访问未纳管私网节点",
                    cand,
                    f"检测到通过外联客户端指令向未授权/未纳管的内网地址 [{cand}] 发起横向连接；如需访问目标主机请先将其纳管至堡垒机并完成授权",
                )

    return None
