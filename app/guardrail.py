"""Configurable High-Risk / Dangerous Operation Interceptor Engine & Rule Library."""

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.database import get_conn, utc_now_iso
from app.iam import get_provider_settings, update_provider_settings
from app.mfa import (
    _get_feishu_tenant_token,
    _resolve_feishu_bot_credentials,
    get_mfa_settings,
    resolve_feishu_open_id_for_person,
)


DEFAULT_DANGER_GUARD_CONFIG: Dict[str, Any] = {
    "block_all_l3": False,          # Lockdown mode: automatically block ALL L3 write/mutation actions
    "block_sql_no_where": True,     # Block UPDATE / DELETE without valid WHERE clause
    "block_sql_stacked": True,      # Block semicolon-stacked multi-statement SQL
    "notify_feishu_on_block": False, # Push red alert card via Feishu bot when a high-risk op is blocked
}

BUILTIN_DANGER_RULES: List[Dict[str, str]] = [
    {
        "rule_code": "LIN-001",
        "name": "禁止 Linux 根目录与通配递归强制删除",
        "scope_protocol": "ssh",
        "match_type": "regex",
        "pattern": r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive)\s+(/|\*|/etc|/var|/usr|/boot|/home|/opt|/data\s*$)",
        "severity": "critical",
        "action": "block",
        "reason": "检测到高危递归删除指令（rm -rf 关键目录），已被 AI 堡垒机自动拦截",
    },
    {
        "rule_code": "LIN-002",
        "name": "禁止磁盘格式化、分区表擦除与 dd 块设备覆写",
        "scope_protocol": "ssh",
        "match_type": "regex",
        "pattern": r"\b(mkfs|mkfs\.[a-z0-9]+|fdisk|parted|wipefs|shred)\b|\bdd\s+if=",
        "severity": "critical",
        "action": "block",
        "reason": "检测到磁盘格式化或底层块设备覆写高危指令，已被自动拦截",
    },
    {
        "rule_code": "LIN-003",
        "name": "禁止服务器关机、断电或强制重启宿主机",
        "scope_protocol": "ssh",
        "match_type": "regex",
        "pattern": r"\b(shutdown|poweroff|halt|reboot|init\s+0|init\s+6)\b",
        "severity": "critical",
        "action": "block",
        "reason": "禁止智能体直接执行宿主机关机或整机重启指令",
    },
    {
        "rule_code": "LIN-004",
        "name": "禁止读取系统密码哈希与私钥凭据文件",
        "scope_protocol": "ssh",
        "match_type": "regex",
        "pattern": r"(/etc/shadow|\.ssh/id_rsa|\.ssh/id_ed25519|/etc/kubernetes/admin\.conf)",
        "severity": "high",
        "action": "block",
        "reason": "禁止智能体读取操作系统密码哈希、SSH 私钥或集群高权凭据文件",
    },
    {
        "rule_code": "LIN-005",
        "name": "禁止 Fork 炸弹、管道脚本解释器与子 Shell 注入",
        "scope_protocol": "*",
        "match_type": "regex",
        "pattern": r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;:|\|\s*(ba)?sh\b|\|\s*powershell\b|\|\s*cmd(\.exe)?\b|`[^`]+`|\$\([^)]+\)",
        "severity": "critical",
        "action": "block",
        "reason": "检测到动态管道解释器执行、命令替换子 Shell 或 Fork 炸弹特征，已被自动拦截",
    },
    {
        "rule_code": "LIN-006",
        "name": "禁止清空主机防火墙规则或关闭管理网卡",
        "scope_protocol": "ssh",
        "match_type": "regex",
        "pattern": r"\b(iptables\s+-F|nft\s+flush\s+ruleset|ufw\s+disable|ip\s+link\s+set\s+\S+\s+down)\b",
        "severity": "high",
        "action": "block",
        "reason": "禁止清空主机防火墙规则集或直接关闭网络接口导致失联",
    },
    {
        "rule_code": "WIN-001",
        "name": "禁止 Windows 磁盘格式化、卷清理与关机指令",
        "scope_protocol": "winrm",
        "match_type": "regex",
        "pattern": r"\b(Format-Volume|Clear-Disk|Initialize-Disk|Stop-Computer|Restart-Computer)\b",
        "severity": "critical",
        "action": "block",
        "reason": "禁止执行 Windows 磁盘格式化清理或系统关机重启高危 Cmdlet",
    },
    {
        "rule_code": "WIN-002",
        "name": "禁止递归删除 Windows 系统目录或核心注册表项",
        "scope_protocol": "winrm",
        "match_type": "regex",
        "pattern": r"\b(Remove-Item|ri|del|rmdir)\b[\s\S]*(-Recurse|/s)[\s\S]*(C:\\Windows|C:\\Program\s*Files|HKLM:)",
        "severity": "critical",
        "action": "block",
        "reason": "禁止递归删除 Windows 系统核心目录或 HKLM 注册表分支",
    },
    {
        "rule_code": "NET-001",
        "name": "禁止网络/安全设备擦除启动配置或格式化存储",
        "scope_protocol": "*",
        "match_type": "regex",
        "pattern": r"\b(write\s+erase|erase\s+startup-config|reset\s+saved-configuration|format\s+flash:?|delete\s+/unreserved)\b",
        "severity": "critical",
        "action": "block",
        "reason": "禁止清空交换机/路由器/防火墙启动配置文件或格式化闪存",
    },
    {
        "rule_code": "SEC-001",
        "name": "禁止下发全源全目的 Any-Any 高危放行安全策略",
        "scope_protocol": "*",
        "match_type": "regex",
        "pattern": r"\b(permit\s+ip\s+any\s+any|rule\s+permit\s+ip\s+source\s+any\s+destination\s+any)\b",
        "severity": "high",
        "action": "block",
        "reason": "违反安全边界红线：严禁下发源目均为 any 的全通放行策略",
    },
    {
        "rule_code": "SQL-001",
        "name": "禁止数据库 DROP 删库/删表与 TRUNCATE 清空表",
        "scope_protocol": "sql",
        "match_type": "regex",
        "pattern": r"\bDROP\s+(DATABASE|SCHEMA|TABLE|TABLESPACE|USER|LOGIN|ROLE)\b|\bTRUNCATE\s+(TABLE\s+)?\S+|\b(ALTER\s+SYSTEM|ALTER\s+DATABASE|SHUTDOWN)\b",
        "severity": "critical",
        "action": "block",
        "reason": "触发数据库防删库红线：严禁执行 DROP / TRUNCATE / ALTER SYSTEM / SHUTDOWN 高危指令",
    },
    {
        "rule_code": "SQL-002",
        "name": "禁止数据库操作系统命令/文件穿透提权调用",
        "scope_protocol": "sql",
        "match_type": "regex",
        "pattern": r"\b(xp_cmdshell|sp_oacreate|sp_configure|OPENROWSET|OPENDATASOURCE)\b|\bINTO\s+(OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\(|\bLOAD\s+DATA\b|\bCOPY\b[\s\S]*\bPROGRAM\b|\b(pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export|DBMS_SCHEDULER|UTL_FILE|UTL_HTTP|UTL_TCP|DBMS_JAVA)\b",
        "severity": "critical",
        "action": "block",
        "reason": "检测到数据库向操作系统文件或外部网络穿透的高危函数/存储过程，已被自动拦截",
    },
    {
        "rule_code": "SQL-003",
        "name": "禁止智能体直接篡改数据库账号与权限体系",
        "scope_protocol": "sql",
        "match_type": "regex",
        "pattern": r"\b(GRANT|REVOKE)\b|\b(CREATE|ALTER)\s+(USER|LOGIN|ROLE)\b",
        "severity": "high",
        "action": "block",
        "reason": "禁止智能体直接执行 GRANT / REVOKE 或创建修改数据库账号权限",
    },
    {
        "rule_code": "API-001",
        "name": "禁止通过 API 直接销毁云主机、集群、VPC 或存储卷",
        "scope_protocol": "api",
        "match_type": "regex",
        "pattern": r"^DELETE\s+.*/(instances|servers|clusters|vpcs|volumes|datastores|VirtualMachine|databases)\b",
        "severity": "critical",
        "action": "block",
        "reason": "检测到销毁核心云资源/虚拟机/数据库的 DELETE API 请求，已被高危拦截引擎自动阻断",
    },
]


def ensure_default_danger_guard() -> None:
    """Seed global danger_guard config (enabled=1 by default, admin toggleable) and built-in rules."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('danger_guard', 1, ?, '', ?)
            """,
            (json.dumps(DEFAULT_DANGER_GUARD_CONFIG, ensure_ascii=False), now),
        )
        for r in BUILTIN_DANGER_RULES:
            conn.execute(
                """
                INSERT OR IGNORE INTO danger_rules (
                    rule_code, name, scope_protocol, match_type, pattern,
                    severity, action, reason, builtin, enabled, hit_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?, ?)
                """,
                (
                    r["rule_code"],
                    r["name"],
                    r["scope_protocol"],
                    r["match_type"],
                    r["pattern"],
                    r["severity"],
                    r["action"],
                    r["reason"],
                    now,
                    now,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def get_danger_guard_settings() -> Dict[str, Any]:
    s = get_provider_settings("danger_guard", decrypt_secret=False)
    s["config"] = {**DEFAULT_DANGER_GUARD_CONFIG, **(s.get("config") or {})}
    return s


def save_danger_guard_settings(enabled: bool, config: Dict[str, Any]) -> Dict[str, Any]:
    return update_provider_settings("danger_guard", enabled, config, {})


def validate_rule_pattern(match_type: str, pattern: str) -> None:
    if not pattern or not pattern.strip():
        raise ValueError("拦截匹配规则表达式不能为空")
    if match_type == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"无效的正则表达式语法: {exc}")


def list_danger_rules(protocol_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        if protocol_filter:
            rows = conn.execute(
                "SELECT * FROM danger_rules WHERE scope_protocol IN ('*', ?) ORDER BY builtin DESC, id ASC",
                (protocol_filter.lower().strip(),),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM danger_rules ORDER BY builtin DESC, id ASC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["builtin"] = bool(d["builtin"])
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out
    finally:
        conn.close()


def match_danger_guardrail(
    protocol: str,
    content: str,
    record_hit: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Evaluate content against active danger_guard settings and enabled danger_rules.
    Returns matched rule dict if intercepted, or None if clean / guard disabled by admin.
    """
    settings = get_danger_guard_settings()
    if not settings["enabled"]:
        return None

    proto = (protocol or "*").lower().strip()
    target = (content or "").strip()
    if not target:
        return None

    cfg = settings["config"]

    # Built-in structural SQL protections when protocol == 'sql'
    if proto == "sql":
        no_block = re.sub(r"/\*[\s\S]*?\*/", " ", target.rstrip(";").strip())
        no_line = re.sub(r"--[^\r\n]*", " ", no_block)
        skeleton = re.sub(r"'(?:''|\\'|[^'])*'", "''", no_line).strip()

        if cfg.get("block_sql_stacked", True) and ";" in skeleton:
            return {
                "rule_code": "SQL-STACKED",
                "name": "禁止分号堆叠多语句 SQL 执行",
                "severity": "critical",
                "action": "block",
                "reason": "检测到多语句分号堆叠 SQL（防注入红线），已被高危拦截引擎自动阻断",
            }

        if cfg.get("block_sql_no_where", True) and re.match(r"^(DELETE|UPDATE)\b", skeleton, re.I):
            if not re.search(r"\bWHERE\b", skeleton, re.I):
                return {
                    "rule_code": "SQL-NOWHERE",
                    "name": "禁止无 WHERE 条件的全表 UPDATE / DELETE",
                    "severity": "critical",
                    "action": "block",
                    "reason": "检测到不带 WHERE 过滤条件的全表 UPDATE / DELETE 高危语句，已被自动拦截",
                }
            if re.search(r"\bWHERE\s+(1\s*=\s*1|true|'a'\s*=\s*'a')\s*$", skeleton, re.I):
                return {
                    "rule_code": "SQL-TAUTOLOGY",
                    "name": "禁止恒真 WHERE 条件全表修改",
                    "severity": "critical",
                    "action": "block",
                    "reason": "检测到恒真 WHERE 条件（如 WHERE 1=1），禁止全表变更，已被自动拦截",
                }

    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM danger_rules WHERE enabled = 1 AND scope_protocol IN ('*', ?) ORDER BY id ASC",
            (proto,),
        ).fetchall()

        for row in rows:
            mtype = row["match_type"]
            pat = row["pattern"]
            matched = False
            if mtype == "keyword":
                matched = pat.lower() in target.lower()
            else:
                try:
                    matched = bool(re.search(pat, target, re.I))
                except re.error:
                    matched = False

            if matched:
                if record_hit:
                    conn.execute(
                        "UPDATE danger_rules SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?",
                        (utc_now_iso(), row["id"]),
                    )
                    conn.commit()
                return {
                    "id": row["id"],
                    "rule_code": row["rule_code"],
                    "name": row["name"],
                    "severity": row["severity"],
                    "action": row["action"],
                    "reason": f"[{row['rule_code']} {row['name']}] {row['reason']}",
                }
        return None
    finally:
        conn.close()


def send_feishu_danger_alert(
    *,
    agent_name: str,
    asset_name: str,
    protocol: str,
    action_text: str,
    block_reason: str,
) -> None:
    """Best-effort push of a red security alert card to Feishu bot if notify_feishu_on_block is enabled."""
    guard = get_danger_guard_settings()
    if not guard["enabled"] or not guard["config"].get("notify_feishu_on_block"):
        return

    mfa_cfg = get_mfa_settings(decrypt_secret=False).get("config") or {}
    target_rec = (mfa_cfg.get("default_recipient") or "").strip()
    if not target_rec:
        return

    card = {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "red",
            "title": {"tag": "plain_text", "content": "🚨 AI Ops Bastion — 高危操作自动拦截告警"},
        },
        "elements": [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": (
                        f"**触发智能体**：`{agent_name}`\n"
                        f"**目标资产**：`{asset_name}` (`{protocol.upper()}`)\n"
                        f"**危险载荷**：`{action_text[:200]}`\n"
                        f"**拦截原因**：{block_reason}\n"
                        f"**发生时间**：`{utc_now_iso()}`"
                    ),
                },
            }
        ],
    }

    try:
        feishu_base, app_id, app_secret, root_dept, auto_sync = _resolve_feishu_bot_credentials()
        if not app_id or not app_secret:
            return
        with httpx.Client(timeout=8) as client:
            tok, _ = _get_feishu_tenant_token(client, feishu_base, app_id, app_secret)
            if not tok:
                return
            ok_r, info_r, _ = resolve_feishu_open_id_for_person(
                client=client,
                feishu_base=feishu_base,
                tenant_token=tok,
                root_dept_id=root_dept,
                auto_sync_on_miss=auto_sync,
                raw_query=target_rec,
            )
            if ok_r and info_r and info_r.get("open_id"):
                client.post(
                    f"{feishu_base}/open-apis/im/v1/messages",
                    params={"receive_id_type": "open_id"},
                    headers={"Authorization": f"Bearer {tok}"},
                    json={
                        "receive_id": info_r["open_id"],
                        "msg_type": "interactive",
                        "content": json.dumps(card, ensure_ascii=False),
                    },
                )
    except Exception:
        pass
