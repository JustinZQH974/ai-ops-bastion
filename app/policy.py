"""Three-tier security policy engine integrated with configurable High-Risk Guardrail Interceptor."""

import re
import time
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Deque, List, Tuple

from app.guardrail import get_danger_guard_settings, match_danger_guardrail

RISK_LEVEL_ORDER = {"L1": 1, "L2": 2, "L3": 3}


@dataclass
class PolicyDecision:
    allowed: bool
    risk_level: str  # L1, L2, L3, BLOCKED
    requires_approval: bool
    reason: str


SHELL_MUTATION_CHARS = re.compile(r"(;|&&|\|\||>>?|<<)")

SAFE_PIPE_FILTERS = re.compile(
    r"^\s*(grep|egrep|fgrep|head|tail|wc|sort|uniq|cut|tr|column|findstr|Select-String|Select-Object|Format-Table|Format-List|Measure-Object|Where-Object|include|exclude|section|begin)\b",
    re.I,
)

L1_READONLY_PATTERNS: Dict[str, List[re.Pattern]] = {
    "ssh": [
        re.compile(r"^(uname|uptime|whoami|hostname|id|date|pwd|arch|lscpu|lsblk|lsmem|free|vmstat|iostat|mpstat)\b", re.I),
        re.compile(r"^(df|du|ls|stat|file|find)\b", re.I),
        re.compile(r"^(ps|top\s+-b\s*-n\s*1|top\s+-bn1|pgrep|pidof|lsof)\b", re.I),
        re.compile(r"^(cat|head|tail|grep|egrep|wc|awk)\b", re.I),
        re.compile(r"^(ss|netstat|ip\s+(a|addr|address|r|route|link|neigh|rule)|ifconfig|route|arp)\b", re.I),
        re.compile(r"^(systemctl\s+(status|is-active|is-enabled|list-units|list-timers)|service\s+\S+\s+status|journalctl|dmesg|last)\b", re.I),
        re.compile(r"^(docker\s+(ps|images|info|version|stats\s+--no-stream|logs|network\s+ls|volume\s+ls))\b", re.I),
        re.compile(r"^(kubectl\s+(get|describe|top|logs|version|cluster-info))\b", re.I),
        re.compile(r"^(show|display|get\s+system|diagnose\s+sys\s+(top|status|session\s+stat))\b", re.I),
    ],
    "telnet": [
        re.compile(r"^(show|display|get\s+system|uname|uptime|df|free|ps|ip\s+addr|ifconfig|netstat)\b", re.I),
    ],
    "winrm": [
        re.compile(r"^(Get-Service|Get-Process|Get-EventLog|Get-WinEvent|Get-ComputerInfo|Get-CimInstance|Get-WmiObject)\b", re.I),
        re.compile(r"^(Get-PSDrive|Get-Volume|Get-Disk|Get-Partition|Get-ChildItem|Get-Content|Get-Item)\b", re.I),
        re.compile(r"^(Get-NetAdapter|Get-NetIPAddress|Get-NetIPConfiguration|Get-NetRoute|Get-NetTCPConnection|Get-DnsClientServerAddress)\b", re.I),
        re.compile(r"^(Get-Date|Get-Uptime|Get-HotFix|Get-LocalUser)\b", re.I),
        re.compile(r"^(systeminfo|hostname|whoami|ipconfig|netstat|tasklist|ver|dir|arp\s+-a|route\s+print)\b", re.I),
    ],
}

L2_PROBE_PATTERNS: List[re.Pattern] = [
    re.compile(r"^(ping|traceroute|tracepath|mtr\s+--report|nslookup|dig|host|nc\s+-zv|Test-NetConnection|Test-Connection)\b", re.I),
    re.compile(r"^(nginx\s+-t|apachectl\s+configtest|httpd\s+-t|sshd\s+-t|named-checkconf)\b", re.I),
    re.compile(r"--dry-run\b|--check\b|\bterraform\s+plan\b", re.I),
]

REDACTION_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)(password|passwd|pwd|ad[_-]?password|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp[_-]?code)(\s*[:=]\s*)(['\"]?)([^\s'\",;}{]+)\3"),
        r"\1\2\3******[REDACTED]******\3",
    ),
    (
        re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+"),
        r"\1******[REDACTED_TOKEN]******",
    ),
    (
        re.compile(r"(?i)(\bcipher\s+|\benable\s+secret\s+\d*\s+|\bpassword\s+cipher\s+)(\S+)"),
        r"\1******[REDACTED_CIPHER]******",
    ),
    (
        re.compile(r"\b(gh[p]_[A-Za-z0-9]{20,}|github_[p]at_[A-Za-z0-9_]{20,}|s[k]-[A-Za-z0-9]{20,}|AKI[A][0-9A-Z]{16})\b"),
        "******[REDACTED_CREDENTIAL]******",
    ),
]


def redact_sensitive_output(text: str) -> str:
    """Scrub passwords, tokens, private keys, OTPs, and device ciphers before returning output to LLM agents."""
    if not text:
        return text
    sanitized = text
    for pattern, replacement in REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def _strip_sql_comments_and_literals(sql: str) -> str:
    no_block_comments = re.sub(r"/\*[\s\S]*?\*/", " ", sql)
    no_line_comments = re.sub(r"--[^\r\n]*", " ", no_block_comments)
    no_single_quotes = re.sub(r"'(?:''|\\'|[^'])*'", "''", no_line_comments)
    return no_single_quotes.strip()


def classify_sql_query(sql: str, record_hit: bool = False) -> Tuple[str, str]:
    """Classify a SQL statement across MySQL / PostgreSQL / SQL Server / Oracle."""
    raw = (sql or "").strip()
    if not raw:
        return "BLOCKED", "SQL 语句不能为空"

    # 1. Dynamic High-Risk Guardrail Check (active when enabled by admin)
    guard_hit = match_danger_guardrail("sql", raw, record_hit=record_hit)
    if guard_hit:
        if guard_hit["action"] == "block":
            return "BLOCKED", guard_hit["reason"]
        return "L3", guard_hit["reason"]

    trimmed = raw.rstrip(";").strip()
    skeleton = _strip_sql_comments_and_literals(trimmed)
    if not skeleton:
        return "BLOCKED", "SQL 有效语句为空"

    if re.match(r"^(DELETE|UPDATE)\b", skeleton, re.I):
        return "L3", "数据库 DML 修改语句（UPDATE/DELETE），纳入 L3 人工审批管控"

    if re.match(r"^EXPLAIN\b", skeleton, re.I):
        if re.search(r"\bANALYZE\b", skeleton, re.I) and re.search(r"\b(INSERT|UPDATE|DELETE|MERGE)\b", skeleton, re.I):
            return "L3", "EXPLAIN ANALYZE 包含写操作语句会触发真实执行，纳入 L3 管控"
        return "L2", "SQL 执行计划分析语句 (EXPLAIN)"

    if re.match(r"^(SELECT|WITH)\b", skeleton, re.I):
        if re.search(r"\bINTO\b[\s\S]+\bFROM\b", skeleton, re.I):
            return "L3", "检测到 SELECT ... INTO 写表语法，纳入 L3 管控"
        if re.search(r"\bFOR\s+UPDATE\b|\bLOCK\s+IN\s+SHARE\s+MODE\b", skeleton, re.I):
            return "L3", "查询包含行级排他/共享锁（FOR UPDATE），纳入 L3 管控"
        return "L1", "匹配 L1 只读 SQL 查询（强制只读事务保护与行数上限）"

    if re.match(r"^(SHOW|DESCRIBE|DESC)\b", skeleton, re.I):
        return "L1", "匹配数据库元数据只读查询指令"

    return "L3", "涉及数据写入、结构变更或会话控制的 SQL 语句，纳入 L3 人工审批管控"


def classify_command(protocol: str, command: str, record_hit: bool = False) -> Tuple[str, str]:
    """Classify a CLI command (or SQL if protocol=='sql') into BLOCKED, L1, L2, or L3."""
    proto_key = (protocol or "ssh").lower().strip()
    if proto_key == "sql":
        return classify_sql_query(command, record_hit=record_hit)

    cmd = (command or "").strip()
    if not cmd:
        return "BLOCKED", "命令内容不能为空"

    # 1. Dynamic High-Risk Guardrail Check (active when enabled by admin)
    guard_hit = match_danger_guardrail(proto_key, cmd, record_hit=record_hit)
    if guard_hit:
        if guard_hit["action"] == "block":
            return "BLOCKED", guard_hit["reason"]
        return "L3", guard_hit["reason"]

    if "\n" in cmd or "\r" in cmd:
        return "L3", "包含多行脚本或批量命令，归类为 L3 变更级管控"

    has_mutation_op = bool(SHELL_MUTATION_CHARS.search(cmd))
    if not has_mutation_op:
        stages = [s.strip() for s in cmd.split("|")]
        primary = stages[0]
        filters_ok = all(SAFE_PIPE_FILTERS.match(stage) for stage in stages[1:])

        if re.match(r"^find\b", primary, re.I) and re.search(r"-(delete|exec|execdir|ok)\b", primary, re.I):
            return "L3", "find 命令包含修改/执行动作，升级为 L3 管控"

        if filters_ok:
            for pat in L1_READONLY_PATTERNS.get(proto_key, []):
                if pat.match(primary):
                    return "L1", "匹配 L1 只读观测白名单命令"
            for pat in L2_PROBE_PATTERNS:
                if pat.search(primary):
                    return "L2", "匹配 L2 连通性探测/配置预检命令"

    return "L3", "涉及配置变更、服务控制或非白名单指令，纳入 L3 高危管控"


def classify_api_call(method: str, endpoint_path: str, record_hit: bool = False) -> Tuple[str, str]:
    """Classify an HTTP REST API request for cloud or security appliances."""
    m = (method or "GET").upper().strip()
    path = (endpoint_path or "").strip()
    if not path.startswith("/"):
        return "BLOCKED", "API 路径必须以 / 开头（禁止覆盖 Base URL 发起 SSRF 请求）"
    if ".." in path or "://" in path:
        return "BLOCKED", "检测到非法路径穿越或外部协议注入"

    combined_req = f"{m} {path}"
    guard_hit = match_danger_guardrail("api", combined_req, record_hit=record_hit)
    if guard_hit:
        if guard_hit["action"] == "block":
            return "BLOCKED", guard_hit["reason"]
        return "L3", guard_hit["reason"]

    if m in ("GET", "HEAD", "OPTIONS"):
        return "L1", f"只读 API 查询请求 ({m})"
    if m == "POST" and any(k in path.lower() for k in ("/search", "/query", "/list", "/dry-run", "/validate", "/check")):
        return "L2", f"查询/预检类 POST API 请求 ({path})"
    if m in ("POST", "PUT", "PATCH", "DELETE"):
        return "L3", f"状态变更类 API 调用 ({m} {path})，纳入 L3 管控"
    return "BLOCKED", f"不支持的 HTTP 方法: {m}"


def evaluate_policy(
    agent_max_level: str,
    require_l3_approval: bool,
    classified_level: str,
    reason: str,
) -> PolicyDecision:
    """Evaluate final policy decision given agent's max level, danger guardrail settings, and classification."""
    if classified_level == "BLOCKED":
        return PolicyDecision(
            allowed=False,
            risk_level="BLOCKED",
            requires_approval=False,
            reason=f"触发高危操作自动拦截：{reason}",
        )

    # Check if admin enabled Lockdown mode (auto-block ALL L3 mutations)
    guard_settings = get_danger_guard_settings()
    if guard_settings["enabled"] and guard_settings["config"].get("block_all_l3") and classified_level == "L3":
        return PolicyDecision(
            allowed=False,
            risk_level="BLOCKED",
            requires_approval=False,
            reason=f"触发封网高危自动拦截模式（已开启自动阻断全部 L3 写/变更操作）：{reason}",
        )

    max_ord = RISK_LEVEL_ORDER.get(agent_max_level.upper(), 1)
    req_ord = RISK_LEVEL_ORDER.get(classified_level.upper(), 3)

    if req_ord > max_ord:
        return PolicyDecision(
            allowed=False,
            risk_level=classified_level,
            requires_approval=False,
            reason=f"权限不足：该操作风险等级为 {classified_level}（{reason}），但当前智能体最高授权仅为 {agent_max_level}",
        )

    if classified_level == "L3" and require_l3_approval:
        return PolicyDecision(
            allowed=True,
            risk_level="L3",
            requires_approval=True,
            reason=f"{reason} — 已挂起并转入人工审批队列（Out-of-Band HITL）",
        )

    return PolicyDecision(
        allowed=True,
        risk_level=classified_level,
        requires_approval=False,
        reason=reason,
    )


class SlidingWindowRateLimiter:
    """Per-agent sliding window rate limiter to prevent runaway LLM loops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: Dict[int, Deque[float]] = defaultdict(deque)

    def check_and_record(self, agent_id: int, limit_per_minute: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        limit = max(1, limit_per_minute)
        with self._lock:
            q = self._events[agent_id]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                return False, len(q)
            q.append(now)
            return True, len(q)


rate_limiter = SlidingWindowRateLimiter()
