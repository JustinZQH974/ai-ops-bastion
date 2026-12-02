"""Three-tier security policy engine, CLI/API/SQL classifiers, output redactor, and rate limiter."""

import re
import time
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Deque, List, Tuple

RISK_LEVEL_ORDER = {"L1": 1, "L2": 2, "L3": 3}


@dataclass
class PolicyDecision:
    allowed: bool
    risk_level: str  # L1, L2, L3, BLOCKED
    requires_approval: bool
    reason: str


# Hard-blocked destructive patterns across Linux, Windows, and Network/Security OS
HARD_BLOCK_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive)\s+(/|\*)", re.I), "禁止执行根目录递归删除高危命令"),
    (re.compile(r"\b(mkfs|mkfs\.[a-z0-9]+|fdisk|parted|wipefs)\b", re.I), "禁止执行磁盘格式化与分区破坏命令"),
    (re.compile(r"\bdd\s+if=", re.I), "禁止执行底层块设备覆写命令 dd"),
    (re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;:", re.I), "检测到 Fork 炸弹恶意载荷"),
    (re.compile(r"\b(shutdown|poweroff|halt|init\s+0|init\s+6)\b", re.I), "禁止直接关机或断电宿主机"),
    (re.compile(r"\b(Format-Volume|Clear-Disk|Initialize-Disk|Stop-Computer)\b", re.I), "禁止执行 Windows 磁盘清理或关机高危指令"),
    (re.compile(r"\b(write\s+erase|erase\s+startup-config|reset\s+saved-configuration|format\s+flash:?)\b", re.I), "禁止清空网络/安全设备启动配置或存储"),
    (re.compile(r"(/etc/shadow|\.ssh/id_rsa|\.ssh/id_ed25519)", re.I), "禁止直接读取系统密码哈希文件或 SSH 私钥"),
    (re.compile(r"\|\s*(ba)?sh\b|\|\s*powershell\b|\|\s*cmd(\.exe)?\b", re.I), "禁止通过管道动态执行脚本解释器"),
    (re.compile(r"`[^`]+`|\$\([^)]+\)", re.I), "禁止使用命令替换子 Shell 语法绕过审计"),
]

# Hard-blocked SQL destructive / OS-escape patterns across MySQL, PostgreSQL, SQL Server, and Oracle
SQL_HARD_BLOCK_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\bDROP\s+(DATABASE|SCHEMA|TABLE|TABLESPACE|USER|LOGIN|ROLE)\b", re.I), "禁止执行 DROP 删库/删表/删用户高危 DDL"),
    (re.compile(r"\bTRUNCATE\s+(TABLE\s+)?\S+", re.I), "禁止执行 TRUNCATE 清空数据表"),
    (re.compile(r"\b(ALTER\s+SYSTEM|ALTER\s+DATABASE|SHUTDOWN)\b", re.I), "禁止修改数据库实例级系统配置或停库"),
    (re.compile(r"\b(GRANT|REVOKE)\b|\b(CREATE|ALTER)\s+(USER|LOGIN|ROLE)\b", re.I), "禁止通过智能体直接变更数据库账号与权限体系"),
    (re.compile(r"\b(xp_cmdshell|sp_oacreate|sp_configure|OPENROWSET|OPENDATASOURCE)\b", re.I), "禁止调用 SQL Server 操作系统穿透或高危存储过程"),
    (re.compile(r"\bINTO\s+(OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\(|\bLOAD\s+DATA\b", re.I), "禁止执行 MySQL 文件读写穿透指令"),
    (re.compile(r"\bCOPY\b[\s\S]*\bPROGRAM\b|\b(pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\b", re.I), "禁止执行 PostgreSQL 服务端文件/命令穿透函数"),
    (re.compile(r"\b(DBMS_SCHEDULER|UTL_FILE|UTL_HTTP|UTL_TCP|UTL_SMTP|DBMS_JAVA)\b", re.I), "禁止调用 Oracle 外部文件/网络/调度高危包"),
]

# Shell chaining or redirection indicators that invalidate simple L1 read-only commands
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
        re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp[_-]?code)(\s*[:=]\s*)(['\"]?)([^\s'\",;}{]+)\3"),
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
    """Scrub passwords, tokens, private keys, and device ciphers before returning output to LLM agents."""
    if not text:
        return text
    sanitized = text
    for pattern, replacement in REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def _strip_sql_comments_and_literals(sql: str) -> str:
    """Remove SQL comments and string literals for structural keyword & semicolon inspection."""
    no_block_comments = re.sub(r"/\*[\s\S]*?\*/", " ", sql)
    no_line_comments = re.sub(r"--[^\r\n]*", " ", no_block_comments)
    no_single_quotes = re.sub(r"'(?:''|\\'|[^'])*'", "''", no_line_comments)
    return no_single_quotes.strip()


def classify_sql_query(sql: str) -> Tuple[str, str]:
    """Classify a SQL statement across MySQL / PostgreSQL / SQL Server / Oracle into BLOCKED, L1, L2, or L3."""
    raw = (sql or "").strip()
    if not raw:
        return "BLOCKED", "SQL 语句不能为空"

    # Trim trailing single semicolon
    trimmed = raw.rstrip(";").strip()
    skeleton = _strip_sql_comments_and_literals(trimmed)
    if not skeleton:
        return "BLOCKED", "SQL 有效语句为空"

    # Block stacked multi-statement SQL queries
    if ";" in skeleton:
        return "BLOCKED", "禁止执行多语句堆叠 SQL（每次调用仅允许执行单条语句）"

    for pat, reason in SQL_HARD_BLOCK_PATTERNS:
        if pat.search(skeleton):
            return "BLOCKED", reason

    # Block unconditional UPDATE / DELETE (missing WHERE or tautology WHERE 1=1)
    if re.match(r"^(DELETE|UPDATE)\b", skeleton, re.I):
        if not re.search(r"\bWHERE\b", skeleton, re.I):
            return "BLOCKED", "禁止执行不带 WHERE 过滤条件的全表 UPDATE / DELETE 操作"
        if re.search(r"\bWHERE\s+(1\s*=\s*1|true|'a'\s*=\s*'a')\s*$", skeleton, re.I):
            return "BLOCKED", "检测到恒真 WHERE 条件（如 WHERE 1=1），禁止全表变更"
        return "L3", "带过滤条件的数据库 DML 修改语句（UPDATE/DELETE），纳入 L3 人工审批管控"

    # L2 Execution Plan Inspection
    if re.match(r"^EXPLAIN\b", skeleton, re.I):
        if re.search(r"\bANALYZE\b", skeleton, re.I) and re.search(r"\b(INSERT|UPDATE|DELETE|MERGE)\b", skeleton, re.I):
            return "L3", "EXPLAIN ANALYZE 包含写操作语句会触发真实执行，纳入 L3 管控"
        return "L2", "SQL 执行计划分析语句 (EXPLAIN)"

    # L1 Read-Only Queries & Metadata Inspection
    if re.match(r"^(SELECT|WITH)\b", skeleton, re.I):
        if re.search(r"\bINTO\b[\s\S]+\bFROM\b", skeleton, re.I):
            return "L3", "检测到 SELECT ... INTO 写表语法，纳入 L3 管控"
        if re.search(r"\bFOR\s+UPDATE\b|\bLOCK\s+IN\s+SHARE\s+MODE\b", skeleton, re.I):
            return "L3", "查询包含行级排他/共享锁（FOR UPDATE），纳入 L3 管控"
        return "L1", "匹配 L1 只读 SQL 查询（强制只读事务保护与行数上限）"

    if re.match(r"^(SHOW|DESCRIBE|DESC)\b", skeleton, re.I):
        return "L1", "匹配数据库元数据只读查询指令"

    return "L3", "涉及数据写入、结构变更或会话控制的 SQL 语句，纳入 L3 人工审批管控"


def classify_command(protocol: str, command: str) -> Tuple[str, str]:
    """Classify a CLI command (or SQL if protocol=='sql') into BLOCKED, L1, L2, or L3."""
    if (protocol or "").lower().strip() == "sql":
        return classify_sql_query(command)

    cmd = (command or "").strip()
    if not cmd:
        return "BLOCKED", "命令内容不能为空"
    if "\n" in cmd or "\r" in cmd:
        return "L3", "包含多行脚本或批量命令，归类为 L3 变更级管控"

    for pattern, reason in HARD_BLOCK_PATTERNS:
        if pattern.search(cmd):
            return "BLOCKED", reason

    has_mutation_op = bool(SHELL_MUTATION_CHARS.search(cmd))
    if not has_mutation_op:
        stages = [s.strip() for s in cmd.split("|")]
        primary = stages[0]
        filters_ok = all(SAFE_PIPE_FILTERS.match(stage) for stage in stages[1:])

        if re.match(r"^find\b", primary, re.I) and re.search(r"-(delete|exec|execdir|ok)\b", primary, re.I):
            return "L3", "find 命令包含修改/执行动作，升级为 L3 管控"

        if filters_ok:
            proto_key = protocol.lower()
            for pat in L1_READONLY_PATTERNS.get(proto_key, []):
                if pat.match(primary):
                    return "L1", "匹配 L1 只读观测白名单命令"
            for pat in L2_PROBE_PATTERNS:
                if pat.search(primary):
                    return "L2", "匹配 L2 连通性探测/配置预检命令"

    return "L3", "涉及配置变更、服务控制或非白名单指令，纳入 L3 高危管控"


def classify_api_call(method: str, endpoint_path: str) -> Tuple[str, str]:
    """Classify an HTTP REST API request for cloud or security appliances."""
    m = (method or "GET").upper().strip()
    path = (endpoint_path or "").strip()
    if not path.startswith("/"):
        return "BLOCKED", "API 路径必须以 / 开头（禁止覆盖 Base URL 发起 SSRF 请求）"
    if ".." in path or "://" in path:
        return "BLOCKED", "检测到非法路径穿越或外部协议注入"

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
    """Evaluate final policy decision given agent's max level and action classification."""
    if classified_level == "BLOCKED":
        return PolicyDecision(
            allowed=False,
            risk_level="BLOCKED",
            requires_approval=False,
            reason=f"触发安全红线拦截：{reason}",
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
