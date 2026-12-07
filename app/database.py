"""SQLite persistence layer with WAL concurrency and built-in Ops Skill seeding."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.audit_chain import (
    AUDIT_CHAIN_LOCK,
    GENESIS_HASH,
    backfill_and_arm_worm_triggers,
    compute_audit_entry_hash,
    infer_event_category,
)
from app.config import DATA_DIR, DB_PATH
from app.crypto import decrypt_credentials, encrypt_credentials, mask_credential_summary


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_agent_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_agent_token() -> str:
    return "mcp_bst_" + secrets.token_urlsafe(24)


def get_conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


DEFAULT_SKILLS: List[Dict[str, str]] = [
    {
        "slug": "linux-sys-diag",
        "title": "Linux 服务器高负载与磁盘异常排障 SOP",
        "category": "linux",
        "description": "适用于 Linux 生产服务器的 CPU 飙升、内存耗尽、磁盘空间告警的标准化只读排查流程。",
        "content": """# Linux 服务器排障标准作业程序 (SOP)

## 1. 安全基本原则
- 排障阶段严格仅使用 **L1 只读命令**，禁止未经审批重启守护进程或清理业务日志。
- 涉及服务重启（`systemctl restart`）或文件清理必须说明影响范围并等待运维人员 L3 审批确认。

## 2. 标准化排查步骤
1. **系统概览与负载**：执行 `uptime`、`uname -sr` 与 `lscpu` 对比 Load Average 与逻辑核数。
2. **CPU / 内存热点定位**：执行 `ps aux --sort=-%cpu | head -n 15` 与 `ps aux --sort=-%mem | head -n 15`，结合 `free -m` 检查 Swap 是否发生剧烈交换。
3. **磁盘容量与 Inode**：执行 `df -hT` 与 `df -i`，检查是否存在分区使用率超过 85% 或 Inode 耗尽。
4. **网络套接字与异常连接**：执行 `ss -tulnp` 或 `ss -s` 检查 TIME_WAIT / CLOSE_WAIT 堆积情况。
5. **内核与系统日志**：执行 `journalctl -p err -n 50 --no-pager` 或 `dmesg -T | tail -n 30` 排查 OOM Killer 及硬件 I/O 报错。
""",
    },
    {
        "slug": "windows-server-diag",
        "title": "Windows Server 服务状态与系统事件排障 SOP",
        "category": "windows",
        "description": "通过 WinRM PowerShell 对 Windows 承载业务服务器进行服务健康度、性能计数器与系统事件排查。",
        "content": """# Windows Server 运维排障 SOP (WinRM / PowerShell)

## 1. 适用协议与约束
- 通过堡垒机 `winrm` 通道调用 PowerShell 只读 Cmdlet（`Get-*`）。
- 严禁执行 `Stop-Computer`、`Restart-Service`（除非经过 L3 人工审批）。

## 2. 推荐只读诊断命令
1. **主机信息与运行时长**：`Get-ComputerInfo | Select-Object CsName, WindowsVersion, OsUptime`
2. **异常停止的自动启动服务**：`Get-Service | Where-Object {$_.StartType -eq 'Automatic' -and $_.Status -ne 'Running'}`
3. **高占用进程 Top 10**：`Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, CPU, WorkingSet`
4. **逻辑磁盘剩余空间**：`Get-PSDrive -PSProvider FileSystem | Select-Object Name, Used, Free`
5. **最近系统错误事件日志**：`Get-EventLog -LogName System -EntryType Error -Newest 20 | Select-Object TimeGenerated, Source, EventID, Message`
""",
    },
    {
        "slug": "network-routing-diag",
        "title": "网络设备接口丢包与动态路由震荡排障 SOP",
        "category": "network",
        "description": "面向核心交换机、路由器（华为 VRP / H3C Comware / Cisco IOS）的链路状态与 BGP/OSPF 巡检规范。",
        "content": """# 网络设备（交换机/路由器）排障 SOP

## 1. 平台连接注意事项
- 对接交换机/路由器 SSH 时建议在资产扩展配置启用 `"ssh_mode": "shell"` 并配置自动关分页指令（华为/H3C: `screen-length 0 temporary`，Cisco: `terminal length 0`）。
- 严禁在未审批情况下执行端口 `shutdown`、路由策略修改或清空计数器。

## 2. 常用厂商只读巡检指令对照
- **接口状态与错包统计**：
  - 华为 / H3C：`display interface brief`、`display interface <if-name>`（重点检查 CRC / Input errors / Output drops）
  - Cisco：`show ip interface brief`、`show interfaces`
- **OSPF / BGP 邻居状态**：
  - 华为 / H3C：`display ospf peer brief`、`display bgp peer`
  - Cisco：`show ip ospf neighbor`、`show ip bgp summary`
- **CPU / 内存及设备告警**：
  - 华为 / H3C：`display cpu-usage`、`display memory-usage`、`display alarm active`
""",
    },
    {
        "slug": "security-firewall-sop",
        "title": "安全设备威胁研判与边界封禁合规规范",
        "category": "security",
        "description": "防火墙、WAF、态势感知平台告警核查及外网恶意攻击源封禁操作红线规范。",
        "content": """# 安全设备运维与封禁合规规范

## 1. 绝对安全红线
1. **禁止封禁内网地址与关键基础设施**：在提交任何封禁策略前，必须核实目标 IP **不属于** RFC1918 私网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、公司公网出口 NAT 地址、DNS 服务器或云专线对端地址。
2. **禁止放行全通策略**：严禁下发源目均为 `any` 且服务为 `any` 的高危放行规则。
3. **带外人工确认**：所有通过 API（`POST/PUT/DELETE`）或 CLI 修改安全策略的操作均属 **L3 级变更**，提交后将自动进入堡垒机人工审批队列，需向审批人清晰注明攻击告警依据与建议封禁时长（TTL）。
""",
    },
    {
        "slug": "cloud-virt-inspection",
        "title": "云平台与虚拟化集群（API）健康巡检规范",
        "category": "cloud",
        "description": "适用于私有云、公有云网关及虚拟化平台（vCenter / Proxmox VE / OpenStack）的只读 API 巡检标准。",
        "content": """# 云平台与虚拟化平台巡检 SOP

## 1. 交互模式
- 使用 `bastion_call_api` 工具调用目标资产 REST API，认证凭据由运维堡垒机在网关出口自动注入，智能体无需也不得索要 AK/SK 或 Session Token。

## 2. 巡检重点指标
1. **宿主机资源水位**：核查各计算节点 CPU 超分比、内存分配率及 Datastore 存储池剩余容量（低于 15% 触发预警）。
2. **虚拟机异常状态**：检查是否存在非预期关机、快照链过深（超过 3 层或留存超 72 小时）或 HA 告警状态实例。
3. **变更管控**：扩容、迁移（vMotion / Live Migration）、快照回滚与实例销毁一律走 L3 审批闭环。
""",
    },
    {
        "slug": "database-sql-diag",
        "title": "企业数据库（MySQL / PG / SQL Server / Oracle）排障与变更规范",
        "category": "database",
        "description": "涵盖四大关系型数据库的活跃连接、慢查询、锁等待阻塞与容量巡检只读 SQL 对照及防删库红线。",
        "content": """# 企业级关系型数据库排障与安全规范 (SOP)

## 1. 数据库安全红线
1. **强制单语句与行数收敛**：通过 `bastion_exec_sql` 执行诊断查询时严禁使用分号堆叠多条语句，大表排查必须携带行数限制（MySQL/PG: `LIMIT 50`；SQL Server: `SELECT TOP 50`；Oracle: `FETCH FIRST 50 ROWS ONLY` 或 `ROWNUM <= 50`）。
2. **严禁无条件变更**：任何 `UPDATE` / `DELETE` 必须具备精确的主键或索引列 `WHERE` 条件（严禁 `WHERE 1=1`），且自动纳入 **L3 带外人工审批**。
3. **严禁高危 DDL 与系统穿透**：严禁执行 `DROP`、`TRUNCATE`、`xp_cmdshell`、`INTO OUTFILE`、`COPY ... PROGRAM`、`UTL_FILE` 等高危操作。

## 2. 四大数据库只读排障常用视图对照
- **PostgreSQL**：
  - 活跃慢会话：`SELECT pid, usename, state, wait_event_type, now() - query_start AS duration, left(query, 120) AS sql_text FROM pg_stat_activity WHERE state <> 'idle' ORDER BY duration DESC LIMIT 20`
  - 数据库容量：`SELECT datname, pg_size_pretty(pg_database_size(datname)) AS size FROM pg_database`
- **MySQL / MariaDB**：
  - 活跃连接线程：`SHOW FULL PROCESSLIST`
  - 表空间大小：`SELECT table_schema, ROUND(SUM(data_length + index_length)/1024/1024, 2) AS mb FROM information_schema.tables GROUP BY table_schema`
- **SQL Server**：
  - 阻塞与耗时请求：`SELECT TOP 20 session_id, status, blocking_session_id, wait_type, total_elapsed_time FROM sys.dm_exec_requests WHERE session_id > 50 ORDER BY total_elapsed_time DESC`
- **Oracle**：
  - 活跃等待会话：`SELECT sid, serial#, username, status, event, seconds_in_wait, sql_id FROM v$session WHERE username IS NOT NULL AND status = 'ACTIVE' FETCH FIRST 20 ROWS ONLY`
  - 表空间使用率：`SELECT tablespace_name, ROUND(used_percent, 2) AS used_pct FROM dba_tablespace_usage_metrics`
""",
    },
]


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL DEFAULT 'linux',
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                zone TEXT NOT NULL DEFAULT 'default',
                encrypted_credentials TEXT NOT NULL DEFAULT '',
                extra_config TEXT NOT NULL DEFAULT '{}',
                tags TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                max_risk_level TEXT NOT NULL DEFAULT 'L1',
                require_l3_approval INTEGER NOT NULL DEFAULT 1,
                allowed_zones TEXT NOT NULL DEFAULT '["*"]',
                allowed_asset_ids TEXT NOT NULL DEFAULT '["*"]',
                allowed_skill_categories TEXT NOT NULL DEFAULT '["*"]',
                rate_limit_per_min INTEGER NOT NULL DEFAULT 30,
                enabled INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '',
                last_used_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS skills (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'general',
                description TEXT NOT NULL DEFAULT '',
                content TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                asset_id INTEGER NOT NULL,
                asset_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                action_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                reviewer TEXT,
                review_note TEXT,
                execution_output TEXT,
                created_at TEXT NOT NULL,
                reviewed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL DEFAULT '',
                agent_id INTEGER,
                agent_name TEXT NOT NULL,
                asset_id INTEGER,
                asset_name TEXT NOT NULL DEFAULT '-',
                protocol TEXT NOT NULL DEFAULT '-',
                tool_name TEXT NOT NULL,
                action_summary TEXT NOT NULL,
                request_payload TEXT NOT NULL DEFAULT '',
                risk_level TEXT NOT NULL,
                decision TEXT NOT NULL,
                status_code INTEGER NOT NULL DEFAULT 0,
                output_excerpt TEXT NOT NULL DEFAULT '',
                duration_ms INTEGER NOT NULL DEFAULT 0,
                client_ip TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mcp_sessions (
                session_id TEXT PRIMARY KEY,
                agent_id INTEGER,
                agent_name TEXT NOT NULL,
                transport TEXT NOT NULL DEFAULT 'streamable_http',
                client_name TEXT NOT NULL DEFAULT '',
                protocol_version TEXT NOT NULL DEFAULT '',
                client_ip TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                event_count INTEGER NOT NULL DEFAULT 0,
                tool_call_count INTEGER NOT NULL DEFAULT 0,
                blocked_count INTEGER NOT NULL DEFAULT 0,
                approval_count INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL,
                started_epoch_ms INTEGER NOT NULL,
                last_active_at TEXT NOT NULL,
                ended_at TEXT
            );

            CREATE TABLE IF NOT EXISTS mcp_session_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL,
                offset_ms INTEGER NOT NULL DEFAULT 0,
                direction TEXT NOT NULL,
                event_type TEXT NOT NULL,
                method_or_tool TEXT NOT NULL DEFAULT '',
                risk_level TEXT NOT NULL DEFAULT 'INFO',
                summary TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL DEFAULT '',
                duration_ms INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_session_events_sid ON mcp_session_events(session_id, seq_no);

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                auth_source TEXT NOT NULL DEFAULT 'local',
                external_id TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'operator',
                enabled INTEGER NOT NULL DEFAULT 1,
                last_login_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(username, auth_source)
            );

            CREATE TABLE IF NOT EXISTS auth_providers (
                provider TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                config_json TEXT NOT NULL DEFAULT '{}',
                encrypted_secret TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mfa_challenges (
                challenge_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL DEFAULT '',
                agent_id INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                tool_name TEXT NOT NULL DEFAULT '',
                action_summary TEXT NOT NULL DEFAULT '',
                otp_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                status TEXT NOT NULL DEFAULT 'pending',
                expires_epoch INTEGER NOT NULL,
                verified_until_epoch INTEGER NOT NULL DEFAULT 0,
                single_use_consumed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                verified_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_mfa_agent_sess ON mfa_challenges(agent_id, session_id, status);

            CREATE TABLE IF NOT EXISTS danger_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                scope_protocol TEXT NOT NULL DEFAULT '*',
                match_type TEXT NOT NULL DEFAULT 'regex',
                pattern TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'critical',
                action TEXT NOT NULL DEFAULT 'block',
                reason TEXT NOT NULL,
                builtin INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS directory_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                department TEXT NOT NULL DEFAULT '',
                identity_source TEXT NOT NULL DEFAULT 'ad',
                external_id TEXT NOT NULL DEFAULT '',
                feishu_open_id TEXT NOT NULL DEFAULT '',
                verify_mode TEXT NOT NULL DEFAULT 'none',
                max_risk_level TEXT NOT NULL DEFAULT 'L1',
                allowed_mcp_tools TEXT NOT NULL DEFAULT '["*"]',
                allowed_zones TEXT NOT NULL DEFAULT '[]',
                allowed_asset_ids TEXT NOT NULL DEFAULT '[]',
                allowed_skill_categories TEXT NOT NULL DEFAULT '["*"]',
                enabled INTEGER NOT NULL DEFAULT 1,
                last_active_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(username, identity_source)
            );

            CREATE TABLE IF NOT EXISTS rbac_roles (
                role_code TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                permissions_json TEXT NOT NULL DEFAULT '[]',
                builtin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL DEFAULT '',
                conversation_id TEXT NOT NULL DEFAULT '',
                agent_id INTEGER,
                agent_name TEXT NOT NULL,
                matched_username TEXT NOT NULL DEFAULT '',
                asset_id INTEGER NOT NULL,
                asset_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                direction TEXT NOT NULL,
                remote_path TEXT NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                sha256_hash TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'completed',
                approval_id INTEGER,
                client_ip TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jit_grants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_no TEXT NOT NULL,
                grantee_type TEXT NOT NULL DEFAULT 'user',
                grantee_ident TEXT NOT NULL,
                asset_ids_json TEXT NOT NULL DEFAULT '["*"]',
                elevated_risk_level TEXT NOT NULL DEFAULT 'L3',
                bypass_change_window INTEGER NOT NULL DEFAULT 1,
                reason TEXT NOT NULL DEFAULT '',
                granted_by TEXT NOT NULL,
                expires_epoch INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS config_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id INTEGER,
                session_id TEXT NOT NULL DEFAULT '',
                asset_id INTEGER NOT NULL,
                asset_name TEXT NOT NULL,
                target_path TEXT NOT NULL,
                before_content TEXT NOT NULL DEFAULT '',
                after_content TEXT NOT NULL DEFAULT '',
                unified_diff TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS directory_departments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_source TEXT NOT NULL,
                dept_key TEXT NOT NULL,
                name TEXT NOT NULL,
                parent_key TEXT NOT NULL DEFAULT '',
                full_path TEXT NOT NULL DEFAULT '',
                order_no INTEGER NOT NULL DEFAULT 0,
                external_dn TEXT NOT NULL DEFAULT '',
                allowed_mcp_tools TEXT NOT NULL DEFAULT '[]',
                allowed_asset_ids TEXT NOT NULL DEFAULT '[]',
                allowed_zones TEXT NOT NULL DEFAULT '[]',
                max_risk_level TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE(identity_source, dept_key)
            );

            CREATE TABLE IF NOT EXISTS portal_login_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dir_user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_epoch INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS imported_mcp_servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                transport_type TEXT NOT NULL DEFAULT 'streamable_http',
                endpoint_url TEXT NOT NULL DEFAULT '',
                command TEXT NOT NULL DEFAULT '',
                args_json TEXT NOT NULL DEFAULT '[]',
                hosted_script_content TEXT NOT NULL DEFAULT '',
                encrypted_secrets TEXT NOT NULL DEFAULT '',
                pass_user_header INTEGER NOT NULL DEFAULT 1,
                timeout_sec INTEGER NOT NULL DEFAULT 30,
                enabled INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '',
                last_synced_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS imported_mcp_tools (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER NOT NULL,
                server_slug TEXT NOT NULL,
                orig_name TEXT NOT NULL,
                qualified_name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                input_schema_json TEXT NOT NULL DEFAULT '{}',
                risk_level TEXT NOT NULL DEFAULT 'L1',
                require_approval INTEGER NOT NULL DEFAULT 0,
                param_rules_json TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                call_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                UNIQUE(server_id, orig_name)
            );

            CREATE TABLE IF NOT EXISTS feishu_bot_contacts (
                open_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                name_clean TEXT NOT NULL DEFAULT '',
                en_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                enterprise_email TEXT NOT NULL DEFAULT '',
                email_prefix TEXT NOT NULL DEFAULT '',
                mobile TEXT NOT NULL DEFAULT '',
                department_name TEXT NOT NULL DEFAULT '',
                department_path TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_fs_bot_name ON feishu_bot_contacts(name);
            CREATE INDEX IF NOT EXISTS idx_fs_bot_name_clean ON feishu_bot_contacts(name_clean);
            CREATE INDEX IF NOT EXISTS idx_fs_bot_email ON feishu_bot_contacts(email);
            CREATE INDEX IF NOT EXISTS idx_fs_bot_ent_email ON feishu_bot_contacts(enterprise_email);
            CREATE INDEX IF NOT EXISTS idx_fs_bot_prefix ON feishu_bot_contacts(email_prefix);

            CREATE TABLE IF NOT EXISTS admin_mfa_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_epoch INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                recipient_desc TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )

        dept_cols = {r["name"] for r in conn.execute("PRAGMA table_info(directory_departments)").fetchall()}
        for col_name, col_def in [
            ("allowed_mcp_tools", "TEXT NOT NULL DEFAULT '[]'"),
            ("allowed_asset_ids", "TEXT NOT NULL DEFAULT '[]'"),
            ("allowed_zones", "TEXT NOT NULL DEFAULT '[]'"),
            ("max_risk_level", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col_name not in dept_cols:
                conn.execute(f"ALTER TABLE directory_departments ADD COLUMN {col_name} {col_def}")

        dir_user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(directory_users)").fetchall()}
        for col_name, col_def in [
            ("dept_key", "TEXT NOT NULL DEFAULT ''"),
            ("dept_full_path", "TEXT NOT NULL DEFAULT ''"),
            ("portal_password_hash", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col_name not in dir_user_cols:
                conn.execute(f"ALTER TABLE directory_users ADD COLUMN {col_name} {col_def}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dir_users_dept ON directory_users(identity_source, dept_key)")

        asset_cols = {r["name"] for r in conn.execute("PRAGMA table_info(assets)").fetchall()}
        if "is_honeypot" not in asset_cols:
            conn.execute("ALTER TABLE assets ADD COLUMN is_honeypot INTEGER NOT NULL DEFAULT 0")

        # Idempotent schema migrations for existing SQLite DBs BEFORE creating indexes
        agent_cols = {r["name"] for r in conn.execute("PRAGMA table_info(agents)").fetchall()}
        for col_name, col_def in [
            ("mfa_policy", "TEXT NOT NULL DEFAULT 'inherit'"),
            ("mfa_recipient", "TEXT NOT NULL DEFAULT ''"),
            ("bound_user_id", "INTEGER DEFAULT NULL"),
            ("require_user_match", "INTEGER NOT NULL DEFAULT 0"),
            ("allowed_mcp_tools", "TEXT NOT NULL DEFAULT '[\"*\"]'"),
            ("expires_epoch", "INTEGER NOT NULL DEFAULT 0"),
            ("expires_at", "TEXT NOT NULL DEFAULT ''"),
            ("principal_type", "TEXT NOT NULL DEFAULT 'agent'"),
            ("admin_frozen", "INTEGER NOT NULL DEFAULT 0"),
        ]:
            if col_name not in agent_cols:
                conn.execute(f"ALTER TABLE agents ADD COLUMN {col_name} {col_def}")

        user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        for col_name, col_def in [
            ("totp_secret_enc", "TEXT NOT NULL DEFAULT ''"),
            ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("mfa_mode", "TEXT NOT NULL DEFAULT 'none'"),
            ("feishu_target_name", "TEXT NOT NULL DEFAULT ''"),
            ("feishu_open_id", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col_name not in user_cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")

        mfa_cols = {r["name"] for r in conn.execute("PRAGMA table_info(mfa_challenges)").fetchall()}
        if "matched_username" not in mfa_cols:
            conn.execute("ALTER TABLE mfa_challenges ADD COLUMN matched_username TEXT NOT NULL DEFAULT ''")

        sess_cols = {r["name"] for r in conn.execute("PRAGMA table_info(mcp_sessions)").fetchall()}
        for col_name, col_def in [
            ("matched_user_id", "INTEGER DEFAULT NULL"),
            ("matched_username", "TEXT NOT NULL DEFAULT ''"),
            ("user_verified", "INTEGER NOT NULL DEFAULT 0"),
            ("conversation_id", "TEXT NOT NULL DEFAULT ''"),
            ("context_summary", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col_name not in sess_cols:
                conn.execute(f"ALTER TABLE mcp_sessions ADD COLUMN {col_name} {col_def}")

        # Idempotent schema migrations for audit_logs BEFORE creating indexes & WORM triggers
        audit_cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_logs)").fetchall()}
        for col_name, col_def in [
            ("session_id", "TEXT NOT NULL DEFAULT ''"),
            ("conversation_id", "TEXT NOT NULL DEFAULT ''"),
            ("event_category", "TEXT NOT NULL DEFAULT 'command'"),
            ("request_payload", "TEXT NOT NULL DEFAULT ''"),
            ("user_agent", "TEXT NOT NULL DEFAULT ''"),
            ("prev_hash", "TEXT NOT NULL DEFAULT ''"),
            ("entry_hash", "TEXT NOT NULL DEFAULT ''"),
            ("hmac_sig", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col_name not in audit_cols:
                conn.execute(f"ALTER TABLE audit_logs ADD COLUMN {col_name} {col_def}")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_sid ON audit_logs(session_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_conv ON audit_logs(conversation_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_cat ON audit_logs(event_category)")

        approval_cols = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
        for col_name, col_def in [
            ("session_id", "TEXT NOT NULL DEFAULT ''"),
            ("conversation_id", "TEXT NOT NULL DEFAULT ''"),
            ("requester_username", "TEXT NOT NULL DEFAULT ''"),
            ("four_eyes_required", "INTEGER NOT NULL DEFAULT 1"),
            ("first_reviewer", "TEXT DEFAULT NULL"),
            ("first_review_note", "TEXT DEFAULT NULL"),
            ("first_reviewed_at", "TEXT DEFAULT NULL"),
            ("second_reviewer", "TEXT DEFAULT NULL"),
            ("second_review_note", "TEXT DEFAULT NULL"),
            ("second_reviewed_at", "TEXT DEFAULT NULL"),
        ]:
            if col_name not in approval_cols:
                conn.execute(f"ALTER TABLE approvals ADD COLUMN {col_name} {col_def}")

        # Backfill cryptographic hash chain for any legacy unchained rows & arm WORM triggers
        backfill_and_arm_worm_triggers(conn)

        # Ensure all built-in Ops Skills exist (idempotent across version upgrades)
        now = utc_now_iso()
        for sk in DEFAULT_SKILLS:
            conn.execute(
                """
                INSERT OR IGNORE INTO skills (slug, title, category, description, content, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (sk["slug"], sk["title"], sk["category"], sk["description"], sk["content"], now, now),
            )
        conn.commit()
    finally:
        conn.close()


def classify_asset_group(category: str, protocol: str) -> str:
    """Classify an asset into one of the unified pillars: `device`, `database`, or `system` (`mcp` lives in imported_mcp_servers)."""
    cat = (category or "").strip().lower()
    proto = (protocol or "").strip().lower()
    if proto == "sql" or cat == "database":
        return "database"
    if proto == "portal" or cat in ("business_system", "system", "cloud", "virtualization"):
        return "system"
    if proto == "api" and cat not in ("security", "network", "linux", "windows"):
        return "system"
    return "device"


def derive_asset_portal_url(asset_dict: Dict[str, Any]) -> str:
    ext = asset_dict.get("extra_config") or {}
    explicit = str(ext.get("portal_url") or "").strip()
    if explicit:
        return explicit
    grp = classify_asset_group(asset_dict.get("category", ""), asset_dict.get("protocol", ""))
    if grp != "system":
        return ""
    host = str(asset_dict.get("host") or "").strip()
    if not host:
        return ""
    if host.startswith("http://") or host.startswith("https://"):
        return host
    port = int(asset_dict.get("port") or 443)
    scheme = str(ext.get("scheme") or ("http" if port in (80, 8080, 3000) else "https")).strip().lower()
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{host}{'' if default_port else f':{port}'}"


def serialize_asset(row: sqlite3.Row, include_cred_meta: bool = True) -> Dict[str, Any]:
    d = dict(row)
    enc = d.pop("encrypted_credentials", "")
    try:
        d["extra_config"] = json.loads(d.get("extra_config") or "{}")
    except Exception:
        d["extra_config"] = {}
    d["enabled"] = bool(d.get("enabled"))
    d["is_honeypot"] = bool(d.get("is_honeypot"))
    d["asset_group"] = classify_asset_group(d.get("category", ""), d.get("protocol", ""))
    d["portal_url"] = derive_asset_portal_url(d)
    d["api_enabled"] = d.get("protocol") == "api" and bool(d["extra_config"].get("api_enabled", True))
    if include_cred_meta:
        creds = decrypt_credentials(enc)
        d["credential_summary"] = mask_credential_summary(creds)
    return d


def get_asset_with_decrypted_creds(asset_id: int) -> Optional[tuple[Dict[str, Any], Dict[str, Any]]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if not row:
            return None
        creds = decrypt_credentials(row["encrypted_credentials"])
        asset_dict = serialize_asset(row, include_cred_meta=False)
        return asset_dict, creds
    finally:
        conn.close()


def serialize_agent(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d.pop("token_hash", None)
    for json_field in ("allowed_zones", "allowed_asset_ids", "allowed_skill_categories", "allowed_mcp_tools"):
        raw_val = d.get(json_field)
        try:
            d[json_field] = json.loads(raw_val if raw_val is not None and raw_val != "" else '["*"]')
        except Exception:
            d[json_field] = ["*"]
    exp_ep = int(d.get("expires_epoch") or 0)
    d["expires_epoch"] = exp_ep
    d["expires_at"] = str(d.get("expires_at") or "")
    d["is_expired"] = bool(exp_ep > 0 and int(time.time()) >= exp_ep)
    d["enabled"] = bool(d.get("enabled"))
    d["admin_frozen"] = bool(d.get("admin_frozen"))
    d["require_l3_approval"] = bool(d.get("require_l3_approval"))
    d["require_user_match"] = bool(d.get("require_user_match"))
    ptype = str(d.get("principal_type") or "agent").strip().lower()
    d["principal_type"] = ptype if ptype in ("agent", "human") else "agent"

    is_all = ("*" in d["allowed_asset_ids"]) or ("*" in d["allowed_mcp_tools"])
    bound_mcp_count = len([x for x in d["allowed_mcp_tools"] if str(x).startswith("mcp_server:")])
    bound_count = len(d["allowed_asset_ids"]) + bound_mcp_count
    d["binding_mode"] = (
        "all" if is_all else ("one_to_one" if bound_count == 1 else ("none" if bound_count == 0 else "one_to_many"))
    )
    return d


def authenticate_agent_token(raw_token: str) -> Optional[Dict[str, Any]]:
    if not raw_token:
        return None
    th = hash_agent_token(raw_token.strip())
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM agents WHERE token_hash = ? AND enabled = 1", (th,)).fetchone()
        if not row:
            return None
        exp_ep = int(row["expires_epoch"] or 0) if "expires_epoch" in row.keys() else 0
        if exp_ep > 0 and int(time.time()) >= exp_ep:
            return None
        now = utc_now_iso()
        conn.execute("UPDATE agents SET last_used_at = ? WHERE id = ?", (now, row["id"]))
        conn.commit()
        return serialize_agent(row)
    finally:
        conn.close()


def agent_can_access_asset(agent: Dict[str, Any], asset: Dict[str, Any]) -> bool:
    if not asset.get("enabled", True):
        return False
    raw_ids = agent.get("allowed_asset_ids")
    allowed_ids = ["*"] if raw_ids is None else raw_ids
    if not allowed_ids:
        return False
    if "*" not in allowed_ids and asset["id"] not in allowed_ids and str(asset["id"]) not in [str(x) for x in allowed_ids]:
        return False
    raw_zones = agent.get("allowed_zones")
    allowed_zones = ["*"] if raw_zones is None else raw_zones
    if not allowed_zones:
        return False
    if "*" not in allowed_zones and asset.get("zone") not in allowed_zones:
        return False
    return True


def agent_can_use_mcp_tool(
    agent: Dict[str, Any],
    tool_name: str,
    accessible_protocols: Optional[Any] = None,
) -> bool:
    """Check whether a personal MCP token (`agent`) itself allows `tool_name` within its scoped subset."""
    if tool_name in (
        "bastion_verify_mfa",
        "bastion_authenticate_user",
        "bastion_get_approval",
        "bastion_report_context",
        "bastion_list_assets",
        "bastion_list_skills",
        "bastion_get_skill",
    ):
        return True
    if tool_name in (
        "bastion_exec_command",
        "bastion_download_file",
        "bastion_upload_file",
        "bastion_exec_sql",
        "bastion_call_api",
    ):
        raw_ids = agent.get("allowed_asset_ids")
        allowed_ids = ["*"] if raw_ids is None else raw_ids
        if len(allowed_ids) == 0:
            return False
        if accessible_protocols is not None:
            protos = {str(p).strip().lower() for p in accessible_protocols if p}
            if tool_name in ("bastion_exec_command", "bastion_download_file", "bastion_upload_file"):
                return bool(protos & {"ssh", "winrm", "telnet"})
            if tool_name == "bastion_exec_sql":
                return "sql" in protos
            if tool_name == "bastion_call_api":
                return bool(protos & {"api", "http", "https"})
        return True
    raw_mcp = agent.get("allowed_mcp_tools")
    allowed_mcp = ["*"] if raw_mcp is None else [str(x) for x in raw_mcp]
    if "*" in allowed_mcp or tool_name in allowed_mcp:
        return True
    if "__" in tool_name:
        srv_slug = tool_name.split("__", 1)[0]
        if f"mcp_server:{srv_slug}" in allowed_mcp:
            return True
    return False


def record_audit_log(
    *,
    session_id: str = "",
    conversation_id: str = "",
    event_category: str = "",
    agent_id: Optional[int],
    agent_name: str,
    asset_id: Optional[int] = None,
    asset_name: str = "-",
    protocol: str = "-",
    tool_name: str,
    action_summary: str,
    request_payload: str = "",
    risk_level: str,
    decision: str,
    status_code: int = 0,
    output_excerpt: str = "",
    duration_ms: int = 0,
    client_ip: str = "",
    user_agent: str = "",
) -> int:
    """Append an immutable, SHA-256 hash-chained + HMAC-signed audit record (MLPS 2.0 compliant)."""
    sid = session_id or ""
    conv_id = (conversation_id or "").strip()
    cat = infer_event_category(tool_name, event_category)
    act_sum = (action_summary or "")[:500]
    req_pay = (request_payload or "")[:8000]
    out_exc = (output_excerpt or "")[:4000]
    ua_trim = (user_agent or "")[:300]
    ip_trim = client_ip or ""

    with AUDIT_CHAIN_LOCK:
        conn = get_conn()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            if sid and not conv_id:
                s_row = conn.execute(
                    "SELECT conversation_id FROM mcp_sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if s_row and s_row["conversation_id"]:
                    conv_id = s_row["conversation_id"]

            last_row = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_h = last_row["entry_hash"] if (last_row and last_row["entry_hash"]) else GENESIS_HASH
            created_iso = utc_now_iso()

            entry_h, hmac_sig = compute_audit_entry_hash(
                prev_hash=prev_h,
                created_at=created_iso,
                event_category=cat,
                session_id=sid,
                conversation_id=conv_id,
                agent_name=agent_name,
                asset_name=asset_name,
                protocol=protocol,
                tool_name=tool_name,
                action_summary=act_sum,
                request_payload=req_pay,
                risk_level=risk_level,
                decision=decision,
                status_code=int(status_code or 0),
                output_excerpt=out_exc,
                client_ip=ip_trim,
            )

            cur = conn.execute(
                """
                INSERT INTO audit_logs (
                    session_id, conversation_id, event_category, agent_id, agent_name,
                    asset_id, asset_name, protocol, tool_name, action_summary,
                    request_payload, risk_level, decision, status_code, output_excerpt,
                    duration_ms, client_ip, user_agent, prev_hash, entry_hash, hmac_sig, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    conv_id,
                    cat,
                    agent_id,
                    agent_name,
                    asset_id,
                    asset_name,
                    protocol,
                    tool_name,
                    act_sum,
                    req_pay,
                    risk_level,
                    decision,
                    int(status_code or 0),
                    out_exc,
                    duration_ms,
                    ip_trim,
                    ua_trim,
                    prev_h,
                    entry_h,
                    hmac_sig,
                    created_iso,
                ),
            )
            conn.execute("COMMIT")
            new_id = int(cur.lastrowid)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    try:
        from app.ai_defense import forward_audit_to_syslog_cef

        forward_audit_to_syslog_cef(
            {
                "id": new_id,
                "created_at": created_iso,
                "event_category": cat,
                "agent_name": agent_name,
                "asset_name": asset_name,
                "tool_name": tool_name,
                "risk_level": risk_level,
                "decision": decision,
                "action_summary": act_sum,
                "entry_hash": entry_h,
            }
        )
    except Exception:
        pass
    return new_id


def ensure_mcp_session(
    *,
    session_id: Optional[str] = None,
    conversation_id: str = "",
    agent_id: Optional[int],
    agent_name: str,
    transport: str = "streamable_http",
    client_ip: str = "",
    user_agent: str = "",
    force_new: bool = False,
    status_val: str = "active",
) -> str:
    """Resolve an existing MCP session or open a new session trace for audit replay."""
    now_iso = utc_now_iso()
    now_ms = int(time.time() * 1000)
    conv_clean = (conversation_id or "").strip()[:120]
    conn = get_conn()
    try:
        if session_id and not force_new:
            row = conn.execute("SELECT session_id, conversation_id FROM mcp_sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row:
                conn.execute(
                    """
                    UPDATE mcp_sessions
                    SET last_active_at = ?,
                        conversation_id = CASE WHEN ? != '' THEN ? ELSE conversation_id END
                    WHERE session_id = ?
                    """,
                    (now_iso, conv_clean, conv_clean, session_id),
                )
                conn.commit()
                return session_id

        # If explicit conversation_id is provided for Streamable HTTP, bind same conversation to active session!
        if conv_clean and not session_id and not force_new and agent_id is not None and transport == "streamable_http":
            by_conv = conn.execute(
                """
                SELECT session_id FROM mcp_sessions
                WHERE agent_id = ? AND conversation_id = ? AND status = 'active'
                ORDER BY started_epoch_ms DESC LIMIT 1
                """,
                (agent_id, conv_clean),
            ).fetchone()
            if by_conv:
                sid = by_conv["session_id"]
                conn.execute("UPDATE mcp_sessions SET last_active_at = ? WHERE session_id = ?", (now_iso, sid))
                conn.commit()
                return sid

        # For stateless Streamable HTTP clients that omit Mcp-Session-Id after initialize,
        # reuse recent active session within 15 minutes from same agent + client_ip
        if not session_id and not force_new and agent_id is not None and transport == "streamable_http":
            cutoff_ms = now_ms - 15 * 60 * 1000
            recent = conn.execute(
                """
                SELECT session_id FROM mcp_sessions
                WHERE agent_id = ? AND client_ip = ? AND transport = 'streamable_http'
                  AND status = 'active' AND started_epoch_ms >= ?
                ORDER BY started_epoch_ms DESC LIMIT 1
                """,
                (agent_id, client_ip, cutoff_ms),
            ).fetchone()
            if recent:
                sid = recent["session_id"]
                conn.execute(
                    """
                    UPDATE mcp_sessions
                    SET last_active_at = ?,
                        conversation_id = CASE WHEN ? != '' THEN ? ELSE conversation_id END
                    WHERE session_id = ?
                    """,
                    (now_iso, conv_clean, conv_clean, sid),
                )
                conn.commit()
                return sid

        new_sid = session_id or f"ms_{uuid.uuid4().hex[:20]}"
        conn.execute(
            """
            INSERT OR REPLACE INTO mcp_sessions (
                session_id, conversation_id, agent_id, agent_name, transport, client_name, protocol_version,
                client_ip, user_agent, status, event_count, tool_call_count, blocked_count,
                approval_count, started_at, started_epoch_ms, last_active_at
            ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, 0, 0, 0, 0, ?, ?, ?)
            """,
            (
                new_sid,
                conv_clean,
                agent_id,
                agent_name,
                transport,
                (user_agent or "MCP-Client")[:120],
                client_ip,
                (user_agent or "")[:300],
                status_val,
                now_iso,
                now_ms,
                now_iso,
            ),
        )
        conn.commit()
        return new_sid
    finally:
        conn.close()


def update_mcp_session_client_info(session_id: str, client_name: str, protocol_version: str) -> None:
    if not session_id:
        return
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE mcp_sessions
            SET client_name = COALESCE(NULLIF(?, ''), client_name),
                protocol_version = COALESCE(NULLIF(?, ''), protocol_version),
                last_active_at = ?
            WHERE session_id = ?
            """,
            (client_name[:120], protocol_version[:40], utc_now_iso(), session_id),
        )
        conn.commit()
    finally:
        conn.close()


def append_session_event(
    *,
    session_id: str,
    direction: str,
    event_type: str,
    method_or_tool: str = "",
    risk_level: str = "INFO",
    summary: str = "",
    payload_obj: Any = None,
    duration_ms: int = 0,
    is_tool_call: bool = False,
    is_blocked: bool = False,
    is_approval: bool = False,
) -> int:
    """Append a protocol or execution frame into mcp_session_events for replay."""
    if not session_id:
        return 0
    now_iso = utc_now_iso()
    now_ms = int(time.time() * 1000)

    if isinstance(payload_obj, str):
        payload_str = payload_obj[:32000]
    elif payload_obj is not None:
        try:
            payload_str = json.dumps(payload_obj, ensure_ascii=False, indent=2)[:32000]
        except Exception:
            payload_str = str(payload_obj)[:32000]
    else:
        payload_str = ""

    conn = get_conn()
    try:
        sess = conn.execute(
            "SELECT started_epoch_ms, event_count FROM mcp_sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if not sess:
            return 0

        offset_ms = max(0, now_ms - int(sess["started_epoch_ms"]))
        seq_no = int(sess["event_count"]) + 1

        cur = conn.execute(
            """
            INSERT INTO mcp_session_events (
                session_id, seq_no, offset_ms, direction, event_type,
                method_or_tool, risk_level, summary, payload_json, duration_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                seq_no,
                offset_ms,
                direction,
                event_type,
                method_or_tool[:120],
                risk_level,
                summary[:500],
                payload_str,
                duration_ms,
                now_iso,
            ),
        )
        conn.execute(
            """
            UPDATE mcp_sessions SET
                event_count = ?,
                tool_call_count = tool_call_count + ?,
                blocked_count = blocked_count + ?,
                approval_count = approval_count + ?,
                last_active_at = ?
            WHERE session_id = ?
            """,
            (
                seq_no,
                1 if is_tool_call else 0,
                1 if is_blocked else 0,
                1 if is_approval else 0,
                now_iso,
                session_id,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def close_mcp_session(session_id: str, reason: str = "连接已关闭") -> None:
    if not session_id:
        return
    append_session_event(
        session_id=session_id,
        direction="bastion_guardrail",
        event_type="conn_close",
        method_or_tool="disconnect",
        risk_level="INFO",
        summary=reason,
    )
    conn = get_conn()
    try:
        now = utc_now_iso()
        conn.execute(
            "UPDATE mcp_sessions SET status = 'closed', ended_at = ?, last_active_at = ? WHERE session_id = ?",
            (now, now, session_id),
        )
        conn.commit()
    finally:
        conn.close()
