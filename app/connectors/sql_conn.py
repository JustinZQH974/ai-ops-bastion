"""Multi-Engine SQL Database Connector supporting MySQL, PostgreSQL, SQL Server, and Oracle."""

import datetime
import decimal
import json
import re
import time
import uuid
from typing import Any, Dict, List

import oracledb
import psycopg2
import pymysql
import pymssql

from app.connectors.base import BaseConnector, ExecutionResult

SENSITIVE_COLUMN_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|id[_-]?card|bank[_-]?card|credential|salt|cipher)",
    re.I,
)

ENGINE_ALIASES = {
    "mysql": "mysql",
    "mariadb": "mysql",
    "tidb": "mysql",
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "pg": "postgresql",
    "sqlserver": "sqlserver",
    "mssql": "sqlserver",
    "oracle": "oracle",
}

DEFAULT_PORTS = {
    "mysql": 3306,
    "postgresql": 5432,
    "sqlserver": 1433,
    "oracle": 1521,
}


def normalize_db_engine(raw: str) -> str:
    key = (raw or "postgresql").strip().lower()
    if key not in ENGINE_ALIASES:
        raise ValueError(f"不支持的数据库引擎: {raw}（支持: mysql, postgresql, sqlserver, oracle）")
    return ENGINE_ALIASES[key]


def _safe_cell_value(val: Any, redact_col: bool = False) -> Any:
    if val is None:
        return None
    if redact_col:
        return "******[REDACTED_COLUMN]******"
    # Handle Oracle LOB objects transparently
    if hasattr(val, "read") and callable(val.read):
        try:
            val = val.read(4096)
        except Exception:
            return "[LOB_UNREADABLE]"
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val) if val % 1 else int(val)
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw_b = bytes(val)
        try:
            return raw_b[:1024].decode("utf-8")
        except UnicodeDecodeError:
            return f"<binary:{len(raw_b)} bytes>"
    if isinstance(val, str) and len(val) > 4096:
        return val[:4096] + "...(truncated)"
    return val


class SQLConnector(BaseConnector):
    protocol = "sql"

    def _open_connection(
        self,
        engine: str,
        asset: Dict[str, Any],
        credentials: Dict[str, Any],
        target_db_override: str = "",
        timeout: int = 15,
        readonly: bool = True,
    ):
        host = asset["host"].strip()
        extra = asset.get("extra_config") or {}
        port = int(asset.get("port") or DEFAULT_PORTS[engine])
        username = credentials.get("username") or ""
        password = credentials.get("password") or ""
        database = (target_db_override or extra.get("database") or credentials.get("database") or "").strip()

        if engine == "mysql":
            charset = extra.get("charset") or "utf8mb4"
            conn = pymysql.connect(
                host=host,
                port=port,
                user=username,
                password=password,
                database=database or None,
                charset=charset,
                connect_timeout=min(timeout, 12),
                read_timeout=timeout,
                write_timeout=timeout,
                autocommit=False,
            )
            if readonly:
                with conn.cursor() as cur:
                    cur.execute("SET SESSION TRANSACTION READ ONLY")
            return conn

        if engine == "postgresql":
            sslmode = extra.get("sslmode") or "prefer"
            conn = psycopg2.connect(
                host=host,
                port=port,
                user=username,
                password=password,
                dbname=database or "postgres",
                connect_timeout=min(timeout, 12),
                sslmode=sslmode,
                options=f"-c statement_timeout={timeout * 1000}",
            )
            conn.set_session(readonly=readonly, autocommit=False)
            return conn

        if engine == "sqlserver":
            conn = pymssql.connect(
                server=host,
                port=str(port),
                user=username,
                password=password,
                database=database or "master",
                login_timeout=min(timeout, 12),
                timeout=timeout,
                autocommit=False,
            )
            return conn

        if engine == "oracle":
            service_name = extra.get("service_name") or database or "ORCL"
            sid = (extra.get("sid") or "").strip()
            if sid:
                dsn = oracledb.makedsn(host, port, sid=sid)
            else:
                dsn = oracledb.makedsn(host, port, service_name=service_name)
            conn = oracledb.connect(
                user=username,
                password=password,
                dsn=dsn,
                tcp_connect_timeout=min(timeout, 12),
            )
            conn.call_timeout = timeout * 1000
            if readonly:
                with conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
            return conn

        raise ValueError(f"未知的数据库引擎: {engine}")

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        t0 = time.perf_counter()
        extra = asset.get("extra_config") or {}
        try:
            engine = normalize_db_engine(extra.get("db_engine") or payload.get("db_engine") or "postgresql")
        except ValueError as exc:
            return ExecutionResult(False, -1, "", str(exc), 0)

        sql = (payload.get("sql") or payload.get("command") or "").strip().rstrip(";").strip()
        if not sql:
            return ExecutionResult(False, -1, "", "SQL 语句不能为空", 0)

        db_override = (payload.get("database") or "").strip()
        max_rows = max(1, min(int(payload.get("max_rows") or 100), 500))
        timeout = min(int(payload.get("timeout") or 20), 60)
        readonly = bool(payload.get("readonly", True))

        conn = None
        try:
            conn = self._open_connection(
                engine=engine,
                asset=asset,
                credentials=credentials,
                target_db_override=db_override,
                timeout=timeout,
                readonly=readonly,
            )
            cur = conn.cursor()
            cur.execute(sql)

            if cur.description:
                columns: List[str] = [str(col[0]) for col in cur.description]
                redact_flags = [bool(SENSITIVE_COLUMN_RE.search(c)) for c in columns]
                raw_rows = cur.fetchmany(max_rows + 1)
                truncated = len(raw_rows) > max_rows
                sliced_rows = raw_rows[:max_rows]

                formatted_rows: List[Dict[str, Any]] = []
                for row in sliced_rows:
                    row_dict = {}
                    for idx, col_name in enumerate(columns):
                        val = row[idx] if idx < len(row) else None
                        row_dict[col_name] = _safe_cell_value(val, redact_col=redact_flags[idx])
                    formatted_rows.append(row_dict)

                # Always rollback read queries to never hold locks or persist unintended side effects
                if readonly:
                    conn.rollback()
                else:
                    conn.commit()

                elapsed = int((time.perf_counter() - t0) * 1000)
                result_doc = {
                    "engine": engine,
                    "columns": columns,
                    "row_count": len(formatted_rows),
                    "truncated": truncated,
                    "max_rows_limit": max_rows,
                    "rows": formatted_rows,
                }
                return ExecutionResult(
                    success=True,
                    exit_code=0,
                    output=json.dumps(result_doc, ensure_ascii=False, indent=2),
                    error="",
                    duration_ms=elapsed,
                )
            else:
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
                if readonly:
                    conn.rollback()
                    elapsed = int((time.perf_counter() - t0) * 1000)
                    return ExecutionResult(
                        success=False,
                        exit_code=403,
                        output="",
                        error="只读事务保护拦截：当前执行上下文处于只读保护模式，已自动回滚非查询语句",
                        duration_ms=elapsed,
                    )
                conn.commit()
                elapsed = int((time.perf_counter() - t0) * 1000)
                return ExecutionResult(
                    success=True,
                    exit_code=0,
                    output=json.dumps(
                        {"engine": engine, "status": "COMMITTED", "affected_rows": affected},
                        ensure_ascii=False,
                        indent=2,
                    ),
                    error="",
                    duration_ms=elapsed,
                )
        except Exception as exc:
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            elapsed = int((time.perf_counter() - t0) * 1000)
            return ExecutionResult(False, -1, "", f"SQL ({engine}) 执行异常: {exc}", elapsed)
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        extra = asset.get("extra_config") or {}
        engine = normalize_db_engine(extra.get("db_engine") or "postgresql")
        probes = {
            "mysql": "SELECT DATABASE() AS current_db, VERSION() AS server_version",
            "postgresql": "SELECT current_database() AS current_db, version() AS server_version",
            "sqlserver": "SELECT DB_NAME() AS current_db, @@SERVERNAME AS server_name, CAST(SERVERPROPERTY('ProductVersion') AS VARCHAR(64)) AS product_version",
            "oracle": "SELECT 'CONNECTED' AS status, SYS_CONTEXT('USERENV', 'DB_NAME') AS db_name, TO_CHAR(SYSDATE, 'YYYY-MM-DD HH24:MI:SS') AS server_time FROM dual",
        }
        return self.execute(
            asset,
            credentials,
            {"sql": probes[engine], "max_rows": 5, "timeout": 10, "readonly": True},
        )
