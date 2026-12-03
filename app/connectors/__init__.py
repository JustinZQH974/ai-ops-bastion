"""Connector registry mapping protocol names to concrete drivers."""

from typing import Dict
from app.connectors.base import BaseConnector, ExecutionResult
from app.connectors.ssh_conn import SSHConnector
from app.connectors.telnet_conn import TelnetConnector
from app.connectors.winrm_conn import WinRMConnector
from app.connectors.api_conn import APIConnector, PortalWebConnector
from app.connectors.sql_conn import SQLConnector

CONNECTORS: Dict[str, BaseConnector] = {
    "ssh": SSHConnector(),
    "telnet": TelnetConnector(),
    "winrm": WinRMConnector(),
    "api": APIConnector(),
    "portal": PortalWebConnector(),
    "sql": SQLConnector(),
}


def get_connector(protocol: str) -> BaseConnector:
    key = (protocol or "").lower().strip()
    if key not in CONNECTORS:
        raise ValueError(f"不支持的协议类型: {protocol}（支持: {', '.join(CONNECTORS.keys())}）")
    return CONNECTORS[key]


__all__ = ["CONNECTORS", "get_connector", "ExecutionResult"]
