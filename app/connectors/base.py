"""Unified connector result and interface definitions."""

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class ExecutionResult:
    success: bool
    exit_code: int
    output: str
    error: str = ""
    duration_ms: int = 0


class BaseConnector:
    protocol: str = "base"

    def execute(self, asset: Dict[str, Any], credentials: Dict[str, Any], payload: Dict[str, Any]) -> ExecutionResult:
        raise NotImplementedError

    def test_connection(self, asset: Dict[str, Any], credentials: Dict[str, Any]) -> ExecutionResult:
        raise NotImplementedError
