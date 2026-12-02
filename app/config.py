"""Application configuration and metadata for AI Ops Bastion."""

import hashlib
import base64
import os

APP_NAME = "AI Ops Bastion"
APP_VERSION = "0.9.0"
APP_TAG = f"v{APP_VERSION}"
APP_DESCRIPTION = "AI 时代的运维堡垒机 — 满足等保2.0哈希链防篡改审计、自定义RBAC、AD/飞书人员匹配、多因素认证与四眼复核审批的集中式 MCP 管控平台"

DATA_DIR = os.getenv("BASTION_DATA_DIR", os.path.join(os.getcwd(), "data"))
DB_PATH = os.getenv("BASTION_DB_PATH", os.path.join(DATA_DIR, "bastion.db"))

ADMIN_USERNAME = os.getenv("BASTION_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("BASTION_ADMIN_PASSWORD", "ChangeMe_Bastion2026!")

RAW_MASTER_KEY = os.getenv(
    "BASTION_MASTER_KEY",
    "bastion-default-dev-key-please-override-in-production",
)

JWT_EXPIRE_HOURS = int(os.getenv("BASTION_JWT_EXPIRE_HOURS", "24"))
HOST = os.getenv("BASTION_HOST", "0.0.0.0")
PORT = int(os.getenv("BASTION_PORT", "8688"))


def get_fernet_key() -> bytes:
    """Derive a valid 32-byte url-safe base64 Fernet key from RAW_MASTER_KEY."""
    digest = hashlib.sha256(RAW_MASTER_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_jwt_secret() -> str:
    """Derive JWT signing secret separated from credential encryption key."""
    return hashlib.sha256((RAW_MASTER_KEY + ":jwt-signing").encode("utf-8")).hexdigest()


def get_audit_hmac_key() -> bytes:
    """Derive dedicated HMAC-SHA256 signing key for MLPS 2.0 tamper-evident audit hash chain."""
    return hashlib.sha256((RAW_MASTER_KEY + ":mlps20-audit-chain").encode("utf-8")).digest()
