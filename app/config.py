"""Application configuration and metadata for AI Ops Bastion."""

import hashlib
import base64
import os

APP_NAME = "AI Ops Bastion"
APP_VERSION = "1.0.0"
APP_TAG = f"v{APP_VERSION}"
APP_DESCRIPTION = "AI 时代的运维堡垒机 v1.0 — 集多协议 MCP 网关、双向提示词注入防火墙、LLM 全上下文代理、JIT 限时授权、蜜罐诱捕与等保 2.0 哈希链四眼复核于一体的企业级安全平台"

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
