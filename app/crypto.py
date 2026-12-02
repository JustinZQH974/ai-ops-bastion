"""Encrypted credential storage helper using Fernet (AES-128-CBC + HMAC-SHA256)."""

import json
from typing import Any, Dict
from cryptography.fernet import Fernet, InvalidToken
from app.config import get_fernet_key


def encrypt_credentials(cred_dict: Dict[str, Any]) -> str:
    """Encrypt a dictionary of device/API credentials for database storage."""
    if not cred_dict:
        return ""
    f = Fernet(get_fernet_key())
    payload = json.dumps(cred_dict, ensure_ascii=False).encode("utf-8")
    return f.encrypt(payload).decode("utf-8")


def decrypt_credentials(ciphertext: str) -> Dict[str, Any]:
    """Decrypt stored credentials into memory only when executing a connector action."""
    if not ciphertext:
        return {}
    f = Fernet(get_fernet_key())
    try:
        raw = f.decrypt(ciphertext.encode("utf-8"))
        return json.loads(raw.decode("utf-8"))
    except (InvalidToken, json.JSONDecodeError):
        return {}


def mask_credential_summary(cred_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Return safe metadata indicating which credential fields are configured without exposing secrets."""
    summary: Dict[str, Any] = {}
    secret_fields = {"password", "private_key", "passphrase", "token", "api_key", "secret"}
    for k, v in cred_dict.items():
        if k in secret_fields:
            summary[f"has_{k}"] = bool(v)
        else:
            summary[k] = v
    return summary
