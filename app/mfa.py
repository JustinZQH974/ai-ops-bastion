"""Dynamic MFA (OTP via Feishu Bot) engine for Agent MCP invocations."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, Optional, Tuple

import httpx

from app.config import get_jwt_secret
from app.database import get_conn, utc_now_iso
from app.iam import get_provider_settings, update_provider_settings


DEFAULT_MCP_MFA_CONFIG: Dict[str, Any] = {
    "trigger_scope": "all_tools",       # all_tools | l2_l3_only
    "verified_ttl_minutes": 30,         # 0 = single-use per action; >0 = session window in minutes
    "otp_expire_seconds": 300,          # 5 minutes OTP validity
    "bot_mode": "webhook",              # webhook | app_bot
    "feishu_base_url": "https://open.feishu.cn",
    "app_id": "",
    "receive_id_type": "email",         # email | open_id | user_id | chat_id
    "default_recipient": "",
}


def ensure_default_mfa_provider() -> None:
    """Seed mcp_mfa settings with enabled=0 (OFF by default as required)."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_providers (provider, enabled, config_json, encrypted_secret, updated_at)
            VALUES ('mcp_mfa', 0, ?, '', ?)
            """,
            (json.dumps(DEFAULT_MCP_MFA_CONFIG, ensure_ascii=False), now),
        )
        conn.commit()
    finally:
        conn.close()


def get_mfa_settings(decrypt_secret: bool = False) -> Dict[str, Any]:
    s = get_provider_settings("mcp_mfa", decrypt_secret=decrypt_secret)
    s["config"] = {**DEFAULT_MCP_MFA_CONFIG, **(s.get("config") or {})}
    return s


def save_mfa_settings(enabled: bool, config: Dict[str, Any], secrets_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return update_provider_settings("mcp_mfa", enabled, config, secrets_dict)


def _hash_otp(challenge_id: str, otp_code: str) -> str:
    msg = f"{challenge_id}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(get_jwt_secret().encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _generate_6digit_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000:06d}"


def _feishu_webhook_sign(timestamp: str, sign_secret: str) -> str:
    """Standard Feishu custom bot HMAC-SHA256 signature calculation."""
    string_to_sign = f"{timestamp}\n{sign_secret}"
    hmac_code = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(hmac_code).decode("utf-8")


def _build_feishu_mfa_card(
    *,
    otp_code: str,
    challenge_id: str,
    agent_name: str,
    tool_name: str,
    action_summary: str,
    expire_seconds: int,
) -> Dict[str, Any]:
    expire_min = max(1, round(expire_seconds / 60))
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "🛡️ AI Ops Bastion — 智能体 MCP 动态二次认证"},
        },
        "elements": [
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": (
                        f"**请求智能体**：`{agent_name}`\n"
                        f"**待调用工具**：`{tool_name}`\n"
                        f"**操作摘要**：`{action_summary[:180]}`\n"
                        f"**挑战单号**：`{challenge_id}`"
                    ),
                },
            },
            {"tag": "hr"},
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": (
                        f"您的本次 MCP 授权动态验证码为：\n"
                        f"**`{otp_code}`**\n"
                        f"*(有效期 {expire_min} 分钟，若非您本人发起的智能体操作请勿提供该验证码)*"
                    ),
                },
            },
        ],
    }


def send_feishu_mfa_notification(
    *,
    otp_code: str,
    challenge_id: str,
    agent_name: str,
    tool_name: str,
    action_summary: str,
    recipient_override: str = "",
    cfg_override: Optional[Dict[str, Any]] = None,
    sec_override: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """Push 6-digit OTP card to user via Feishu Webhook Bot or Feishu Enterprise App Bot."""
    stored = get_mfa_settings(decrypt_secret=True)
    cfg = {**stored["config"], **(cfg_override or {})}
    sec = {**(stored.get("secrets") or {}), **(sec_override or {})}

    expire_seconds = int(cfg.get("otp_expire_seconds") or 300)
    bot_mode = (cfg.get("bot_mode") or "webhook").lower()
    card = _build_feishu_mfa_card(
        otp_code=otp_code,
        challenge_id=challenge_id,
        agent_name=agent_name,
        tool_name=tool_name,
        action_summary=action_summary,
        expire_seconds=expire_seconds,
    )

    try:
        with httpx.Client(timeout=12) as client:
            if bot_mode == "webhook":
                webhook_url = (sec.get("webhook_url") or "").strip()
                if not webhook_url:
                    return False, "未配置飞书机器人 Webhook 地址，请联系管理员在认证中心完善飞书机器人配置"

                body: Dict[str, Any] = {"msg_type": "interactive", "card": card}
                sign_secret = (sec.get("webhook_sign_secret") or "").strip()
                if sign_secret:
                    ts = str(int(time.time()))
                    body["timestamp"] = ts
                    body["sign"] = _feishu_webhook_sign(ts, sign_secret)

                resp = client.post(webhook_url, json=body).json()
                if resp.get("code", 0) != 0 and resp.get("StatusCode", 0) != 0:
                    return False, f"飞书 Webhook 机器人返回错误: {resp.get('msg') or resp}"
                return True, "已通过飞书群机器人推送动态验证码"

            # Mode 2: Feishu Enterprise App Bot direct message (IM v1)
            feishu_base = (cfg.get("feishu_base_url") or "https://open.feishu.cn").rstrip("/")
            app_id = (cfg.get("app_id") or "").strip()
            app_secret = (sec.get("app_secret") or "").strip()
            # Fallback to Feishu SSO app credentials if admin left MFA app_id blank
            if not app_id or not app_secret:
                sso_fs = get_provider_settings("feishu", decrypt_secret=True)
                app_id = app_id or (sso_fs["config"].get("app_id") or "").strip()
                app_secret = app_secret or (sso_fs.get("secrets", {}).get("app_secret") or "").strip()

            if not app_id or not app_secret:
                return False, "飞书应用机器人缺少 App ID 或 App Secret 配置"

            receive_id = (recipient_override or cfg.get("default_recipient") or "").strip()
            receive_id_type = (cfg.get("receive_id_type") or "email").strip()
            if not receive_id:
                return False, "未配置飞书动态验证码接收人（邮箱或 open_id）"

            tok_resp = client.post(
                f"{feishu_base}/open-apis/auth/v3/app_access_token/internal",
                json={"app_id": app_id, "app_secret": app_secret},
            ).json()
            if tok_resp.get("code") != 0:
                return False, f"获取飞书机器人 tenant_access_token 失败: {tok_resp.get('msg')}"
            tenant_token = tok_resp.get("tenant_access_token") or tok_resp.get("app_access_token")

            msg_resp = client.post(
                f"{feishu_base}/open-apis/im/v1/messages",
                params={"receive_id_type": receive_id_type},
                headers={"Authorization": f"Bearer {tenant_token}"},
                json={
                    "receive_id": receive_id,
                    "msg_type": "interactive",
                    "content": json.dumps(card, ensure_ascii=False),
                },
            ).json()
            if msg_resp.get("code") != 0:
                return False, f"飞书机器人私聊推送失败: {msg_resp.get('msg')}"
            return True, f"已通过飞书应用机器人向 [{receive_id}] 发送动态验证码"
    except Exception as exc:
        return False, f"飞书机器人通信异常: {exc}"


def is_mfa_required_for_call(agent: Dict[str, Any], estimated_risk_level: str = "L1") -> Tuple[bool, Dict[str, Any]]:
    """Determine if MFA check applies to this agent and tool call."""
    settings = get_mfa_settings(decrypt_secret=False)
    policy = (agent.get("mfa_policy") or "inherit").lower()

    if policy == "disabled":
        return False, settings
    if policy == "inherit" and not settings["enabled"]:
        return False, settings

    scope = (settings["config"].get("trigger_scope") or "all_tools").lower()
    if scope == "l2_l3_only" and estimated_risk_level == "L1":
        return False, settings
    return True, settings


def check_or_issue_mfa_challenge(
    *,
    agent: Dict[str, Any],
    session_id: str,
    client_ip: str,
    tool_name: str,
    action_summary: str,
    estimated_risk_level: str = "L1",
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Return (True, None) if MFA is not required or session is already MFA-verified.
    Return (False, challenge_info) if blocked pending user OTP verification.
    """
    needed, settings = is_mfa_required_for_call(agent, estimated_risk_level=estimated_risk_level)
    if not needed:
        return True, None

    now_ep = int(time.time())
    cfg = settings["config"]
    ttl_min = int(cfg.get("verified_ttl_minutes") if cfg.get("verified_ttl_minutes") is not None else 30)
    otp_exp_sec = max(60, int(cfg.get("otp_expire_seconds") or 300))

    conn = get_conn()
    try:
        if ttl_min > 0:
            # Check active session-level or IP-bound verified grant
            grant = conn.execute(
                """
                SELECT challenge_id, verified_until_epoch FROM mfa_challenges
                WHERE agent_id = ? AND status = 'verified' AND verified_until_epoch > ?
                  AND (session_id = ? OR (client_ip != '' AND client_ip = ?))
                ORDER BY verified_until_epoch DESC LIMIT 1
                """,
                (agent["id"], now_ep, session_id, client_ip),
            ).fetchone()
            if grant:
                return True, None
        else:
            # Single-use mode (ttl_min == 0): consume one unconsumed verified grant atomically
            grant = conn.execute(
                """
                SELECT challenge_id FROM mfa_challenges
                WHERE agent_id = ? AND status = 'verified' AND single_use_consumed = 0
                  AND verified_until_epoch > ?
                  AND (session_id = ? OR (client_ip != '' AND client_ip = ?))
                ORDER BY verified_at DESC LIMIT 1
                """,
                (agent["id"], now_ep, session_id, client_ip),
            ).fetchone()
            if grant:
                conn.execute(
                    "UPDATE mfa_challenges SET single_use_consumed = 1 WHERE challenge_id = ?",
                    (grant["challenge_id"],),
                )
                conn.commit()
                return True, None

        # Anti-flood: reuse pending challenge issued within the last 60 seconds for the same session
        recent_pending = conn.execute(
            """
            SELECT challenge_id, expires_epoch, created_at FROM mfa_challenges
            WHERE agent_id = ? AND session_id = ? AND status = 'pending' AND expires_epoch > ?
            ORDER BY expires_epoch DESC LIMIT 1
            """,
            (agent["id"], session_id, now_ep + otp_exp_sec - 60),
        ).fetchone()
        if recent_pending:
            cid = recent_pending["challenge_id"]
            rem_sec = max(1, int(recent_pending["expires_epoch"]) - now_ep)
            return False, {
                "status": "MFA_REQUIRED",
                "challenge_id": cid,
                "expires_in_seconds": rem_sec,
                "delivery": "已发送（60秒防重发保护期内，请直接使用飞书最新收到的6位验证码）",
                "message": (
                    f"【需要飞书 MFA 二次认证】当前操作已被安全挂起（挑战单号: {cid}）。"
                    f"系统已通过飞书机器人向负责人推送 6 位动态验证码（剩余有效期 {rem_sec} 秒）。"
                    "请立即向对话用户索取该 6 位验证码，并调用 bastion_verify_mfa 工具完成认证后再重试本次调用。"
                ),
            }

        # Issue new 6-digit OTP challenge
        cid = f"mfa_{secrets.token_hex(6)}"
        otp_code = _generate_6digit_otp()
        otp_h = _hash_otp(cid, otp_code)
        exp_ep = now_ep + otp_exp_sec

        conn.execute(
            """
            INSERT INTO mfa_challenges (
                challenge_id, session_id, agent_id, agent_name, client_ip,
                tool_name, action_summary, otp_hash, attempts, max_attempts,
                status, expires_epoch, verified_until_epoch, single_use_consumed, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 5, 'pending', ?, 0, 0, ?)
            """,
            (
                cid,
                session_id,
                agent["id"],
                agent["name"],
                client_ip,
                tool_name,
                action_summary[:300],
                otp_h,
                exp_ep,
                utc_now_iso(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    sent_ok, delivery_msg = send_feishu_mfa_notification(
        otp_code=otp_code,
        challenge_id=cid,
        agent_name=agent["name"],
        tool_name=tool_name,
        action_summary=action_summary,
        recipient_override=agent.get("mfa_recipient") or "",
    )

    if not sent_ok:
        return False, {
            "status": "MFA_DELIVERY_FAILED",
            "challenge_id": cid,
            "error": delivery_msg,
            "message": f"【MFA 动态验证码发送失败】堡垒机已启用飞书二次认证，但飞书机器人推送失败：{delivery_msg}。请联系运维管理员检查飞书机器人配置。",
        }

    return False, {
        "status": "MFA_REQUIRED",
        "challenge_id": cid,
        "expires_in_seconds": otp_exp_sec,
        "delivery": delivery_msg,
        "message": (
            f"【需要飞书 MFA 二次认证】系统已通过飞书机器人向您推送 6 位动态验证码（挑战单号: {cid}，有效期 {otp_exp_sec} 秒）。"
            "请向用户询问飞书收到的 6 位数字验证码，然后调用 bastion_verify_mfa(challenge_id, otp_code) 完成授权验证，验证通过后即可正常执行原操作。"
        ),
    }


def verify_mfa_challenge_code(
    *,
    agent: Dict[str, Any],
    session_id: str,
    client_ip: str,
    otp_code: str,
    challenge_id: str = "",
) -> Tuple[bool, Dict[str, Any]]:
    """Verify user-supplied 6-digit OTP code and unlock MCP access window."""
    clean_code = (otp_code or "").strip()
    if not clean_code:
        return False, {"status": "INVALID_INPUT", "message": "动态验证码不能为空"}

    now_ep = int(time.time())
    settings = get_mfa_settings(decrypt_secret=False)
    ttl_min = int(
        settings["config"].get("verified_ttl_minutes")
        if settings["config"].get("verified_ttl_minutes") is not None
        else 30
    )

    conn = get_conn()
    try:
        if challenge_id:
            row = conn.execute(
                "SELECT * FROM mfa_challenges WHERE challenge_id = ? AND agent_id = ?",
                (challenge_id.strip(), agent["id"]),
            ).fetchone()
        else:
            # Allow agent to omit challenge_id and automatically match latest pending challenge
            row = conn.execute(
                """
                SELECT * FROM mfa_challenges
                WHERE agent_id = ? AND status = 'pending'
                ORDER BY expires_epoch DESC LIMIT 1
                """,
                (agent["id"],),
            ).fetchone()

        if not row:
            return False, {"status": "NOT_FOUND", "message": "未找到待验证的 MFA 挑战单，请重新触发操作以获取新验证码"}

        cid = row["challenge_id"]
        if row["status"] == "verified":
            return True, {"status": "ALREADY_VERIFIED", "challenge_id": cid, "message": "该挑战单已完成验证，可直接继续执行操作"}
        if row["status"] == "locked" or int(row["attempts"]) >= int(row["max_attempts"]):
            conn.execute("UPDATE mfa_challenges SET status = 'locked' WHERE challenge_id = ?", (cid,))
            conn.commit()
            return False, {"status": "LOCKED", "challenge_id": cid, "message": "验证码连续输错次数过多，该挑战单已锁定失效，请重新发起操作获取新验证码"}
        if now_ep > int(row["expires_epoch"]):
            conn.execute("UPDATE mfa_challenges SET status = 'expired' WHERE challenge_id = ?", (cid,))
            conn.commit()
            return False, {"status": "EXPIRED", "challenge_id": cid, "message": "动态验证码已超时过期，请重新发起操作获取新验证码"}

        expected_hash = _hash_otp(cid, clean_code)
        if not hmac.compare_digest(expected_hash, row["otp_hash"]):
            new_attempts = int(row["attempts"]) + 1
            new_status = "locked" if new_attempts >= int(row["max_attempts"]) else "pending"
            conn.execute(
                "UPDATE mfa_challenges SET attempts = ?, status = ? WHERE challenge_id = ?",
                (new_attempts, new_status, cid),
            )
            conn.commit()
            rem = max(0, int(row["max_attempts"]) - new_attempts)
            return False, {
                "status": "WRONG_CODE",
                "challenge_id": cid,
                "remaining_attempts": rem,
                "message": f"动态验证码不正确（剩余可重试次数: {rem} 次）",
            }

        # OTP Matched! Unlock access window
        grant_seconds = (ttl_min * 60) if ttl_min > 0 else 300  # 5 min window to execute the single next call if ttl_min==0
        verified_until = now_ep + grant_seconds
        now_iso = utc_now_iso()
        conn.execute(
            """
            UPDATE mfa_challenges SET
                status = 'verified',
                session_id = ?,
                client_ip = ?,
                verified_until_epoch = ?,
                verified_at = ?
            WHERE challenge_id = ?
            """,
            (session_id or row["session_id"], client_ip or row["client_ip"], verified_until, now_iso, cid),
        )
        conn.commit()

        mode_desc = f"{ttl_min} 分钟内当前会话免重复验证" if ttl_min > 0 else "单次执行有效（下一次敏感调用需重新验证）"
        return True, {
            "status": "MFA_VERIFIED",
            "challenge_id": cid,
            "verified_ttl_minutes": ttl_min,
            "message": f"飞书动态验证码二次认证通过！（授权策略：{mode_desc}）。现在您可以立即重新调用刚才被挂起的 MCP 工具完成任务。",
        }
    finally:
        conn.close()


def revoke_all_active_mfa_grants() -> int:
    """Allow admin to immediately clear all active MFA verified sessions."""
    now_ep = int(time.time())
    conn = get_conn()
    try:
        cur = conn.execute(
            "UPDATE mfa_challenges SET status = 'expired', verified_until_epoch = 0 WHERE status IN ('verified', 'pending') AND (verified_until_epoch > ? OR expires_epoch > ?)",
            (now_ep, now_ep),
        )
        conn.commit()
        return int(cur.rowcount)
    finally:
        conn.close()
