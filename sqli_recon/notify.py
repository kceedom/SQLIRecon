"""Optional finding notifications (Discord webhook / Telegram bot).

Built in so no external `notify` binary is required (sqltimer shells out to
ProjectDiscovery's notify). Credentials can also come from env:
DISCORD_WEBHOOK_URL, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID.
"""
from __future__ import annotations

import os


def _post_json(url: str, payload: dict, timeout: float = 10.0) -> bool:
    try:
        import httpx
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=payload)
            return resp.status_code < 400
    except Exception:
        return False


def send_discord(webhook_url: str, text: str) -> bool:
    return _post_json(webhook_url, {"content": text[:1900]})


def send_telegram(token: str, chat_id: str, text: str) -> bool:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    return _post_json(url, {
        "chat_id": chat_id,
        "text": text[:4000],
        "disable_web_page_preview": True,
    })


class Notifier:
    def __init__(self, discord_url: str | None = None,
                 telegram_token: str | None = None,
                 telegram_chat: str | None = None):
        self.discord_url = discord_url or os.environ.get("DISCORD_WEBHOOK_URL")
        self.telegram_token = telegram_token or os.environ.get("TELEGRAM_BOT_TOKEN")
        self.telegram_chat = telegram_chat or os.environ.get("TELEGRAM_CHAT_ID")

    @property
    def configured(self) -> bool:
        return bool(self.discord_url or (self.telegram_token and self.telegram_chat))

    def send(self, text: str) -> None:
        if self.discord_url:
            send_discord(self.discord_url, text)
        if self.telegram_token and self.telegram_chat:
            send_telegram(self.telegram_token, self.telegram_chat, text)
