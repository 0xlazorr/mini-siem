"""Telegram and Discord webhook alert notifier with credential-safe error handling."""

import json
import urllib.error
import urllib.request
from typing import Callable


class AlertNotifier:
    def __init__(
        self,
        discord_webhook_url: str | None = None,
        telegram_bot_token: str | None = None,
        telegram_chat_id: str | None = None,
        sender: Callable[[str, bytes], None] | None = None,
    ) -> None:
        self._discord_url = discord_webhook_url
        self._tg_token = telegram_bot_token
        self._tg_chat_id = telegram_chat_id
        self._sender = sender or self._http_post

    @staticmethod
    def _http_post(url: str, body: bytes) -> None:
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5):
                pass
        except urllib.error.URLError as exc:
            # Sanitize error so webhook secrets or bot tokens in URLs are never logged
            raise RuntimeError(f"Alert delivery failed ({type(exc.reason).__name__})") from None

    def send(self, alert: dict) -> str:
        text = f"[SIEM ALERT] rule={alert['rule']} key={alert['key']} count={alert['count']}"
        if self._discord_url:
            self._sender(self._discord_url, json.dumps({"content": text}).encode("utf-8"))
        if self._tg_token and self._tg_chat_id:
            tg_url = f"https://api.telegram.org/bot{self._tg_token}/sendMessage"
            self._sender(tg_url, json.dumps({"chat_id": self._tg_chat_id, "text": text}).encode("utf-8"))
        return text
