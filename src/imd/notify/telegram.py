"""Telegram Bot API notifier using only the stdlib (urllib)."""

import http.client
import json
import logging
import urllib.error
import urllib.parse
import urllib.request

from .base import NotifyError

log = logging.getLogger(__name__)

_MAX_TEXT_LEN = 4096  # Telegram sendMessage limit


class TelegramNotifier:
    """Sends alerts through the Telegram Bot API ``sendMessage`` endpoint.

    Plain text on purpose: no ``parse_mode``, because hostnames and vendor
    strings are untrusted input and must not be interpreted as markup.
    """

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        *,
        timeout: float = 10.0,
        api_base: str = "https://api.telegram.org",
    ):
        self._token = bot_token
        self._chat_id = chat_id
        self._timeout = timeout
        self._api_base = api_base.rstrip("/")

    def send(self, text: str) -> None:
        # The bot token lives in the URL path; never log the URL or include
        # it in exception messages.
        url = f"{self._api_base}/bot{self._token}/sendMessage"
        body = urllib.parse.urlencode(
            {
                "chat_id": self._chat_id,
                "text": text[:_MAX_TEXT_LEN],
                "disable_web_page_preview": "true",
            }
        ).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as resp:
                status = resp.status
                payload_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            raise NotifyError(
                self._scrub(f"Telegram API error {exc.code}: {self._describe(exc)}")
            ) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ) as exc:
            # IncompleteRead/InvalidURL are not OSError; all become NotifyError.
            raise NotifyError(self._scrub(f"Telegram request failed: {exc}")) from exc

        try:
            payload = json.loads(payload_bytes)
        except (UnicodeDecodeError, ValueError) as exc:
            raise NotifyError("Telegram returned an unreadable response") from exc
        if status != 200 or not payload.get("ok"):
            description = payload.get("description") or "request failed"
            raise NotifyError(self._scrub(f"Telegram API error {status}: {description}"))

    def _scrub(self, message: str) -> str:
        """Belt and braces: the token must never appear in an error message."""
        if self._token:
            return message.replace(self._token, "***")
        return message

    @staticmethod
    def _describe(exc: urllib.error.HTTPError) -> str:
        try:
            payload = json.loads(exc.read())
            description = payload.get("description")
            if isinstance(description, str) and description:
                return description
        except Exception:
            pass
        return f"HTTP {exc.code}"
