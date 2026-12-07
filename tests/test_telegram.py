"""Tests for the Telegram notifier against a local HTTP stub."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

import pytest

from imd.notify import NotifyError, TelegramNotifier


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.server.requests.append((self.path, body))
        if self.server.mode == "ok":
            payload = b'{"ok":true,"result":{"message_id":1}}'
            self.send_response(200)
        else:
            payload = b'{"ok":false,"description":"Unauthorized"}'
            self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture
def telegram_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    server.requests = []
    server.mode = "ok"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _notifier(server, token="token123", chat_id="42") -> TelegramNotifier:
    return TelegramNotifier(token, chat_id, api_base=f"http://127.0.0.1:{server.server_address[1]}")


def test_send_message_format(telegram_server):
    notifier = _notifier(telegram_server)
    notifier.send("hello world")

    assert len(telegram_server.requests) == 1
    path, body = telegram_server.requests[0]
    assert path == "/bottoken123/sendMessage"
    fields = parse_qs(body.decode("utf-8"))
    assert fields["chat_id"] == ["42"]
    assert fields["text"] == ["hello world"]
    assert fields["disable_web_page_preview"] == ["true"]
    assert "parse_mode" not in fields  # plain text: untrusted strings stay literal


def test_send_truncates_long_text(telegram_server):
    notifier = _notifier(telegram_server)
    notifier.send("x" * 5000)
    _, body = telegram_server.requests[0]
    fields = parse_qs(body.decode("utf-8"))
    assert len(fields["text"][0]) == 4096


def test_api_error_raises_notify_error_without_token(telegram_server):
    telegram_server.mode = "error"
    notifier = _notifier(telegram_server)
    with pytest.raises(NotifyError) as excinfo:
        notifier.send("hello")
    message = str(excinfo.value)
    assert "Unauthorized" in message
    assert "401" in message
    assert "token123" not in message


def test_connection_refused_raises_notify_error_without_token():
    # Port 1 is reserved; nothing listens there.
    notifier = TelegramNotifier("sekrit-token", "42", api_base="http://127.0.0.1:1", timeout=2.0)
    with pytest.raises(NotifyError) as excinfo:
        notifier.send("hello")
    assert "sekrit-token" not in str(excinfo.value)


def test_bad_json_response(telegram_server):
    class BadHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = b"not json"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), BadHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        notifier = TelegramNotifier(
            "tok", "1", api_base=f"http://127.0.0.1:{server.server_address[1]}"
        )
        with pytest.raises(NotifyError):
            notifier.send("hi")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_token_with_space_never_leaks():
    # A malformed token makes http.client raise InvalidURL whose message
    # embeds the URL; the scrub must still remove the token.
    token = "bad token 999:abc"
    notifier = TelegramNotifier(token, "42", api_base="http://127.0.0.1:1", timeout=2.0)
    with pytest.raises(NotifyError) as excinfo:
        notifier.send("hello")
    assert token not in str(excinfo.value)
