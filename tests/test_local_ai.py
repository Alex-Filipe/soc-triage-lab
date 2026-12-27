"""Testes do acesso à IA local, com um servidor falso no lugar do Ollama."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import local_ai
import pytest


@pytest.fixture
def server(monkeypatch):
    received = []

    class Handler(BaseHTTPRequestHandler):
        reply: tuple[int, bytes] = (200, b'{"message": {"content": " oi "}}')

        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            status, body = self.reply
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as httpd:
        monkeypatch.setattr(local_ai, "URL", f"http://127.0.0.1:{httpd.server_port}/api/chat")
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        yield Handler, received
        httpd.shutdown()
        thread.join()


def test_only_talks_to_this_computer():
    assert local_ai.URL.startswith("http://127.0.0.1:")


def test_reply_and_request(server, monkeypatch):
    # Um proxy configurado no sistema não pode receber o pedido.
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.delenv("no_proxy", raising=False)
    assert local_ai.chat("sistema", "pergunta", model="m", schema={"type": "object"}) == "oi"
    sent = server[1][0]
    assert [m["content"] for m in sent["messages"]] == ["sistema", "pergunta"]
    assert (sent["model"], sent["format"], sent["stream"]) == ("m", {"type": "object"}, False)


@pytest.mark.parametrize("reply", [
    (404, b"{}"), (200, b"nao e json"), (200, b"[]"), (200, b'{"message": {"content": ""}}'),
])
def test_bad_replies_become_one_error(server, reply):
    server[0].reply = reply
    with pytest.raises(local_ai.LocalAIError):
        local_ai.chat("s", "p")
