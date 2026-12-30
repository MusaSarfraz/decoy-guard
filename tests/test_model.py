import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from decoyguard import model  # noqa: E402
from decoyguard.store import Store  # noqa: E402

OFFERED = [
    {"path": "/api/payroll", "listed": "openapi", "why": "real route, must be refused"},
    {"path": "/api/employees/7", "listed": "openapi", "why": "same shape as a real route"},
    {"path": "/../etc/passwd", "listed": "unlisted", "why": "bad"},
    {"path": "/a b\nDisallow: /", "listed": "robots", "why": "bad"},
    {"path": "/admin/payroll.sql", "listed": "nowhere", "why": "bad"},
    {"path": "/admin/salaries.sql", "listed": "robots", "why": "Looks like salary data."},
]


def test_only_safe_suggestions_are_kept():
    kept = model.check(OFFERED, set(), {"/api/payroll", "/api/employees/1"}, 5)
    assert [k["path"] for k in kept] == ["/admin/salaries.sql"]


def test_ids_are_not_sent_to_the_model():
    text = model.question(set(), {"/users/12345/orders", "/u/a@b.com"}, set(), 1)
    assert "12345" not in text and "a@b.com" not in text


class FakeModel(BaseHTTPRequestHandler):
    """Answers like Claude's Messages API and like a local model server."""
    seen = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeModel.seen.append(request)
        text = json.dumps({"decoys": OFFERED})
        if self.path.startswith("/v1/messages"):
            reply = {"id": "msg_1", "type": "message", "role": "assistant",
                     "model": request["model"], "stop_reason": "end_turn",
                     "content": [{"type": "text", "text": text}],
                     "usage": {"input_tokens": 1, "output_tokens": 1}}
        else:
            reply = {"choices": [{"message": {"content": f"Sure!\n```json\n{text}\n```"}}]}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def server():
    s = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    FakeModel.seen.clear()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def test_local_model(server):
    store = Store(planner=model.planner("local", "tiny", server + "/v1"))
    store.suggest(2)
    added = [d for d in store.decoys if d["planner"] == "model"]
    assert added and all(d["status"] == "suggested" for d in added)


def test_claude_request(server, monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", server)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-only")
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    store = Store(planner=model.planner("claude"))
    store.suggest(1)
    assert store.note == ""
    assert store.decoys[-1]["planner"] == "model"
    sent = FakeModel.seen[0]
    assert sent["model"] == "claude-opus-5-6" and sent["fallbacks"] == "default"
    assert sent["output_config"]["format"]["type"] == "json_schema"


def test_rules_are_used_when_the_model_fails():
    store = Store(planner=model.planner("local", "tiny", "http://127.0.0.1:1/v1"))
    before = len(store.decoys)
    store.suggest(1)
    assert len(store.decoys) == before + 1
    assert store.decoys[-1]["planner"] == "rules"
    assert "could not be asked" in store.note
