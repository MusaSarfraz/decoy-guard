import base64
import http.client
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from decoyguard.dashboard import make_dashboard  # noqa: E402
from decoyguard.proxy import make_proxy  # noqa: E402
from decoyguard.store import Store  # noqa: E402


class FakeApp(BaseHTTPRequestHandler):
    catch_all = False

    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/short":
            self.send_response(200)
            self.send_header("Content-Length", "20")
            self.end_headers()
            self.wfile.write(b"only this")
            self.close_connection = True
            return
        if path == "/openapi.json":
            return self.answer(200, b'{"paths": {"/api/items": {}}}', "application/json")
        if path == "/private/passwords.txt":
            return self.answer(401, b"sign in first")
        if path == "/config.old.json" and self.server.real_config:
            return self.answer(200, b'{"real": true}', "application/json")
        if path == "/" or self.server.catch_all:
            return self.answer(200, f"<p>home page for {path}</p>".encode(), "text/html")
        self.answer(404, b"nothing here")

    def do_POST(self):
        self.answer(200, self.rfile.read(int(self.headers["Content-Length"])))


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def site():
    app = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
    app.catch_all = app.real_config = False
    start(app)
    store = Store()
    store.suggest(20)
    for d in store.decoys:
        store.set_status(d["id"], "live")
    proxy = start(make_proxy(f"http://127.0.0.1:{app.server_port}", store, port=0))
    yield app, proxy, store
    proxy.shutdown()
    app.shutdown()


def get(server, path, method="GET", headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    return r.status, r.read()


def key_of(store, path):
    return next(d["key"] for d in store.decoys if d["path"] == path)


def test_normal_requests_pass_through(site):
    _, proxy, store = site
    assert get(proxy, "/") == (200, b"<p>home page for /</p>")
    assert get(proxy, "/missing") == (404, b"nothing here")
    assert get(proxy, "/echo", "POST", body=b"hello") == (200, b"hello")
    assert store.alerts == []


def test_an_answer_cut_short_by_the_app_does_not_leave_the_visitor_waiting(site):
    _, proxy, _ = site
    with pytest.raises(http.client.IncompleteRead):
        get(proxy, "/short")


def test_decoy_answers_and_alerts(site):
    _, proxy, store = site
    status, body = get(proxy, "/admin/backup.sql")
    assert status == 200 and key_of(store, "/admin/backup.sql").encode() in body
    assert store.alerts[0]["kind"] == "decoy opened"


@pytest.mark.parametrize("path", ["//admin/backup.sql", "/admin/%62ackup.sql", "/x/../.env"])
def test_other_spellings_are_caught(site, path):
    _, proxy, store = site
    assert get(proxy, path)[0] == 200
    assert len(store.alerts) == 1


def test_app_that_says_ok_to_everything(site):
    app, proxy, store = site
    app.catch_all = True
    assert b"API_KEY=" in get(proxy, "/.env")[1]
    assert len(store.alerts) == 1


def test_real_page_is_never_replaced(site):
    app, proxy, store = site
    app.real_config = True
    assert get(proxy, "/config.old.json") == (200, b'{"real": true}')
    assert store.alerts == []


def test_sign_in_refusal_is_left_as_is(site):
    _, proxy, store = site
    assert get(proxy, "/private/passwords.txt") == (401, b"sign in first")
    assert store.alerts[0]["kind"] == "refused by your app"


def test_reused_fake_key(site):
    _, proxy, store = site
    key = key_of(store, "/.env")
    basic = base64.b64encode(f"admin:{key}".encode()).decode()
    get(proxy, "/", headers={"Authorization": f"Bearer {key}"})
    get(proxy, "/", headers={"Authorization": f"Basic {basic}"})
    get(proxy, f"/?key={key}")
    assert [a["kind"] for a in store.alerts] == ["fake key used"] * 3
    assert key not in json.dumps(store.alerts)


def test_false_alarm_removes_the_decoy_and_suggests_another(site):
    _, proxy, store = site
    get(proxy, "/.env")
    decoy_id = store.alerts[0]["decoy_id"]
    store.decoys = [d for d in store.decoys if d["id"] == decoy_id]  # leave unused rules free
    assert store.mark_harmless(store.alerts[0]["id"])
    assert store.decoys[0]["status"] == "removed"
    assert store.decoys[1]["status"] == "suggested"
    assert get(proxy, "/.env")[0] == 404


def test_nothing_is_live_until_approved():
    assert Store().live() == []


def test_listed_in_robots_and_api_description(site):
    _, proxy, _ = site
    assert b"Disallow: /admin/backup.sql" in get(proxy, "/robots.txt")[1]
    paths = json.loads(get(proxy, "/openapi.json")[1])["paths"]
    assert "/api/items" in paths and "/api/internal/users" in paths
    assert "/.env" not in paths


def test_decoy_failure_sends_the_apps_answer(site, monkeypatch):
    _, proxy, _ = site
    monkeypatch.setattr("decoyguard.proxy.neighbour", lambda path: 1 / 0)
    assert get(proxy, "/.env") == (404, b"nothing here")


def test_two_ways_of_giving_length_are_refused(site):
    _, proxy, _ = site
    headers = {"Content-Length": "5", "Transfer-Encoding": "chunked"}
    assert get(proxy, "/echo", "POST", headers, b"hello")[0] == 400


def test_saved_decisions_survive_a_restart(tmp_path):
    path = str(tmp_path / "data.json")
    first = Store(path)
    first.set_status(first.decoys[0]["id"], "live")
    assert Store(path).live()[0]["path"] == first.decoys[0]["path"]


def test_dashboard_needs_the_token():
    store = Store()
    board = start(make_dashboard(store, port=0, token="secret"))
    approve = f"/api/decoys/{store.decoys[0]['id']}/approve"
    assert get(board, "/api/state")[0] == 403
    assert get(board, approve, "POST")[0] == 403
    assert store.live() == []
    assert get(board, approve, "POST", {"X-Token": "secret"})[0] == 200
    assert len(store.live()) == 1
    board.shutdown()
