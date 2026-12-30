"""The owner's page: approve decoys, read alerts. Kept on this computer only."""
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = os.path.join(os.path.dirname(__file__), "dashboard.html")


class Dashboard(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        given = self.headers.get("X-Token", "").encode("latin-1")
        return secrets.compare_digest(given, self.server.token.encode())

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            with open(PAGE, "rb") as f:
                return self.reply(200, "text/html; charset=utf-8", f.read())
        if self.path == "/api/state" and self.allowed():
            data = json.dumps(self.server.store.snapshot()).encode()
            return self.reply(200, "application/json", data)
        self.reply(403, "text/plain", b"Not allowed\n")

    def do_POST(self):
        if not self.allowed():
            return self.reply(403, "text/plain", b"Not allowed\n")
        store = self.server.store
        parts = self.path.strip("/").split("/")
        ok = False
        if parts == ["api", "suggest"]:
            store.suggest(1)
            ok = True
        elif len(parts) == 4 and parts[:2] == ["api", "decoys"] and parts[3] in ("approve", "remove"):
            ok = store.set_status(parts[2], "live" if parts[3] == "approve" else "removed")
        elif len(parts) == 4 and parts[:2] == ["api", "alerts"] and parts[3] == "harmless":
            ok = store.mark_harmless(parts[2])
        self.reply(200 if ok else 404, "application/json", json.dumps({"ok": ok}).encode())


def make_dashboard(store, port=8081, token=None):
    server = ThreadingHTTPServer(("127.0.0.1", port), Dashboard)
    server.daemon_threads = True
    server.store = store
    server.token = token or secrets.token_urlsafe(24)
    return server
