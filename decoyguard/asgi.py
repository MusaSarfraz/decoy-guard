"""The plug-in form, inside a FastAPI (or other ASGI) app. One line:

    from decoyguard.asgi import protect
    protect(app)
"""
import logging
import threading
from email.message import Message

from . import decoys
from .core import add_listing, clean_path, looks_same, neighbour, reused
from .dashboard import make_dashboard
from .store import Store

log = logging.getLogger("decoyguard")
MAX_COMPARE = 200_000
CONDITIONAL = {b"accept-encoding", b"if-none-match", b"if-modified-since", b"range"}


async def ask(app, scope, path):
    """Run a GET inside the app and collect its answer."""
    sub = dict(scope, method="GET", path=path, raw_path=path.encode(),
               headers=[(k, v) for k, v in scope["headers"] if k.lower() not in CONDITIONAL])
    status, headers, body, done = 500, [], [], False

    async def receive():
        return {"type": "http.disconnect"} if done else {
            "type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        nonlocal status, headers, done
        if message["type"] == "http.response.start":
            status, headers = message["status"], message.get("headers", [])
        elif message["type"] == "http.response.body":
            if sum(map(len, body)) <= MAX_COMPARE:
                body.append(message.get("body", b""))
            done = not message.get("more_body", False)

    await app(sub, receive, send)
    return status, headers, b"".join(body)


def as_message(answer):
    status, headers, body = answer
    message = Message()
    for name, value in headers:
        message[name.decode("latin-1")] = value.decode("latin-1")
    return status, message, body


async def reply(send, method, status, kind, body):
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", kind.encode()), (b"content-length", str(len(body)).encode()),
        (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": b"" if method == "HEAD" else body})


class DecoyGuard:
    def __init__(self, app, store, openapi="/openapi.json"):
        self.app, self.store, self.openapi = app, store, openapi

    def alert(self, scope, decoy, kind):
        agent = dict(scope["headers"]).get(b"user-agent", b"").decode("latin-1")
        visitor = (scope.get("client") or ["unknown"])[0]
        self.store.alert(decoy, kind, scope["method"], clean_path_of(scope), visitor, agent)
        log.warning("ALERT %s: %s %s from %s", kind, scope["method"], decoy["path"], visitor)

    async def answer(self, scope, send, path, decoy):
        """True once the visitor has been answered."""
        method = scope["method"]
        if decoy and method in ("GET", "HEAD"):
            real = await ask(self.app, scope, path)
            if real[0] in (401, 403):
                self.alert(scope, decoy, "refused by your app")
                return False
            other_path = neighbour(path)
            other = await ask(self.app, scope, other_path)
            if not looks_same(as_message(real), path, as_message(other), other_path):
                return False
            kind, body = decoys.content(decoy["path"], decoy["key"])
            self.alert(scope, decoy, "decoy opened")
            await reply(send, method, 200, kind, body)
            return True
        where = {"/robots.txt": "robots", self.openapi: "openapi"}.get(path)
        paths = [d["path"] for d in self.store.live() if d["listed"] == where]
        if where and paths and method == "GET":
            status, _, body = await ask(self.app, scope, path)
            changed = add_listing(where, paths, status, body)
            if changed:
                await reply(send, method, *changed)
                return True
        return False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path, decoy, started = scope["path"], None, False

        async def tracked(message):
            nonlocal started
            started = True
            if (message["type"] == "http.response.start" and not decoy
                    and 200 <= message["status"] < 300 and len(self.store.real_paths) < 10_000):
                self.store.real_paths.add(path)
            await send(message)

        try:  # if the decoy logic fails, the app's own answer is sent
            path = clean_path_of(scope)
            target = path + "?" + scope.get("query_string", b"").decode("latin-1")
            headers = [v.decode("latin-1") for _, v in scope["headers"]]
            for d in reused(list(self.store.decoys), target, headers):
                self.alert(scope, d, "fake key used")
            decoy = self.store.live(path)
            if await self.answer(scope, tracked, path, decoy):
                return
        except Exception:
            log.exception("decoy logic failed")
            if started:
                raise
        await self.app(scope, receive, tracked)


def clean_path_of(scope):
    # scope["path"] is already decoded: protect any % in it from a second decoding.
    return clean_path(scope["path"].replace("%", "%25").replace("?", "%3F"))


def protect(app, data="decoyguard.json", dashboard_port=8081, planner=None):
    """Add Decoy Guard to a FastAPI app and start the owner's dashboard."""
    store = Store(data, planner)
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", "")
        if path and "{" not in path:
            store.real_paths.add(path)
    openapi = getattr(app, "openapi_url", None) or "/openapi.json"
    app.add_middleware(DecoyGuard, store=store, openapi=openapi)
    if dashboard_port is not None:
        try:
            board = make_dashboard(store, dashboard_port)
        except OSError as e:
            log.warning("dashboard not started: %s", e)
        else:
            threading.Thread(target=board.serve_forever, daemon=True).start()
            print(f"Decoy Guard dashboard: http://127.0.0.1:{board.server_port}/#{board.token}",
                  flush=True)
    return store
