"""The proxy. Only a request for a live decoy address gets a second look."""
import base64
import binascii
import difflib
import http.client
import json
import logging
import posixpath
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from . import decoys

log = logging.getLogger("decoyguard")

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "expect"}
MAX_BODY = 20 * 1024 * 1024
MAX_COMPARE = 200_000


class BadRequest(Exception):
    pass


def clean_path(target):
    """The address as the app is likely to read it: decoded, no query, no // or /./"""
    path = unquote(target.split("?", 1)[0])
    return "/" + posixpath.normpath(path).lstrip("/")


def neighbour(path):
    """A made-up address next to this one, with the same ending."""
    folder, name = posixpath.split(path)
    ending = posixpath.splitext(name)[1]
    return posixpath.join(folder, secrets.token_hex(6) + ending)


def looks_same(first, first_path, second, second_path):
    """Does the app answer these two addresses the same way (so nothing real is there)?"""
    status_a, headers_a, body_a = first
    status_b, headers_b, body_b = second
    if status_a != status_b:
        return False
    if status_a in (404, 410):
        return True

    def strip(text, path):
        for part in (path, posixpath.basename(path)):
            if part:
                text = text.replace(part, "")
        return text

    if 300 <= status_a < 400:
        return (strip(headers_a.get("Location", ""), first_path)
                == strip(headers_b.get("Location", ""), second_path))
    if headers_a.get_content_type() != headers_b.get_content_type():
        return False
    a = strip(body_a.decode("latin-1"), first_path)
    b = strip(body_b.decode("latin-1"), second_path)
    if a == b:
        return True
    return difflib.SequenceMatcher(None, a[:5000], b[:5000], autojunk=False).ratio() >= 0.9


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *args):
        pass

    # ---- talking to the app ----

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        encodings = self.headers.get_all("Transfer-Encoding", [])
        # Refuse anything the app and the proxy could read differently.
        if len(lengths) > 1 or (lengths and encodings) or len(encodings) > 1:
            raise BadRequest
        if encodings:
            if encodings[0].strip().lower() != "chunked":
                raise BadRequest
            body = b""
            while True:
                size = int(self.rfile.readline(100).split(b";")[0].strip(), 16)
                if size < 0 or len(body) + size > MAX_BODY:
                    raise BadRequest
                if size == 0:
                    while self.rfile.readline(1000) not in (b"\r\n", b"\n", b""):
                        pass
                    return body
                body += self.rfile.read(size)
                self.rfile.readline(10)
        if lengths:
            if not lengths[0].strip().isdigit() or int(lengths[0]) > MAX_BODY:
                raise BadRequest
            return self.rfile.read(int(lengths[0]))
        return None

    def ask_app(self, method, target, body=None, plain=False):
        """Send a request to the app and return the open response."""
        app = self.server.app
        cls = http.client.HTTPSConnection if app.scheme == "https" else http.client.HTTPConnection
        conn = cls(app.hostname, app.port, timeout=30)
        named = {n.strip().lower() for n in self.headers.get("Connection", "").split(",")}
        skip = HOP | named | {"content-length"}
        if plain:  # we need to read or edit the answer
            skip |= {"accept-encoding", "if-none-match", "if-modified-since", "range"}
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for name, value in self.headers.items():
            if name.lower() not in skip:
                conn.putheader(name, value)
        if "Host" not in self.headers:
            conn.putheader("Host", app.netloc)
        conn.putheader("X-Forwarded-For", self.client_address[0])
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        return conn.getresponse()

    # ---- answering the visitor ----

    def send(self, status, headers, body):
        self.send_response_only(status)
        for name, value in headers:
            if name.lower() not in HOP | {"content-length"}:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def relay(self, response):
        """Pass the app's answer on as it arrives."""
        self.send_response_only(response.status, response.reason)
        for name, value in response.getheaders():
            if name.lower() not in HOP:
                self.send_header(name, value)
        no_body = (self.command == "HEAD" or response.status in (204, 304)
                   or response.status < 200)
        chunked = not no_body and response.getheader("Content-Length") is None
        if chunked:
            if self.request_version == "HTTP/1.1":
                self.send_header("Transfer-Encoding", "chunked")
            else:
                chunked = False
                self.close_connection = True
        self.end_headers()
        if no_body:
            return
        while True:
            part = response.read1(65536)
            if not part:
                break
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part) if chunked else part)
            self.wfile.flush()
        if chunked:
            self.wfile.write(b"0\r\n\r\n")

    # ---- decoys ----

    def alert(self, decoy, kind):
        self.server.store.alert(decoy, kind, self.command, clean_path(self.path),
                                self.client_address[0], self.headers.get("User-Agent", ""))
        log.warning("ALERT %s: %s %s from %s", kind, self.command, decoy["path"],
                    self.client_address[0])

    def check_reused_keys(self):
        seen = [unquote(self.path)]
        for value in self.headers.values():
            seen.append(value)
            if value[:6].lower() == "basic ":
                try:
                    seen.append(base64.b64decode(value[6:]).decode("latin-1"))
                except (binascii.Error, ValueError):
                    pass
        text = "\n".join(seen)
        for d in list(self.server.store.decoys):  # removed decoys' keys still count
            if d["key"] in text:
                self.alert(d, "fake key used")

    def try_decoy(self, decoy, path):
        """Returns True once the visitor has been answered."""
        query = self.path.partition("?")[2]
        response = self.ask_app("GET", self.path, plain=True)
        real = (response.status, response.headers, response.read(MAX_COMPARE + 1))
        if real[0] in (401, 403):
            self.alert(decoy, "refused by your app")
            return False  # a decoy never replaces a sign-in refusal
        other_path = neighbour(path)
        response = self.ask_app("GET", other_path + ("?" + query if query else ""), plain=True)
        other = (response.status, response.headers, response.read(MAX_COMPARE + 1))
        if not looks_same(real, path, other, other_path):
            return False  # something real is there
        kind, body = decoys.content(decoy["path"], decoy["key"])
        self.alert(decoy, "decoy opened")
        self.send(200, [("Content-Type", kind), ("Cache-Control", "no-store")], body)
        return True

    def listed(self, path):
        """Add decoys to robots.txt or the API description. Returns True if answered."""
        where = {"/robots.txt": "robots", self.server.openapi: "openapi"}.get(path)
        paths = [d["path"] for d in self.server.store.live() if d["listed"] == where]
        if not where or not paths or self.command != "GET":
            return False
        response = self.ask_app("GET", self.path, plain=True)
        body = response.read()
        status, headers = response.status, response.getheaders()
        if where == "robots" and status in (200, 404):
            lines = "".join(f"Disallow: {p}\n" for p in paths)
            old = body.decode("utf-8", "replace").rstrip() + "\n\n" if status == 200 else ""
            body = (old + "User-agent: *\n" + lines).encode()
            status, headers = 200, [("Content-Type", "text/plain; charset=utf-8")]
        elif where == "openapi" and status == 200:
            try:
                doc = json.loads(body)
                for p in paths:
                    doc["paths"].setdefault(p, {"get": {"responses": {"200": {"description": "OK"}}}})
                body = json.dumps(doc).encode()
            except (ValueError, KeyError, TypeError, AttributeError):
                pass  # not a description we understand: send it unchanged
        self.send(status, headers, body)
        return True

    # ---- every request ----

    def handle_any(self):
        try:
            body = self.read_body()
        except (BadRequest, ValueError):
            self.close_connection = True
            return self.send(400, [], b"Bad request\n")
        if not self.path.startswith("/") and self.path != "*":
            return self.send(400, [], b"Bad request\n")
        path = clean_path(self.path)
        decoy = None
        try:  # if the decoy logic fails, the app's own answer is sent
            self.check_reused_keys()
            decoy = self.server.store.live(path)
            if decoy and self.command in ("GET", "HEAD") and self.try_decoy(decoy, path):
                return
            if self.listed(path):
                return
        except Exception:
            log.exception("decoy logic failed")
        try:
            response = self.ask_app(self.command, self.path, body)
        except (OSError, http.client.HTTPException):
            return self.send(502, [], b"The app is not reachable\n")
        if not decoy and 200 <= response.status < 300:
            paths = self.server.store.real_paths
            if len(paths) < 10_000:
                paths.add(path)
        self.relay(response)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = handle_any


def make_proxy(app_url, store, host="127.0.0.1", port=8080, openapi="/openapi.json"):
    server = ThreadingHTTPServer((host, port), Proxy)
    server.daemon_threads = True
    server.app = urlsplit(app_url)
    if server.app.scheme not in ("http", "https") or not server.app.hostname:
        raise ValueError("app address must look like http://127.0.0.1:3000")
    server.store = store
    server.openapi = openapi
    return server
