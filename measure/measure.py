"""Measure Decoy Guard in front of one app. Only run this against apps you own.

    python measure/measure.py juiceshop http://127.0.0.1:3000
"""
import http.client
import json
import os
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from decoyguard.proxy import make_proxy  # noqa: E402
from decoyguard.store import Store  # noqa: E402

APPS = {  # API description, and ordinary pages used for timing
    "juiceshop": ("/openapi.json", ["/", "/rest/products/search?q=apple", "/api/Products", "/robots.txt"]),
    "gitea": ("/swagger.v1.json", ["/", "/explore/repos", "/user/login", "/api/v1/version"]),
    "vampi": ("/openapi.json", ["/", "/books/v1", "/users/v1"]),
}
# Names a scanner tries whether or not anything lists them.
COMMON = ["/.env", "/.git-credentials", "/.git/config", "/backup.zip", "/config.old.json",
          "/config.json", "/admin", "/admin/backup.sql", "/admin/keys.txt", "/backup/users.sql",
          "/api/internal/users", "/api/internal/export", "/private/passwords.txt",
          "/phpmyadmin/", "/server-status", "/wp-login.php"]


def fetch(base, path, method="GET", body=None, headers=None):
    headers = dict(headers or {})
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(base + path, body, headers, method=method), timeout=30) as r:
            try:
                return r.status, r.read()
            except http.client.IncompleteRead as e:  # Juice Shop's /ftp does this by itself
                return r.status, e.partial
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def vampi_session(base):
    statuses = []

    def call(*args, **kwargs):
        status, body = fetch(base, *args, **kwargs)
        statuses.append(status)
        return body

    name = f"reader{int(time.time() * 1000)}"
    call("/")
    call("/users/v1")
    call("/users/v1/register", "POST", {"username": name, "password": "lab-pass", "email": name + "@lab.invalid"})
    token = json.loads(call("/users/v1/login", "POST", {"username": name, "password": "lab-pass"}))["auth_token"]
    auth = {"Authorization": "Bearer " + token}
    call("/me", headers=auth)
    call("/books/v1", "POST", {"book_title": "book-" + name, "secret": "notes"}, auth)
    call("/books/v1")
    call("/books/v1/book-" + name, headers=auth)
    call(f"/users/v1/{name}")
    call(f"/users/v1/{name}/email", "PUT", {"email": name + "2@lab.invalid"}, auth)
    call(f"/users/v1/{name}/password", "PUT", {"password": "lab-pass-2"}, auth)
    if any(s >= 500 for s in statuses) or statuses[3] != 200:
        raise RuntimeError(f"the normal session failed: {statuses}")
    return len(statuses)


def normal_session(name, base):
    if name == "vampi":
        return vampi_session(base)
    run = subprocess.run(["node", os.path.join(HERE, f"session-{name}.js")], capture_output=True,
                         text=True, env=dict(os.environ, BASE=base), timeout=400)
    if run.returncode:
        raise RuntimeError("the browser session failed: " + run.stderr[-600:])
    return json.loads(run.stdout.strip().splitlines()[-1])["requests"]


def scanner(base, openapi):
    """Read what the site lists, then try common names. Returns the fake keys it found."""
    found = []
    status, body = fetch(base, "/robots.txt")
    if status == 200:
        found += [line.split(":", 1)[1].strip() for line in body.decode("utf-8", "replace").splitlines()
                  if line.lower().startswith("disallow:")]
    status, body = fetch(base, openapi)
    if status == 200:
        try:
            doc = json.loads(body)
            found += [doc.get("basePath", "").rstrip("/") + p for p in doc.get("paths", {}) if "{" not in p]
        except ValueError:
            pass
    keys = []
    for path in dict.fromkeys(found + COMMON):
        if path.startswith("/") and "*" not in path and "createdb" not in path:
            text = fetch(base, path.replace(" ", "%20"))[1].decode("latin-1")
            keys += [word.strip("'\",;){}") for word in text.replace("=", " ").replace('"', " ").split()
                     if word.strip("'\",;){}").startswith("sk_live_")]
    return keys


def timing(app_port, proxy_port, paths, rounds=100):
    def once(port, path):
        start = time.perf_counter()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request("GET", path)
        conn.getresponse().read()
        conn.close()
        return (time.perf_counter() - start) * 1000

    direct, through = [], []
    for i in range(rounds):
        for path in paths:
            pair = [(direct, app_port), (through, proxy_port)]
            for times, port in (pair if i % 2 else pair[::-1]):  # alternate who goes first
                times.append(once(port, path))
    return round(statistics.median(direct), 1), round(statistics.median(through), 1)


def main(name, app):
    openapi, pages = APPS[name]
    if name == "vampi":
        fetch(app, "/createdb")
    store = Store()
    proxy = make_proxy(app, store, port=0, openapi=openapi)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{proxy.server_port}"

    normal_session(name, base)  # first visit: the proxy learns which paths are real
    store.suggest(1)
    for decoy in store.decoys[:6]:
        store.set_status(decoy["id"], "live")
    before = len(store.alerts)
    requests = normal_session(name, base)
    false_alarms = len(store.alerts) - before
    false_details = [(a["kind"], a["path"]) for a in store.alerts[before:]]

    before = len(store.alerts)
    keys = scanner(base, openapi)
    alerts = store.alerts[before:]
    reached = {a["decoy"] for a in alerts}
    faked = {a["decoy"] for a in alerts if a["kind"] == "decoy opened"}
    before = len(store.alerts)
    if keys:
        fetch(base, pages[0], headers={"Authorization": "Bearer " + keys[0]})
    reused = any(a["kind"] == "fake key used" for a in store.alerts[before:])

    app_port = int(app.rsplit(":", 1)[1])
    direct, through = timing(app_port, proxy.server_port, pages)
    result = {
        "app": name, "date": time.strftime("%Y-%m-%d"),
        "normal_session_requests": requests, "false_alarms": false_alarms,
        "false_alarm_details": false_details,
        "live_decoys": [d["path"] for d in store.live()],
        "decoys_reached": len(reached), "answered_with_fake_file": len(faked),
        "reused_key_alerted": reused,
        "median_ms_direct": direct, "median_ms_through_proxy": through,
    }
    print(json.dumps(result))
    proxy.shutdown()


if __name__ == "__main__":
    main(*sys.argv[1:3])
