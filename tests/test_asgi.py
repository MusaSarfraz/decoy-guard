import os
import sys

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from decoyguard.asgi import protect  # noqa: E402


@pytest.fixture
def site():
    app = fastapi.FastAPI()

    @app.get("/")
    def home():
        return {"page": "home"}

    store = protect(app, data=None, dashboard_port=None)
    store.real_paths.clear()

    # Declared after protect(), so the suggestions do not know about these two.
    @app.get("/config.old.json")
    def real():
        return {"real": True}

    @app.get("/private/passwords.txt")
    def private():
        raise fastapi.HTTPException(401)

    @app.post("/echo")
    def echo(body: dict):
        return body

    store.suggest(20)
    for d in store.decoys:
        store.set_status(d["id"], "live")
    return TestClient(app), store


def test_app_still_works(site):
    client, store = site
    assert client.get("/").json() == {"page": "home"}
    assert client.post("/echo", json={"a": 1}).json() == {"a": 1}
    assert store.alerts == []


def test_decoy_and_reused_key(site):
    client, store = site
    r = client.get("/admin/backup.sql")
    assert r.status_code == 200 and "api_keys" in r.text
    key = next(d["key"] for d in store.decoys if d["path"] == "/admin/backup.sql")
    client.get("/", headers={"Authorization": f"Bearer {key}"})
    assert [a["kind"] for a in store.alerts] == ["decoy opened", "fake key used"]


def test_real_route_and_refusal_are_left_alone(site):
    client, store = site
    assert client.get("/config.old.json").json() == {"real": True}
    assert client.get("/private/passwords.txt").status_code == 401
    assert [a["kind"] for a in store.alerts] == ["refused by your app"]


def test_listed_in_api_description(site):
    client, _ = site
    assert "/api/internal/users" in client.get("/openapi.json").json()["paths"]
    assert "Disallow: /admin/backup.sql" in client.get("/robots.txt").text


def test_suggestions_avoid_the_apps_own_routes():
    app = fastapi.FastAPI()
    app.get("/admin/backup.sql")(lambda: 1)
    store = protect(app, data=None, dashboard_port=None)
    store.decoys.clear()
    store.suggest(20)
    assert "/admin/backup.sql" not in [d["path"] for d in store.decoys]
