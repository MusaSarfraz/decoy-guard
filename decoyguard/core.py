"""The decisions shared by the proxy and the FastAPI plug-in."""
import base64
import binascii
import difflib
import json
import posixpath
import secrets
from urllib.parse import unquote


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
    """Does the app answer these two addresses the same way (so nothing real is there)?

    Each answer is (status, headers as email.message.Message, body)."""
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


def reused(decoys, target, header_values):
    """The decoys whose fake key appears in the address or a header."""
    seen = [unquote(target)]
    for value in header_values:
        seen.append(value)
        if value[:6].lower() == "basic ":
            try:
                seen.append(base64.b64decode(value[6:]).decode("latin-1"))
            except (binascii.Error, ValueError):
                pass
    text = "\n".join(seen)
    return [d for d in decoys if d["key"] in text]


def add_listing(where, paths, status, body):
    """Decoys added to robots.txt or the API description.

    Returns (status, content type, body), or None to send the app's answer unchanged."""
    if where == "robots" and status in (200, 404):
        lines = "".join(f"Disallow: {p}\n" for p in paths)
        old = body.decode("utf-8", "replace").rstrip() + "\n\n" if status == 200 else ""
        return 200, "text/plain; charset=utf-8", (old + "User-agent: *\n" + lines).encode()
    if where == "openapi" and status == 200:
        try:
            doc = json.loads(body)
            base = doc.get("basePath", "").rstrip("/")  # Swagger 2 paths are relative to it
            for p in paths:
                if not p.startswith(base + "/"):
                    continue
                p = p[len(base):]
                doc["paths"].setdefault(p, {"get": {"responses": {"200": {"description": "OK"}}}})
            return 200, "application/json", json.dumps(doc).encode()
        except (ValueError, KeyError, TypeError, AttributeError):
            pass  # not a description we understand
    return None
