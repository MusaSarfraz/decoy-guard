"""What can be a decoy, what it answers, and which ones to suggest next."""
import json
import secrets

# (path, where it is listed: "robots", "openapi" or "unlisted", why)
RULES = [
    ("/admin/backup.sql", "robots", "Looks like a database backup."),
    ("/.env", "unlisted", "Settings file that scanners often try."),
    ("/backup/users.sql", "robots", "Looks like a copy of user accounts."),
    ("/api/internal/users", "openapi", "Looks like a private list of users."),
    ("/config.old.json", "unlisted", "Looks like a forgotten settings file."),
    ("/admin/keys.txt", "robots", "Looks like stored access keys."),
    ("/api/internal/export", "openapi", "Looks like a private data export."),
    ("/private/passwords.txt", "robots", "Looks like a password list."),
    ("/.git-credentials", "unlisted", "Looks like saved Git logins."),
]


def new_key():
    return "sk_live_" + secrets.token_hex(16)


def content(path, key):
    """The fake file served for a decoy. The key in it is unique to that decoy."""
    if path.endswith(".sql"):
        body = ("-- backup\nCREATE TABLE api_keys (owner TEXT, key TEXT);\n"
                f"INSERT INTO api_keys VALUES ('admin', '{key}');\n")
        return "application/sql", body.encode()
    if path.endswith(".json") or path.startswith("/api/"):
        body = json.dumps({"service": "internal", "api_key": key})
        return "application/json", body.encode()
    body = f"APP_ENV=production\nAPI_KEY={key}\n"
    return "text/plain; charset=utf-8", body.encode()


def suggest(taken, real_paths, count=1):
    """Rules not already used and not clashing with a path the app really has."""
    picked = []
    for path, listed, why in RULES:
        if len(picked) >= count:
            break
        if path not in taken and path not in real_paths:
            picked.append({"path": path, "listed": listed, "why": why})
    return picked
