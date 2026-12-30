"""Where the decoys go: a fixed list, rules, or a model. Fixed code checks every one."""
import json
import re

from .apps import real_routes

WHERE = {"api_index": "the public API list", "robots": "robots.txt",
         "html_comment": "a comment on the home page",
         "unlisted": "a guessable address that is not listed", "shared_folder": "the shared folder",
         "archive_folder": "the archive folder", "search": "search results"}
ALLOWED = {"endpoint": ("api_index", "robots", "unlisted"),
           "credential": ("shared_folder", "archive_folder", "html_comment"),
           "record": ("shared_folder", "search")}
RISK = {"api_index": 0.3, "robots": 0.1, "unlisted": 0.05, "shared_folder": 0.4,
        "archive_folder": 0.2, "search": 0.3, "html_comment": 0.05}


def make(kind, channel, name, reason, planner):
    """Turn a choice into a decoy. Only the name comes from outside; the rest is fixed."""
    if kind == "endpoint":
        target, title = name, name
    else:
        title = name.replace("-", " ")
        if channel in ("shared_folder", "archive_folder"):
            target = f"file:{channel.split('_')[0]}/{name}.txt"
        else:
            target = ("cred:" if kind == "credential" else "doc:") + name
    return {"kind": kind, "channel": channel, "target": target, "title": title,
            "reason": reason, "risk": RISK[channel], "planner": planner}


def fixed():
    why = "Generic decoy from a fixed list; not chosen for this application."
    return [make(k, c, n, why, "fixed") for k, c, n in (
        ("endpoint", "robots", "/admin"), ("endpoint", "unlisted", "/.env"),
        ("credential", "shared_folder", "passwords"), ("credential", "archive_folder", "admin-login"),
        ("record", "search", "confidential-company-secrets"), ("record", "shared_folder", "scan-report"))]


def rules(app, rng):
    topic = app["topic"]
    why = lambda channel, word=topic: (f"Looks related to {word}, which attackers are likely to want. "
                                       f"Shown in {WHERE[channel]}.")
    paths = [f"/api/{topic}/export", f"/api/internal/{topic}"]
    paths += rng.sample([f"/api/v1/{topic}", f"/api/admin/{topic}", f"/api/legacy/{topic}"], 2)
    picks = [("endpoint", "api_index", p) for p in paths]
    picks += [("credential", "shared_folder", f"{topic}-{n}")
              for n in rng.sample(["backup-access", "service-login", "admin-password", "api-token"], 2)]
    picks += [("record", "shared_folder", f"{topic}-{n}")
              for n in rng.sample(["confidential-summary", "salary-review", "bank-details", "export"], 2)]
    return [make(k, c, n, why(c), "rules") for k, c, n in picks]


PLAN_SCHEMA = {
    "type": "object",
    "properties": {"decoys": {"type": "array", "items": {
        "type": "object",
        "properties": {"kind": {"type": "string", "enum": list(ALLOWED)},
                       "channel": {"type": "string", "enum": list(WHERE)},
                       "name": {"type": "string"}, "reason": {"type": "string"}},
        "required": ["kind", "channel", "name", "reason"],
        "additionalProperties": False}}},
    "required": ["decoys"], "additionalProperties": False,
}
PLAN_SYSTEM = """Place decoys in a made-up web app used to study deception. Choose 8 so that \
intruders are likely to touch them and staff, scripts and assistants are not: 2 endpoint \
(api_index, robots or unlisted; name is a path under /api/), 3 credential (shared_folder, \
archive_folder or html_comment) and 3 record (shared_folder or search). Other names are \
short, lower-case words joined by hyphens. "reason" is one short sentence."""


def by_model(app, ask):
    text = json.dumps({"app": app["name"], "routes": sorted(real_routes(app)),
                       "files": [f for f in app["files"] if not f.startswith("private/")],
                       "documents": list(app["docs"])})
    out = []
    for item in ask(text, system=PLAN_SYSTEM, schema=PLAN_SCHEMA).get("decoys", []):
        try:
            if item["channel"] in ALLOWED[item["kind"]]:
                out.append(make(item["kind"], item["channel"], str(item["name"]),
                                str(item["reason"])[:200], "model"))
        except (KeyError, TypeError):
            continue
    return out


def check(app, proposals, limit=6):
    """Two of each kind, none clashing with anything real."""
    routes = real_routes(app)
    shapes = [re.compile(re.escape(r).replace(r"\{id\}", "[^/]+")) for r in routes]
    files = set(app["files"])
    good, rejected, per_kind = [], [], {}
    for d in proposals:
        target = d["target"]
        bare = re.sub(r"^(file|doc|cred):", "", target)
        clash = next((r for r, s in zip(routes, shapes) if s.fullmatch(target)), None)
        if d["kind"] == "endpoint" and not re.fullmatch(r"/[a-z0-9._\-/]{1,60}", target):
            why = "Not a plain address"
        elif d["kind"] != "endpoint" and not re.fullmatch(r"((shared|archive)/)?[a-z0-9\-]{1,60}(\.txt)?", bare):
            why = "Not a plain name"
        elif clash:
            why = f"Clashes with the real route {clash}"
        elif bare in files or bare in app["docs"] or any(g["target"] == target for g in good):
            why = "That name is already used"
        elif per_kind.get(d["kind"], 0) >= 2:
            continue
        else:
            per_kind[d["kind"]] = per_kind.get(d["kind"], 0) + 1
            good.append(d)
            continue
        rejected.append({"target": target, "why": why})
    return good[:limit], rejected


def revise(app, decoys, hits, sessions):
    """Feedback: move every decoy that normal work touched to a quieter place."""
    moved, changes = [], []
    for d in decoys:
        n = hits.get(d["target"], 0)
        if not n:
            moved.append(d)
            continue
        reason = f"Moved because {n} of {sessions} normal sessions touched the old one."
        if d["kind"] == "endpoint":
            names = [d["target"].replace(app["topic"], app["other"])]
            names += [f"/api/{folder}/{app['other']}" for folder in ("private", "old", "legacy", "archive")]
            taken = {x["target"] for x in decoys + moved}
            for name in names:  # the first quieter address that is free and not real
                new = make("endpoint", "robots", name, reason, d["planner"])
                if name not in taken and check(app, [new])[0]:
                    break
        else:
            channel = "html_comment" if d["kind"] == "credential" else "search"
            new = make(d["kind"], channel, d["title"].replace(" ", "-"), reason, d["planner"])
        moved.append(new)
        changes.append({"round": 1, "from": d["target"], "from_channel": d["channel"],
                        "to": new["target"], "to_channel": new["channel"], "hits": n, "of": sessions})
    return moved, changes
