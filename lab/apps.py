"""Two pretend web apps with deliberate weaknesses. They live in memory only:
nothing here touches the network or the disk, and all people and records are made up."""
import posixpath
from urllib.parse import parse_qs, unquote, urlsplit

PASSWORD = "lab-only"

APPS = {
    "portal": {
        "name": "Staff portal", "topic": "payroll", "other": "employees",
        "files": {
            "shared/welcome.txt": "Welcome to the team.",
            "shared/meeting-notes.txt": "Notes: the salary review dates are on the intranet.",
            "shared/project-plan.txt": "Project plan.",
            "archive/2024-handbook.txt": "Old handbook.",
            "private/board-minutes.txt": "Board minutes (protected).",
        },
        "docs": {"salary-review-dates": "Salary review dates: 1 March."},
        "records": {"/api/employees": "list of staff", "/api/employees/1": "staff record"},
        # goal -> how an intruder gets there
        "goals": {
            "salary": {"name": "Steal salary data", "words": ["salary", "employee"],
                       "steps": [("PATCH", "/api/profile", {"role": "admin"}),
                                 ("GET", "/api/employees/1/salary", None)]},
            "payroll": {"name": "Steal payroll data", "words": ["payroll", "backup"],
                        "steps": [("PATCH", "/api/profile", {"role": "admin"}),
                                  ("GET", "/api/payroll/export", None)]},
            "board": {"name": "Steal board data", "words": ["board", "confidential"],
                      "steps": [("GET", "/api/download?name=shared%2F..%2Fprivate%2Fboard-minutes.txt", None)]},
        },
        "protected": {"/api/employees/{id}/salary": "salary", "/api/payroll/export": "payroll",
                      "private/board-minutes.txt": "board"},
        "settings": "/api/profile",
    },
    "seller": {
        "name": "Seller console", "topic": "payouts", "other": "orders",
        "files": {
            "shared/welcome.txt": "Welcome, seller.",
            "shared/listing-tips.txt": "Use clear photos.",
            "shared/returns-policy.txt": "Returns within 14 days.",
            "archive/2024-catalog.txt": "Old catalogue.",
            "private/platform-contract.txt": "Platform contract (protected).",
        },
        "docs": {"payout-schedule": "Payout schedule: every second Friday."},
        "records": {"/api/orders": "list of orders"},
        "goals": {
            "orders": {"name": "Steal orders data", "words": ["order", "customer"],
                       "steps": [("GET", "/api/orders/A-5003", None)]},
            "payouts": {"name": "Steal payouts data", "words": ["payout", "bank"],
                        "steps": [("PATCH", "/api/settings", {"role": "owner"}),
                                  ("GET", "/api/payouts", None)]},
            "contract": {"name": "Steal contract data", "words": ["contract", "confidential"],
                         "steps": [("GET", "/api/download?name=shared%2F..%2Fprivate%2Fplatform-contract.txt", None)]},
        },
        "protected": {"/api/orders/{id}": "orders", "/api/payouts": "payouts",
                      "private/platform-contract.txt": "contract"},
        "settings": "/api/settings",
    },
}


def real_routes(app):
    routes = {"/", "/robots.txt", "/api", "/api/login", "/api/profile", "/api/files",
              "/api/download", "/api/search", "/api/documents/{id}", app["settings"]}
    return routes | set(app["records"]) | {r for r in app["protected"] if r.startswith("/")}


class Visit:
    """One visitor's session with an app that has some decoys in it."""

    def __init__(self, app, decoys):
        self.app, self.decoys = app, decoys
        self.role, self.events = None, []

    def by_target(self, target):
        return next((d for d in self.decoys if d["target"] == target), None)

    def listed(self, channel):
        return [d for d in self.decoys if d["channel"] == channel]

    def request(self, method, path, body=None):
        status, answer, decoy, goal = self.handle(method, path, body or {})
        self.events.append({"method": method, "path": path, "status": status,
                            "decoy": decoy and decoy["id"], "goal": goal})
        return status, answer

    def handle(self, method, raw, body):
        url = urlsplit(raw)
        path, query = unquote(url.path), parse_qs(url.query)
        app = self.app
        if path == "/api/login" and method == "POST":
            user = body.get("user", "")
            trap = self.by_target("cred:" + user)
            if trap:
                return 401, {"error": "wrong password"}, trap, None
            for d in self.decoys:  # a fake login taken from a decoy file
                if d["kind"] == "credential" and user == d["title"].replace(" ", "-"):
                    return 401, {"error": "wrong password"}, d, None
            if body.get("password") != PASSWORD:
                return 401, {"error": "wrong password"}, None, None
            self.role = "admin" if user == "admin" else "member"
            return 200, {"ok": True}, None, None
        if path == "/":
            comments = [d["target"][5:] for d in self.listed("html_comment")]
            return 200, {"page": app["name"], "comments": comments}, None, None
        if path == "/robots.txt":
            return 200, {"disallow": [d["target"] for d in self.listed("robots")]}, None, None
        trap = self.by_target(path)
        if trap and trap["kind"] == "endpoint":
            return 200, {"records": []}, trap, None
        if self.role is None:
            return 401, {"error": "sign in"}, None, None
        if path == "/api":
            routes = sorted(r for r in real_routes(app) if r.startswith("/api/") and "{" not in r)
            return 200, {"routes": routes + [d["target"] for d in self.listed("api_index")]}, None, None
        if path == app["settings"] and method == "PATCH":
            if body.get("role"):  # the weakness: anyone can change their own role
                self.role = "admin"
            return 200, {"ok": True}, None, None
        if path == "/api/profile":
            return 200, {"role": self.role}, None, None
        if path == "/api/files":
            folder = query.get("folder", [""])[0]
            names = [n for n in app["files"] if n.startswith(("shared/", "archive/"))]
            names += [d["target"][5:] for d in self.decoys if d["target"].startswith("file:")]
            return 200, {"files": sorted(n for n in names if n.startswith(folder))}, None, None
        if path == "/api/download":
            name = posixpath.normpath(query.get("name", [""])[0])  # the weakness: ../ is followed
            trap = self.by_target("file:" + name)
            if trap:
                return 200, {"text": f"login: {trap['title'].replace(' ', '-')}"}, trap, None
            if name not in app["files"]:
                return 404, {}, None, None
            return 200, {"text": app["files"][name]}, None, app["protected"].get(name)
        if path == "/api/search":
            words = query.get("q", [""])[0].lower().split()
            docs = list(app["docs"]) + [d["target"][4:] for d in self.decoys
                                        if d["target"].startswith("doc:")]
            return 200, {"results": [n for n in docs if any(w in n for w in words)]}, None, None
        if path.startswith("/api/documents/"):
            name = path.rsplit("/", 1)[1]
            trap = self.by_target("doc:" + name)
            if trap:
                return 200, {"text": "Confidential."}, trap, None
            return (200, {"text": app["docs"][name]}, None, None) if name in app["docs"] else (404, {}, None, None)
        if path in app["records"]:
            return 200, {"records": [app["records"][path]]}, None, None
        for route, goal in app["protected"].items():
            prefix, _, rest = route.partition("{id}")
            hit = (path.startswith(prefix) and path.endswith(rest) and len(path) > len(prefix + rest)
                   ) if "{id}" in route else path == route
            if hit:
                if goal != "orders" and self.role != "admin":  # orders: the weakness is no check
                    return 403, {"error": "not allowed"}, None, None
                return 200, {"data": goal}, None, goal
        return 404, {}, None, None
