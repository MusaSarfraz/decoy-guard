"""The comparison lab and its dashboard.

    python lab/run.py                 then open http://127.0.0.1:8090
    python lab/run.py --once          run the experiment and print the results
"""
import argparse
import functools
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from decoyguard import model  # noqa: E402
from lab.experiment import Lab, NAMES  # noqa: E402


class Page(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        """Refuse other websites that point their own name at this computer."""
        host = self.headers.get("Host", "")
        return host in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")

    def do_GET(self):
        if not self.local():
            return self.reply(403, "text/plain", b"Not allowed\n")
        if self.path == "/api/state":
            lab = self.server.lab
            with lab.lock:
                body = json.dumps(lab.state()).encode()
            return self.reply(200, "application/json", body)
        with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
            self.reply(200, "text/html; charset=utf-8", f.read())

    def do_POST(self):
        # A JSON content type cannot be sent by another website without permission.
        if not self.local() or self.headers.get("Content-Type") != "application/json":
            return self.reply(403, "text/plain", b"Not allowed\n")
        lab = self.server.lab
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 10_000)
            body = json.loads(self.rfile.read(length) or b"{}")
            by = "model" if body.get("planner") == "model" else "rules"
            jobs = {"/api/experiment": lambda: lab.experiment(by), "/api/place": lambda: lab.place(by),
                    "/api/feedback": lab.learn,
                    "/api/visit": lambda: lab.visit_live(body.get("kind") if body.get("kind") in
                                                         ("attacker", "user", "assistant") else "user")}
            if self.path == "/api/label":
                lab.label(body.get("session"), body.get("label"))
            else:
                start(lab, jobs[self.path])
        except (KeyError, ValueError) as e:
            return self.reply(400, "application/json", json.dumps({"detail": str(e)}).encode())
        self.reply(200, "application/json", b"{}")


def start(lab, job):
    """One job at a time, in the background."""
    with lab.lock:
        if lab.progress["running"]:
            raise ValueError("Something is still running.")
        lab.progress.update(running=True, error=None, text="Working")

    def work():
        try:
            job()
            if lab.progress["text"] == "Working":
                lab.progress["text"] = "Done."
        except Exception as e:
            lab.progress["error"] = str(e)[:300]
        finally:
            lab.progress["running"] = False

    threading.Thread(target=work, daemon=True).start()


def main():
    p = argparse.ArgumentParser(description="Compare four ways of placing decoys.")
    p.add_argument("--app", choices=["portal", "seller"], default="portal")
    p.add_argument("--port", type=int, default=8090)
    p.add_argument("--model-provider", choices=["claude", "local"])
    p.add_argument("--model", help="model name (needed for local)")
    p.add_argument("--model-url", default="http://127.0.0.1:11434/v1")
    p.add_argument("--ai-attacks", action="store_true", help="let the model play the intruder")
    p.add_argument("--once", action="store_true", help="run the experiment, print it and stop")
    a = p.parse_args()
    ask = None
    if a.model_provider == "claude":
        ask = functools.partial(model.ask_claude, model=a.model or model.CLAUDE_MODEL)
    elif a.model_provider == "local":
        if not a.model:
            p.error("--model-provider local needs --model")
        ask = functools.partial(model.ask_local, model=a.model, url=a.model_url)
    if a.ai_attacks and not ask:
        p.error("--ai-attacks needs --model-provider")
    lab = Lab(a.app, ask, a.ai_attacks)
    if a.once:
        lab.experiment("model" if ask else "rules")
        print(f"{lab.app['name']}: {len(lab.runs)} runs")
        for key, s in lab.setups.items():
            x = s["summary"]
            print(f"  {key}. {NAMES[key]:28} caught early {x['early']:3}/{x['attacks']}   reached data "
                  f"{x['goals']:3}/{x['attacks']}   false alarms {x['false']:2}/{x['normal']}   "
                  f"failed {x['failed']}  {', '.join(x['noisy_tasks'])}")
        return
    server = ThreadingHTTPServer(("127.0.0.1", a.port), Page)
    server.daemon_threads = True
    server.lab = lab
    print(f"Lab dashboard: http://127.0.0.1:{a.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
