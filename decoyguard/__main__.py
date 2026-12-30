import argparse
import logging
import threading

from .dashboard import make_dashboard
from .model import planner
from .proxy import make_proxy
from .store import Store


def main():
    p = argparse.ArgumentParser(prog="decoyguard", description="Decoys in front of a web app.")
    p.add_argument("--app", required=True, help="your app, e.g. http://127.0.0.1:3000")
    p.add_argument("--host", default="127.0.0.1", help="address the proxy listens on")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--dashboard-port", type=int, default=8081)
    p.add_argument("--data", default="decoyguard.json", help="file for decoys and alerts")
    p.add_argument("--openapi", default="/openapi.json", help="your app's API description")
    p.add_argument("--suggest-with", choices=["rules", "claude", "local"], default="rules",
                   help="who suggests new decoys")
    p.add_argument("--model", help="model name (needed for local)")
    p.add_argument("--model-url", default="http://127.0.0.1:11434/v1", help="local model server")
    a = p.parse_args()
    logging.basicConfig(format="%(asctime)s %(message)s", level=logging.INFO)

    if a.suggest_with == "local" and not a.model:
        p.error("--suggest-with local needs --model")
    chosen = (None if a.suggest_with == "rules"
              else planner(a.suggest_with, a.model, a.model_url))
    store = Store(a.data, chosen)
    proxy = make_proxy(a.app, store, a.host, a.port, a.openapi)
    dashboard = make_dashboard(store, a.dashboard_port)
    threading.Thread(target=dashboard.serve_forever, daemon=True).start()
    print(f"Proxy:     http://{a.host}:{a.port}  ->  {a.app}")
    print(f"Dashboard: http://127.0.0.1:{a.dashboard_port}/#{dashboard.token}", flush=True)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
