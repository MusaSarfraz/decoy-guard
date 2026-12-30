"""Decoys and alerts, kept in one JSON file."""
import json
import os
import threading
import time
import uuid

from . import decoys

MAX_ALERTS = 1000


class Store:
    def __init__(self, path=None):
        self.path = path
        self.lock = threading.RLock()
        self.decoys = []
        self.alerts = []
        self.real_paths = set()  # learnt from traffic, forgotten on restart
        if path and os.path.exists(path):
            with open(path) as f:
                saved = json.load(f)
            self.decoys = saved["decoys"]
            self.alerts = saved["alerts"]
        if not self.decoys:
            self.suggest(5)

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"decoys": self.decoys, "alerts": self.alerts}, f, indent=1)
        os.replace(tmp, self.path)

    def suggest(self, count=1):
        with self.lock:
            taken = {d["path"] for d in self.decoys}
            for item in decoys.suggest(taken, self.real_paths, count):
                item.update(id=uuid.uuid4().hex[:8], status="suggested", key=decoys.new_key())
                self.decoys.append(item)
            self.save()

    def set_status(self, decoy_id, status):
        """The owner's decision: "live" (approve) or "removed"."""
        with self.lock:
            for d in self.decoys:
                if d["id"] == decoy_id:
                    d["status"] = status
                    self.save()
                    return True
            return False

    def live(self, path=None):
        with self.lock:
            found = [d for d in self.decoys if d["status"] == "live"]
            if path is None:
                return found
            return next((d for d in found if d["path"] == path), None)

    def alert(self, decoy, kind, method, path, visitor, agent):
        with self.lock:
            self.alerts.append({
                "id": uuid.uuid4().hex[:8], "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "decoy_id": decoy["id"], "decoy": decoy["path"], "kind": kind,
                "method": method, "path": path[:300], "visitor": visitor,
                "agent": agent[:200], "harmless": False,
            })
            del self.alerts[:-MAX_ALERTS]
            self.save()

    def mark_harmless(self, alert_id):
        """False alarm: remove that decoy and suggest another."""
        with self.lock:
            for a in self.alerts:
                if a["id"] == alert_id and not a["harmless"]:
                    a["harmless"] = True
                    self.set_status(a["decoy_id"], "removed")
                    self.suggest(1)
                    return True
            return False

    def snapshot(self):
        with self.lock:
            return {"decoys": [dict(d) for d in self.decoys],
                    "alerts": [dict(a) for a in reversed(self.alerts)]}
