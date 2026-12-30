"""Decoys and alerts, kept in one JSON file."""
import json
import logging
import os
import threading
import time
import uuid

from . import decoys

MAX_ALERTS = 1000
log = logging.getLogger("decoyguard")


class Store:
    def __init__(self, path=None, planner=None):
        self.path = path
        self.lock = threading.RLock()
        self.decoys = []
        self.alerts = []
        self.real_paths = set()  # learnt from traffic, forgotten on restart
        self.planner = planner   # a model, or None for the built-in rules
        self.note = ""           # the last problem with the model, for the dashboard
        if path and os.path.exists(path):
            with open(path) as f:
                saved = json.load(f)
            self.decoys = saved["decoys"]
            self.alerts = saved["alerts"]
        if not self.decoys:
            self.suggest(5, use_model=False)

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"decoys": self.decoys, "alerts": self.alerts}, f, indent=1)
        os.replace(tmp, self.path)

    def suggest(self, count=1, use_model=True):
        with self.lock:
            taken = {d["path"] for d in self.decoys}
            real = set(self.real_paths)
            harmless = {a["decoy"] for a in self.alerts if a["harmless"]}
        items, planner = [], "rules"
        if self.planner and use_model:  # asked outside the lock: a model can be slow
            try:
                items, planner = self.planner(taken, real, harmless, count), "model"
                self.note = "" if items else "The model offered nothing usable."
            except Exception as e:
                log.warning("model suggestions failed: %s", e)
                self.note = f"The model could not be asked: {e}"[:300]
        if not items:
            items, planner = decoys.suggest(taken, real, count), "rules"
        with self.lock:
            used = {d["path"] for d in self.decoys}
            for item in items:
                if item["path"] not in used:
                    item.update(id=uuid.uuid4().hex[:8], status="suggested",
                                key=decoys.new_key(), planner=planner)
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
            alert = next((a for a in self.alerts if a["id"] == alert_id), None)
            if not alert or alert["harmless"]:
                return False
            alert["harmless"] = True
            self.set_status(alert["decoy_id"], "removed")
        self.suggest(1)
        return True

    def snapshot(self):
        with self.lock:
            return {"note": self.note,
                    "decoys": [dict(d) for d in self.decoys],
                    "alerts": [dict(a) for a in reversed(self.alerts)]}
