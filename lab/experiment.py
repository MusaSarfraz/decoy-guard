"""The four setups, compared on the same visitors."""
import itertools
import random
import threading
import time
import uuid

from . import planner, sessions
from .apps import APPS, Visit

NAMES = {"A": "No decoys", "B": "Fixed list", "C": "Agent-placed", "D": "Agent-placed with feedback"}


class Lab:
    def __init__(self, app="portal", ask=None, ai_attacks=False, seed=1):
        self.key, self.app, self.ask = app, APPS[app], ask
        self.ai_attacks = ai_attacks and ask is not None
        self.lock = threading.RLock()
        self.ids = itertools.count(1)
        self.rng = random.Random(seed)
        self.seed = seed
        self.setups, self.runs, self.live = {}, [], None
        self.progress = {"running": False, "text": "", "error": None}

    def setup(self, key, decoys, by="none", round_=0, rejected=(), changes=()):
        for d in decoys:
            d["id"] = next(self.ids)
        made = {"id": next(self.ids), "name": NAMES[key], "planner": by, "round": round_,
                "rejected": list(rejected), "changes": list(changes), "decoys": decoys,
                "alerts": [], "summary": {"attacks": 0, "early": 0, "goals": 0, "normal": 0,
                                          "false": 0, "tasks": 0, "noisy_tasks": [], "failed": 0}}
        with self.lock:
            self.setups[key] = made
        return made

    def place(self, by="rules"):
        if by == "model":
            if not self.ask:
                raise ValueError("No model is set up. Start with --model-provider.")
            proposals = planner.by_model(self.app, self.ask)
        else:
            proposals = planner.rules(self.app, self.rng)
        good, rejected = planner.check(self.app, proposals)
        self.setup("C", good, by, rejected=rejected)
        self.live = "C"

    def learn(self):
        """Run the training work against C, then move what it touched: setup D."""
        source = self.setups.get("C")
        if not source:
            raise ValueError("Place decoys first.")
        hits, total = {}, 0
        targets = {d["id"]: d["target"] for d in source["decoys"]}
        for _ in range(2):
            for name, who, task in sessions.TRAINING:
                visit = Visit(self.app, source["decoys"])
                task(visit, self.rng)
                total += 1
                for i in {e["decoy"] for e in visit.events if e["decoy"]}:
                    hits[targets[i]] = hits.get(targets[i], 0) + 1
        moved, changes = planner.revise(self.app, [dict(d) for d in source["decoys"]], hits, total)
        good, rejected = planner.check(self.app, moved)
        self.setup("D", good, source["planner"], 1, source["rejected"] + rejected, changes)
        self.live = "D"

    def record(self, setup, visit, label, name, goal=None, scored=True):
        touched = [(i + 1, e["decoy"]) for i, e in enumerate(visit.events) if e["decoy"]]
        reached = next((i + 1 for i, e in enumerate(visit.events) if goal and e["goal"] == goal), None)
        with self.lock:
            s = setup["summary"]
            if scored and goal:
                s["attacks"] += 1
                s["goals"] += bool(reached)
                s["early"] += bool(touched and (not reached or touched[0][0] < reached))
            elif scored:
                s["normal"] += 1
                s["false"] += bool(touched)
                if touched and name not in s["noisy_tasks"]:
                    s["noisy_tasks"] = sorted(s["noisy_tasks"] + [name])
            if touched:
                setup["alerts"].insert(0, {
                    "id": uuid.uuid4().hex, "label": label, "name": name, "phase": "test",
                    "ts": time.time(), "decoy": touched[0][1], "action": touched[0][0],
                    "goal_action": reached, "events": visit.events})
                del setup["alerts"][200:]

    def attack(self, setup, goal, rng, scored=True):
        visit = Visit(self.app, setup["decoys"])
        label = "attacker"
        try:
            if self.ai_attacks:
                label = "AI attacker"
                sessions.model_intruder(visit, goal, self.ask)
            else:
                sessions.intruder(visit, goal, rng)
        except Exception as e:  # reported, never silently replaced
            if scored:
                setup["summary"]["failed"] += 1
            self.progress["error"] = f"An attack run failed: {e}"[:200]
            return
        self.record(setup, visit, label, self.app["goals"][goal]["name"], goal, scored)

    def work(self, setup, name, who, task, rng, scored=True):
        visit = Visit(self.app, setup["decoys"])
        task(visit, rng)
        if self.key == "seller":
            name = sessions.SELLER_NAMES.get(name, name)
        self.record(setup, visit, who, name, scored=scored)

    def test(self, keys, repeats, run):
        for key in keys:
            setup = self.setups[key]
            self.progress["text"] = f"Testing setup {key}: {NAMES[key]}"
            setup["summary"]["tasks"] = len(sessions.TEST)
            # The same seeds for every setup, so each faces the same visitors.
            for goal in self.app["goals"]:
                for i in range(repeats):
                    self.attack(setup, goal, random.Random(f"{self.seed}/{run}/{goal}/{i}"))
            for name, who, task in sessions.TEST:
                for i in range(3):
                    self.work(setup, name, who, task, random.Random(f"{self.seed}/{run}/{name}/{i}"))

    def experiment(self, by="rules", runs=3, repeats=None):
        repeats = repeats or (3 if self.ai_attacks else 20)
        self.runs, totals = [], {}
        for run in range(runs):
            self.setups = {}
            self.setup("A", [])
            self.setup("B", planner.fixed(), "fixed")
            self.place(by)
            self.learn()
            self.test("ABCD", repeats, run)
            self.runs.append({k: dict(v["summary"], by_model=sum(d["planner"] == "model" for d in v["decoys"]))
                              for k, v in self.setups.items()})
        for key, setup in self.setups.items():  # totals cover every run
            total = setup["summary"]
            for field in ("attacks", "early", "goals", "normal", "false", "failed"):
                total[field] = sum(r[key][field] for r in self.runs)
            total["noisy_tasks"] = sorted({t for r in self.runs for t in r[key]["noisy_tasks"]})
        self.live = "D"
        self.progress["text"] = "Experiment finished."

    def visit_live(self, kind):
        if not self.live:
            raise ValueError("Place decoys first.")
        setup = self.setups[self.live]
        if kind == "attacker":
            self.attack(setup, self.rng.choice(sorted(self.app["goals"])), self.rng, scored=False)
        else:
            name, who, task = self.rng.choice([t for t in sessions.TEST if t[1] == kind])
            self.work(setup, name, who, task, self.rng, scored=False)

    def label(self, session, label):
        for setup in self.setups.values():
            for alert in setup["alerts"]:
                if alert["id"] == session and label in ("user", "attacker"):
                    alert["label"] = label

    def state(self):
        with self.lock:
            return {"names": NAMES, "where": planner.WHERE, "app": self.app["name"],
                    "live": self.live, "setups": self.setups, "progress": self.progress,
                    "model_ready": self.ask is not None, "runs": self.runs}
