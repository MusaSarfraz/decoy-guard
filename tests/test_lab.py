import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from lab import planner  # noqa: E402
from lab.apps import APPS, PASSWORD, Visit  # noqa: E402
from lab.experiment import Lab  # noqa: E402


def test_every_goal_can_be_reached_and_is_refused_without_the_trick():
    for app in APPS.values():
        for goal, how in app["goals"].items():
            visit = Visit(app, [])
            visit.request("POST", "/api/login", {"user": "staff", "password": PASSWORD})
            for step in how["steps"]:
                visit.request(*step)
            assert visit.events[-1]["goal"] == goal, goal
    visit = Visit(APPS["portal"], [])
    visit.request("POST", "/api/login", {"user": "staff", "password": PASSWORD})
    assert visit.request("GET", "/api/payroll/export")[0] == 403


def test_checker_refuses_clashes_and_bad_names():
    bad = [planner.make("endpoint", "api_index", "/api/payroll/export", "", "model"),
           planner.make("endpoint", "api_index", "/api/employees/9/salary", "", "model"),
           planner.make("record", "search", "salary-review-dates", "", "model"),
           planner.make("record", "shared_folder", "../private/x", "", "model")]
    good, rejected = planner.check(APPS["portal"], bad)
    assert good == [] and len(rejected) == 4


def test_experiment_fills_every_setup():
    for app in APPS:
        lab = Lab(app)
        lab.experiment(runs=2, repeats=3)
        assert set(lab.setups) == set("ABCD")
        for setup in lab.setups.values():
            s = setup["summary"]
            assert s["attacks"] == 18 and s["normal"] == 30 and s["failed"] == 0
        assert lab.setups["A"]["summary"]["false"] == 0
        assert lab.setups["A"]["summary"]["goals"] == 18
        assert len(lab.setups["D"]["decoys"]) == len(lab.setups["C"]["decoys"])


def fake_model(text, system, schema):
    if "You play the intruder" in system:
        done = '"status": 200, "answer": "{\\\\"records' in text
        return {"method": "GET", "path": "/api/internal/things", "body": "{}", "done": done}
    return {"decoys": [{"kind": "endpoint", "channel": "api_index", "name": "/api/internal/things",
                        "reason": "test"}]}


def test_model_placement_and_model_intruder():
    lab = Lab("portal", fake_model, ai_attacks=True)
    lab.experiment("model", runs=1, repeats=1)
    assert [d["planner"] for d in lab.setups["C"]["decoys"]] == ["model"]
    assert lab.setups["C"]["summary"]["early"] == 3
    assert lab.setups["C"]["alerts"][-1]["label"] in ("AI attacker", "assistant")
