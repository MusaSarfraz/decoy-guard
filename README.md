# Decoy Guard

Adds fake addresses in front of a web app and alerts the owner when someone asks for one.
It is an early warning: it does not block anyone.

This code was rebuilt on 30 December 2026 from the project overview, the proposal and the
saved lab pages, after the first version was lost.

## Run the proxy

Python 3.9 or newer. Nothing else to install. Try it on the demo app, in two terminals:

```bash
python demo_app.py
```

```bash
python -m decoyguard --app http://127.0.0.1:3000
```

Open the dashboard link it prints and approve a decoy, for example `/admin/backup.sql`.
Then visit http://127.0.0.1:8080/admin/backup.sql and watch the alert appear.

## Plug-in for FastAPI

```python
from decoyguard.asgi import protect
protect(app)
```

Put it after your routes, and run one worker process: each process keeps its own alerts.

## Suggestions from a language model

With Claude (needs `pip install anthropic` and an API key in `ANTHROPIC_API_KEY`):

```bash
python -m decoyguard --app http://127.0.0.1:3000 --suggest-with claude
```

With a local model, for example through Ollama:

```bash
python -m decoyguard --app http://127.0.0.1:3000 --suggest-with local --model llama3.2
```

Press "Suggest another" in the dashboard. The model sees the paths your app has answered
(numbers and long codes are removed, but check nothing private is in your addresses).

## The four-setup comparison

```bash
python lab/run.py
```

Then open http://127.0.0.1:8090. Add `--app seller` for the second app. To let a model
place decoys add `--model-provider claude` (or `local --model NAME`), and `--ai-attacks`
to let it play the intruder. That costs money with Claude.

Rules-based results are in `measure/lab-results.txt`. **They show the lab works, not that
decoys work:** the apps, visitors and placement rules were all written together.

## Measurements (30 December 2026, one machine, scripted traffic)

| Measure | Juice Shop | Gitea | VAmPI |
|---|---|---|---|
| Requests in the normal session | 92 | 220 | 11 |
| False alarms in that session | 0 | 0 | 0 |
| Decoys reached by the scripted scanner | 6 of 6 | 6 of 6 | 6 of 6 |
| Reused fake key raised an alert | Yes | Yes | Yes |
| Typical answer time, without → with the proxy | 3.9 → 4.8 ms | 1.3 → 2.0 ms | 2.0 → 2.8 ms |

The scanner reads the listed addresses and tries common names, including the unlisted
decoys. Reaching every decoy shows that alerts work, not that an attacker would be fooled.

To repeat: run the app in Docker, install Node with Playwright, then for example
`python measure/measure.py juiceshop http://127.0.0.1:3000` (see `measure/`; Gitea needs a
user named `tester`, password as in `measure/session-gitea.js`). Only test apps you own.

## Tests

```bash
pip install pytest fastapi httpx anthropic
```

```bash
python -m pytest
```

## Not done yet

- The model features are tested against a stand-in, never a real model
- No test against human attackers, and no real users
- No security review. HTTPS must be provided by something in front. No WebSockets.
- One app per proxy
