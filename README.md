# Decoy Guard

Adds fake addresses in front of a web app and alerts the owner when someone asks for one.
It is an early warning: it does not block anyone.

## Run it

Needs Python 3.9 or newer. Nothing else to install.

Try it on the demo app, in two terminals:

```bash
python demo_app.py
```

```bash
python -m decoyguard --app http://127.0.0.1:3000
```

Open the dashboard link it prints and approve a decoy, for example `/admin/backup.sql`.
Then visit http://127.0.0.1:8080/admin/backup.sql and watch the alert appear.

## Test it

```bash
pip install pytest
```

```bash
python -m pytest
```

## Not done yet

- Suggestions from a language model (only built-in rules so far)
- The FastAPI plug-in
- Measurements on Juice Shop, Gitea and VAmPI (the earlier numbers came from the lost
  code and must be measured again)
- No security review. HTTPS must be provided by something in front. No WebSockets.
