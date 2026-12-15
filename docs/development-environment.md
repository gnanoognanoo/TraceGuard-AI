# Backend development in Ubuntu

Use Ubuntu 24.04 under WSL 2. The source lives on the Windows drive. The Python 3.12 environment lives in the Ubuntu home directory so its scripts and packages use Linux filesystem semantics.

## First-time setup

Start in the repository root in Ubuntu with Python 3.12 and ensurepip available.

```bash
cd backend  # from the repository root
env_dir="$HOME/.venvs/traceguard-ai"
if [ ! -e "$env_dir" ] && [ ! -L "$env_dir" ]; then
    python3.12 -m venv "$env_dir"
fi
```

If ensurepip is missing, check Ubuntu virtual environment support before continuing. Never run pip as root. On a new environment with pip available, install the exact dependency set and check it.

```bash
"$env_dir/bin/python" -m pip --require-virtualenv install -r requirements.lock
"$env_dir/bin/python" -m pip check
```

## Everyday use

```bash
cd backend  # from the repository root
source "$HOME/.venvs/traceguard-ai/bin/activate"
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Tests use FastAPI TestClient in memory. The last command starts a server on loopback only. Stop it with Ctrl+C and leave the environment with `deactivate`.

| Request | HTTP | Expected JSON |
| --- | --- | --- |
| GET / | 200 | `{"name":"TraceGuard AI API","version":"0.1.0"}` |
| GET /health | 200 | `{"status":"ok","service":"traceguard-ai-api","version":"0.1.0"}` |

The health endpoint checks the API process only. [Sample ingestion](event-ingestion.md) persists synthetic events in local SQLite. Tests use temporary databases. Keep this unauthenticated API on loopback.

Starlette 1.10.0 warns that TestClient support for httpx is deprecated. The locked versions work together. Review client compatibility before updating Starlette.

## Dependency changes

`requirements.txt` defines the four allowed direct dependency ranges. The lock file pins their resolved versions and transitive dependencies. For an approved update, resolve in a clean environment, run the tests and `python -m pip check`, then review `python -m pip freeze` before replacing the lock file.
