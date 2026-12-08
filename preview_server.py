"""Local interactive preview server running CyberDesk against a local SQLite database.

Used by: Local Development ONLY (quick UI/route testing without Docker or PostgreSQL).
         (Never used in AWS Production or Docker Compose, which run Gunicorn + PostgreSQL.)

Usage:
  python preview_server.py                 # http://127.0.0.1:5000
  python preview_server.py --port 8080     # Custom port (or set PORT=8080)

Security & Runtime Notes:
  - Loopback Binding: Defaults to `127.0.0.1` so the preview is not exposed to the LAN.
  - Debug Disabled: Runs with `debug=False` so Werkzeug's interactive debugger/PIN
    console is never exposed.
  - Persistent Local State: Stores the SQLite database (`instance/preview.db`) and
    auto-generated Flask `SECRET_KEY` (`instance/.session-key`) inside `instance/`.
"""
import argparse
import os
from pathlib import Path

# ------------------------------------------------------------------------------
# 1. CLI ARGUMENTS
# ------------------------------------------------------------------------------
# Supports optional `--port` (falling back to $PORT or 5000) and `--host`.
# `parse_known_args()` ignores extra flags if invoked via an IDE or wrapper.
parser = argparse.ArgumentParser()
parser.add_argument('--port', type=int, default=int(os.environ.get('PORT', '5000')))
parser.add_argument('--host', default='127.0.0.1')
args, _ = parser.parse_known_args()

# ------------------------------------------------------------------------------
# 2. ENVIRONMENT BOOTSTRAP (Must Run BEFORE Importing `app`)
# ------------------------------------------------------------------------------
# `app.py` calls `create_app()` at import time, which reads `APP_DB` and `DEMO_MODE`.
# Setting them here switches the DB adapter to SQLite and enables demo seeding.
os.environ['APP_DB'] = 'sqlite'
os.environ['DEMO_MODE'] = '1'

# Ensure the `instance/` directory exists for `preview.db` and `.session-key`.
Path(__file__).resolve().parent.joinpath('instance').mkdir(exist_ok=True)

# Late import is intentional (`# noqa: E402` silences Ruff's import-at-top rule).
from app import app, init_db, seed_demo  # noqa: E402  (env must be set before the app is imported)

# ------------------------------------------------------------------------------
# 3. IDEMPOTENT SCHEMA SETUP & SERVER STARTUP
# ------------------------------------------------------------------------------
# Creates tables from `init.sql` (translated to SQLite syntax) and seeds the
# demo accounts (`admin`, `user`) + 4 sample reports if the database is empty.
with app.app_context():
    init_db()
    seed_demo()

# `flush=True` ensures the URL prints immediately even when stdout is piped.
print(f'CyberDesk local preview: http://{args.host}:{args.port}', flush=True)
app.run(host=args.host, port=args.port, debug=False)
