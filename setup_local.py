"""Generate a local `.env` file with cryptographically random secrets for Docker Compose.

Used by: Local Self-Hosted Development (`docker compose up --build`) ONLY.
         (AWS Production generates and stores these secrets in AWS Secrets Manager
         via `cyberdesk-template.yaml` instead.)

Security Properties:
  - CSPRNG: Uses Python's `secrets` module (backed by the OS CSPRNG) rather than
    `random` to generate 256-bit keys and high-entropy passwords.
  - Atomic Creation & Strict Permissions: Uses `os.open()` with `O_CREAT | O_EXCL`
    and mode `0o600` (owner read/write only) so `.env` is never world-readable
    even for a fraction of a second (prevents TOCTOU permission race conditions)
    and never silently overwrites an existing `.env` file.
  - Least-Privilege DB Split: Generates separate `ADMIN_DB_PASS` (schema owner,
    used only at boot by `scripts/bootstrap_db.py`) and `APP_DB_PASS` (DML-only
    runtime role `cyberdesk_app`).
"""
import os
import secrets
from pathlib import Path

# Target `.env` in the repository root (listed in `.gitignore` so secrets are never committed).
path = Path(__file__).resolve().parent / '.env'

try:
    # Atomically create `.env` with chmod 0600 (rw-------):
    #   - O_WRONLY : Open for writing only.
    #   - O_CREAT  : Create the file if it does not exist.
    #   - O_EXCL   : Fail with FileExistsError if it already exists (no silent overwrite).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    print('Plik .env już istnieje — usuń go, aby wygenerować nowe hasła (ADMIN i APP).')
else:
    # Wrap the raw OS file descriptor in a standard Python file object so it closes cleanly.
    with os.fdopen(fd, 'w') as handle:
        handle.write(
            # 32 random bytes -> 64 hex chars (256 bits of entropy) for Flask session signing.
            f'SECRET_KEY={secrets.token_hex(32)}\n'
            # 32 random bytes -> URL-safe base64 (~43 chars, no shell-breaking quotes/spaces).
            f'ADMIN_DB_PASS={secrets.token_urlsafe(32)}\n'
            f'APP_DB_PASS={secrets.token_urlsafe(32)}\n'
            # Local defaults: seed demo accounts/reports and allow cookies over plain HTTP.
            'DEMO_MODE=1\nCOOKIE_SECURE=0\n'
        )
    print('Utworzono konfigurację. Uruchom: docker compose up --build')
