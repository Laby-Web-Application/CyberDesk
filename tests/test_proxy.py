"""Reverse-proxy security tests verifying CyberDesk behavior behind AWS ALB (`TRUST_PROXY=1`).

Used by: CI (`pytest` in `.github/workflows/ci.yml`) and local developer testing.

Why these tests matter:
  In AWS, the Application Load Balancer terminates TLS (HTTPS) and forwards
  plain HTTP (port 5000) to EC2, attaching `X-Forwarded-For` and
  `X-Forwarded-Proto`. When `TRUST_PROXY=1`, `app.py` wraps WSGI with
  `ProxyFix(x_for=1, x_proto=1)` so Flask sees the real client IP and HTTPS
  scheme. Conversely, when `TRUST_PROXY` is unset (e.g., local Docker Compose
  with no reverse proxy), Flask MUST ignore those headers so clients cannot
  spoof their IP or protocol.

What is verified:
  1. HSTS header is emitted when the ALB terminates TLS (`X-Forwarded-Proto: https`).
  2. Spoofed `X-Forwarded-*` headers are ignored when `TRUST_PROXY` is disabled.
  3. Brute-force login lockouts (HTTP 429) are isolated per client IP behind the
     ALB rather than locking out every user sharing the load balancer's private IP.
"""
import os
import sys
from pathlib import Path

# ------------------------------------------------------------------------------
# TEST ENVIRONMENT SETUP (Must Run BEFORE Importing `app`)
# ------------------------------------------------------------------------------
# Force SQLite mode before `app.py` executes `create_app()` at import time so
# pytest runs without requiring a live PostgreSQL server.
os.environ.setdefault('APP_DB', 'sqlite')

# Add the project root to `sys.path` so `from app import ...` works regardless
# of which working directory `pytest` is invoked from.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app, init_db  # noqa: E402


def make_app(tmp_path, monkeypatch, trust_proxy):
    """Build an isolated Flask app + SQLite DB with `TRUST_PROXY` toggled on or off.

    Uses pytest's `monkeypatch` fixture so environment variable changes are
    automatically reverted after each test, and `tmp_path` so every test gets
    a clean, disposable SQLite database.
    """
    if trust_proxy:
        monkeypatch.setenv('TRUST_PROXY', '1')
    else:
        monkeypatch.delenv('TRUST_PROXY', raising=False)
    app = create_app({'TESTING': True, 'SECRET_KEY': 'test-secret-only', 'DB_ENGINE': 'sqlite',
                      'SQLITE_PATH': str(tmp_path / 'proxy.db')})
    with app.app_context():
        init_db()
    return app


def test_hsts_sent_when_alb_terminates_tls(tmp_path, monkeypatch):
    """With `TRUST_PROXY=1`, `X-Forwarded-Proto: https` makes `request.is_secure` True
    so `security_headers()` attaches the 1-year `Strict-Transport-Security` header.
    """
    client = make_app(tmp_path, monkeypatch, True).test_client()
    response = client.get('/login', headers={'X-Forwarded-Proto': 'https'})
    assert response.headers.get('Strict-Transport-Security') == 'max-age=31536000; includeSubDomains'


def test_forwarded_headers_ignored_without_trusted_proxy(tmp_path, monkeypatch):
    """Without `TRUST_PROXY=1`, `ProxyFix` is not installed—so a client sending a
    forged `X-Forwarded-Proto: https` header cannot trick Flask into thinking the
    connection is HTTPS (preventing header spoofing on direct-access setups).
    """
    client = make_app(tmp_path, monkeypatch, False).test_client()
    response = client.get('/login', headers={'X-Forwarded-Proto': 'https'})
    assert 'Strict-Transport-Security' not in response.headers


def test_login_lockout_is_per_client_behind_proxy(tmp_path, monkeypatch):
    """With `TRUST_PROXY=1`, `ProxyFix` extracts the real client IP from
    `X-Forwarded-For` so one attacker triggering HTTP 429 does not DoS other
    legitimate users arriving through the same ALB.
    """
    app = make_app(tmp_path, monkeypatch, True)

    def failed_login(client, ip):
        """Fetch a valid CSRF token and submit a bad login from the given spoofed ALB client IP."""
        headers = {'X-Forwarded-For': ip}
        client.get('/login', headers=headers)
        with client.session_transaction() as sess:
            token = sess['_csrf']
        return client.post('/login', headers=headers,
                           data={'csrf_token': token, 'username': 'nobody', 'password': 'wrong'}).status_code

    # RFC 5737 documentation IP (`203.0.113.7`) exceeds the 5-attempt threshold -> HTTP 429.
    attacker = app.test_client()
    codes = [failed_login(attacker, '203.0.113.7') for _ in range(8)]
    assert 429 in codes, codes

    # A different client (`198.51.100.9`) behind the same ALB must not inherit the attacker's lockout.
    assert failed_login(app.test_client(), '198.51.100.9') == 401
