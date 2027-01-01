"""Functional and security test suite for CyberDesk (auth, RBAC, IDOR, CSRF, XSS, SQLi, sessions).

Used by: CI (`pytest` in `.github/workflows/ci.yml`) and local developer testing.

Execution Model:
  Every test receives a fresh, isolated Flask app (`create_app`) backed by a
  disposable SQLite database in pytest's `tmp_path`, pre-seeded with the 2 demo
  accounts (`admin`, `user`) and 4 sample reports (3 approved, 1 pending).

Security Domains Covered:
  - Authentication & Brute Force : Password hashing, mass-assignment defense,
    input validation, case-insensitive uniqueness, timing/SQLi resistance, and
    dual-bucket HTTP 429 rate limiting.
  - Session & CSRF Protection    : Session/CSRF rotation on login, cookie flags
    (`HttpOnly`, `SameSite=Lax`), POST-only logout, live DB role lookup,
    server-side session tracking, IP/UA anomaly auditing, and remote kill-switch.
  - Authorization & IDOR         : Pending report isolation (HTTP 404), ownership
    enforcement on edits/deletes, admin-only moderation, and re-moderation on edit.
  - Input/Output Hardening       : Stored XSS escaping, HTTP security headers,
    `Cache-Control: no-store`, custom error pages, and idempotent DB init.
"""
import os
import sys
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from werkzeug.security import check_password_hash

# ------------------------------------------------------------------------------
# TEST ENVIRONMENT SETUP (Must Run BEFORE Importing `app`)
# ------------------------------------------------------------------------------
# Force SQLite mode before `app.py` executes `create_app()` at import time so
# pytest runs without requiring a live PostgreSQL server.
os.environ.setdefault('APP_DB', 'sqlite')
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app, database, init_db, seed_demo  # noqa: E402


# ==============================================================================
# 1. FIXTURES & REQUEST HELPERS
# ==============================================================================

@pytest.fixture
def app(tmp_path):
    """Create an isolated Flask app with a fresh, seeded SQLite DB per test."""
    app = create_app({
        'TESTING': True,
        'SECRET_KEY': 'test-secret-only',
        'DB_ENGINE': 'sqlite',
        'SQLITE_PATH': str(tmp_path / 'test.db'),
        'DEMO_MODE': True,
    })
    with app.app_context():
        init_db()
        seed_demo()
    return app


@pytest.fixture
def client(app):
    """Return a Flask test client with its own isolated cookie jar."""
    return app.test_client()


def token(client, path='/login'):
    """Fetch a valid anti-CSRF token from an HTML form (or directly from the session)."""
    html = client.get(path)
    field = BeautifulSoup(html.data, 'html.parser').find('input', {'name': 'csrf_token'})
    if field:
        return field['value']
    with client.session_transaction() as sess:
        return sess.get('_csrf', '')


def post(client, path, data=None):
    """Send an HTTP POST request with the client's current valid CSRF token attached."""
    with client.session_transaction() as sess:
        csrf = sess.get('_csrf')
    if not csrf:
        csrf = token(client)
    return client.post(path, data={'csrf_token': csrf, **(data or {})})


def login(client, name='user', password='CyberDeskUser!2026'):
    """Helper to submit the `/login` form (defaults to the seeded regular `user`)."""
    return post(client, '/login', {'username': name, 'password': password})


def register(client, name='alice', password='LongPassword!2026', **extra):
    """Helper to submit `/register` (accepts `**extra` to test mass-assignment attacks)."""
    return post(client, '/register', {'username': name, 'password': password, 'confirm_password': password, **extra})


# ==============================================================================
# 2. PUBLIC VISIBILITY, REGISTRATION & AUTHENTICATION SECURITY
# ==============================================================================

def test_public_and_hidden_reports(client):
    """Anonymous visitors can view approved reports (#1) but receive 404 for pending ones (#4)."""
    assert client.get('/').status_code == 200
    assert client.get('/reports/1').status_code == 200
    assert client.get('/reports/4').status_code == 404
    assert 'CVE-2026-35189' not in client.get('/').text


def test_registration_hash_and_fixed_user_role(app, client):
    """Registration hashes passwords (never plaintext) and ignores injected `role=admin` fields."""
    assert register(client, role='admin').status_code == 302
    with app.app_context(), database() as db:
        user = db.one('SELECT * FROM users WHERE username=%s', ('alice',))
    assert user['role'] == 'user'
    assert user['password'] != 'LongPassword!2026'
    assert check_password_hash(user['password'], 'LongPassword!2026')
    assert login(client, 'alice', 'LongPassword!2026').status_code == 302


@pytest.mark.parametrize('name,password', [
    ('aa', 'LongPassword!2026'),        # Username too short (< 3 chars)
    ('bad name', 'LongPassword!2026'),  # Invalid space character
    ('valid', 'short'),                 # Password too short (< 10 chars)
    ('valid', 'lowercase1!only'),       # Missing uppercase letter
    ('valid', 'UPPERCASE1!ONLY'),       # Missing lowercase letter
    ('valid', 'NoDigitsHere!!'),        # Missing digit
    ('valid', 'NoSpecialChar123'),      # Missing special character
])
def test_registration_validation(client, name, password):
    """Server-side validation rejects invalid usernames, short passwords, and weak passwords with HTTP 400."""
    assert register(client, name, password).status_code == 400


def test_duplicate_case_insensitive_registration(client):
    """Functional index `users_username_lower` blocks case-variant duplicate registrations."""
    assert register(client, 'Alice').status_code == 302
    assert register(client, 'ALICE').status_code == 400


def test_missing_and_wrong_csrf(client):
    """POST requests with missing, forged, or non-ASCII CSRF tokens are rejected with HTTP 400."""
    assert client.post('/login', data={'username': 'user', 'password': 'CyberDeskUser!2026'}).status_code == 400
    token(client)
    assert client.post('/register', data={'csrf_token': 'invalid'}).status_code == 400
    assert client.post('/register', data={'csrf_token': 'ąęć'}).status_code == 400


def test_login_rotation_logout_and_cookie_flags(client):
    """Login rotates the CSRF token, omits `role` from cookies, sets HttpOnly/SameSite, and enforces POST logout."""
    old = token(client)
    response = login(client)
    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert sess['user_id']
        assert sess['_csrf'] != old
        assert 'role' not in sess
    cookie = response.headers.get('Set-Cookie', '')
    assert 'HttpOnly' in cookie and 'SameSite=Lax' in cookie
    assert client.get('/logout').status_code == 405
    assert post(client, '/logout').status_code == 302
    assert client.get('/my-reports').status_code == 302


def test_login_rate_limit(app, client):
    """5 consecutive bad passwords trigger HTTP 429 with `Retry-After`; clearing the window restores login."""
    for _ in range(5):
        assert login(client, password='wrong').status_code == 401
    response = login(client)
    assert response.status_code == 429 and int(response.headers['Retry-After']) > 0
    with app.app_context(), database() as db:
        db.execute('UPDATE login_attempts SET blocked_until=0,last_attempt=0')
    assert login(client).status_code == 302


def test_sql_injection_is_not_login(client):
    """Classic SQLi payload in username is bound as a parameter and fails authentication (HTTP 401)."""
    assert login(client, "' OR 1=1 --", 'anything').status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get('user_id')


# ==============================================================================
# 3. REPORT WORKFLOW, IDOR PROTECTION & RBAC MODERATION
# ==============================================================================

def test_create_and_view_own_pending(app, client):
    """New user reports ignore mass-assigned fields (`approved`/`author`/`status`) and stay hidden from others."""
    login(client)
    response = post(client, '/add_report', {
        'title': 'Nowe zgłoszenie',
        'description': 'Wystarczająco dokładny opis problemu.',
        'severity': 'Wysoka',
        'approved': 'true',
        'author': 'admin',
        'status': 'Naprawione',
    })
    assert response.status_code == 302
    path = response.headers['Location']
    assert client.get(path).status_code == 200
    with app.app_context(), database() as db:
        report = db.one('SELECT * FROM reports ORDER BY id DESC LIMIT 1')
    assert report['author'] == 'user' and not report['approved'] and report['status'] == 'Nowe'
    assert 'Nowe zgłoszenie' in client.get('/my-reports').text
    table = BeautifulSoup(client.get('/').data, 'html.parser').select_one('.reports-table')
    assert 'Nowe zgłoszenie' not in table.get_text()
    # IDOR check: another unauthenticated/different client gets 404 for the pending report.
    other = app.test_client()
    assert other.get(path).status_code == 404


@pytest.mark.parametrize('data', [
    {'title': '', 'description': 'Opis prawidłowej długości', 'severity': 'Wysoka'},      # Empty title
    {'title': 'Test', 'description': 'x', 'severity': 'Niska'},                           # Description < 10 chars
    {'title': 'Test', 'description': 'Opis prawidłowej długości', 'severity': 'Nieznana'},  # Severity not in allowlist
])
def test_report_server_validation(client, data):
    """Server-side `report_values()` rejects malformed titles, descriptions, and severities with HTTP 400."""
    login(client)
    assert post(client, '/add_report', data).status_code == 400


def test_user_cannot_edit_others_or_moderate(app, client):
    """Regular users receive HTTP 403 when attempting to edit others' reports or call any admin endpoint."""
    login(client)
    payload = {'title': 'Zmieniony tytuł', 'description': 'Wystarczająco długi opis.', 'severity': 'Niska'}
    assert client.get('/reports/1/edit').status_code == 403
    assert post(client, '/reports/1/edit', payload).status_code == 403
    for path in ['/approve/4', '/delete/1', '/reports/1/status']:
        assert post(client, path, {'status': 'Naprawione'}).status_code == 403
    assert client.get('/admin').status_code == 403
    assert client.get('/admin/audit').status_code == 403
    with app.app_context(), database() as db:
        assert db.one('SELECT title FROM reports WHERE id=1')['title'] != 'Zmieniony tytuł'


def test_hidden_report_no_access_by_id(app, client):
    """IDOR check: another logged-in user (`alice`) gets 404 when viewing, commenting on, or editing `user`'s pending report."""
    register(client)
    login(client, 'alice', 'LongPassword!2026')
    assert client.get('/reports/4').status_code == 404
    assert post(client, '/comment/4', {'content': 'Unauthorized'}).status_code == 404
    assert client.get('/reports/4/edit').status_code == 404


def test_edit_requires_reapproval(app, client):
    """Editing an already-approved report as a regular user resets `approved=False` and `status='Nowe'`."""
    login(client)
    assert post(client, '/reports/2/edit', {
        'title': 'Zaktualizowany tytuł',
        'description': 'Nowy opis o prawidłowej długości.',
        'severity': 'Średnia',
    }).status_code == 302
    with app.app_context(), database() as db:
        report = db.one('SELECT * FROM reports WHERE id=2')
    assert not report['approved'] and report['status'] == 'Nowe'
    assert client.get('/reports/2').status_code == 200
    assert 'Zaktualizowany tytuł' not in client.get('/').text


def test_admin_approval_status_edit_and_audit(app, client):
    """Admin can approve pending reports, transition valid statuses, reject invalid ones, edit, and view audit logs."""
    login(client, 'admin', 'CyberDeskAdmin!2026')
    assert client.get('/admin').status_code == 200
    assert 'CVE-2026-35189' in client.get('/admin').text
    assert post(client, '/approve/4').status_code == 302
    for status in ['W trakcie analizy', 'Naprawione']:
        assert post(client, '/reports/4/status', {'status': status}).status_code == 302
    assert post(client, '/reports/4/status', {'status': 'Wrong'}).status_code == 400
    assert post(client, '/reports/4/edit', {
        'title': 'Poprawiony przez admina',
        'description': 'Opis poprawiony przez administratora.',
        'severity': 'Niska',
    }).status_code == 302
    with app.app_context(), database() as db:
        report = db.one('SELECT * FROM reports WHERE id=4')
    assert report['approved'] and report['status'] == 'Naprawione'
    assert 'Status changed' in client.get('/admin/audit').text


# ==============================================================================
# 4. COMMENTS, STORED XSS, SEARCH/PAGINATION & SECURITY HEADERS
# ==============================================================================

def test_comments_escaping_authorization_and_cascade(app, client):
    """Comments are HTML-escaped (XSS defense), delete-protected by ownership/admin, and cascade-deleted with their report."""
    login(client)
    payload = '<script>alert("xss")</script>'
    assert post(client, '/comment/1', {'content': payload}).status_code == 302
    page = client.get('/reports/1').text
    assert payload not in page and '&lt;script&gt;' in page
    with app.app_context(), database() as db:
        cid = db.one('SELECT id FROM comments ORDER BY id DESC LIMIT 1')['id']
    # Another regular user (`alice`) cannot delete `user`'s comment.
    post(client, '/logout')
    register(client)
    login(client, 'alice', 'LongPassword!2026')
    assert post(client, f'/comments/{cid}/delete').status_code == 403
    # Admin can delete both the comment and the parent report (cascading remaining comments + logging audit event).
    post(client, '/logout')
    login(client, 'admin', 'CyberDeskAdmin!2026')
    assert post(client, f'/comments/{cid}/delete').status_code == 302
    assert post(client, '/delete/1').status_code == 302
    with app.app_context(), database() as db:
        assert db.one('SELECT COUNT(*) AS n FROM comments WHERE report_id=1')['n'] == 0
        assert db.one("SELECT COUNT(*) AS n FROM audit_events WHERE event='Usunięto zgłoszenie'")['n'] == 1


def test_pending_cannot_be_commented_and_empty_rejected(client):
    """Unapproved reports reject comments (403), and whitespace-only comments are rejected (400)."""
    login(client)
    assert post(client, '/comment/4', {'content': 'Komentarz'}).status_code == 403
    assert post(client, '/comment/1', {'content': '  '}).status_code == 400


def test_stored_xss_in_title_and_description(app, client):
    """Jinja2 auto-escaping neutralizes `<script>` and `<img onerror>` payloads in report titles and descriptions."""
    login(client, 'admin', 'CyberDeskAdmin!2026')
    response = post(client, '/add_report', {
        'title': '<img src=x onerror=alert(1)>',
        'description': '<script>alert("xss")</script>',
        'severity': 'Krytyczna',
    })
    page = client.get(response.headers['Location']).text
    assert '<script>alert(' not in page and '<img src=x' not in page
    assert '&lt;script&gt;' in page and '&lt;img' in page


def test_filters_and_pagination(app, client):
    """Severity, status, SQLi-safe search (`q`), and pagination (including invalid `?page=abc`) work cleanly."""
    assert 'CVE-2026-142748' in client.get('/?severity=Krytyczna').text
    assert 'CVE-2026-105519' not in client.get('/?severity=Krytyczna').text
    assert 'CVE-2026-42772' in client.get('/?status=Naprawione').text
    assert 'CVE-2026-105519' in client.get('/?q=Forms').text
    assert client.get('/?q=%27%20OR%201=1--').status_code == 200
    assert 'page 1 of 2' in client.get('/').text
    assert 'page 2 of 2' in client.get('/?page=2').text
    assert client.get('/?page=abc').status_code == 200


def test_sessions_cannot_supply_admin_role(app, client):
    """Role is always read live from the database—tampering with `session['role']` fails, and DB changes apply immediately."""
    login(client)
    with client.session_transaction() as sess:
        sess['role'] = 'admin'
    assert client.get('/admin').status_code == 403
    # Live role changes in the database take effect on the very next request.
    with app.app_context(), database() as db:
        db.execute("UPDATE users SET role='admin' WHERE username='user'")
    assert client.get('/admin').status_code == 200


def test_headers_error_pages_and_post_csrf(app, client):
    """All L7 security headers, `Cache-Control: no-store`, `/health`, 404 handling, and global POST CSRF checks are enforced."""
    response = client.get('/')
    for header in [
        'Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options',
        'Referrer-Policy', 'Permissions-Policy', 'Cross-Origin-Opener-Policy',
        'Cross-Origin-Resource-Policy',
    ]:
        assert header in response.headers
    assert response.headers['Cache-Control'] == 'no-store'
    assert client.get('/missing').status_code == 404
    assert client.get('/health').json == {'status': 'ok'}
    login(client, 'admin', 'CyberDeskAdmin!2026')
    for path in ['/approve/4', '/delete/1', '/reports/1/status', '/comment/1', '/logout']:
        assert client.post(path, data={}).status_code == 400


def test_idempotent_database_init(app, client):
    """Calling `init_db()` and `seed_demo()` multiple times never duplicates users or sample reports,
    and extra demo author accounts cannot be logged into."""
    with app.app_context():
        init_db()
        init_db()
        seed_demo()
        with database() as db:
            assert db.one('SELECT COUNT(*) AS n FROM users')['n'] == 7
            assert db.one('SELECT COUNT(*) AS n FROM reports')['n'] == 20
    # Extra demo author accounts are non-loginable (random unrecoverable hash).
    assert login(client, 'elena.kovacs', 'CyberDeskUser!2026').status_code == 401
    assert login(client, 'marcus.chen', '').status_code == 401


def test_session_monitoring_revocation_and_anomaly(app, client):
    """Verify server-side session tracking, IP/UA anomaly auditing, and remote kill-switch."""
    # 1. User logs in and can view their active session on `/sessions`.
    login(client)
    assert client.get('/sessions').status_code == 200
    with client.session_transaction() as sess:
        sid = sess['sid']

    # 2. Reusing the session cookie with a different User-Agent (and then a different IP)
    #    triggers distinct, actionable audit log details instead of a misleading `IP -> IP`.
    assert client.get('/my-reports', headers={'User-Agent': 'EvilBot/1.0'}).status_code == 200
    assert client.get('/my-reports', headers={'User-Agent': 'EvilBot/1.0'}, environ_base={'REMOTE_ADDR': '198.51.100.7'}).status_code == 200

    # 3. Admin remotely revokes the user's session via the kill-switch endpoint.
    admin_client = app.test_client()
    login(admin_client, 'admin', 'CyberDeskAdmin!2026')
    assert post(admin_client, f'/sessions/{sid}/revoke').status_code == 302

    # 4. The revoked cookie is immediately rejected (redirected to `/login`)
    #    and both anomaly details (UA-only and IP-only) are visible in the audit log.
    assert client.get('/my-reports').status_code == 302
    audit_text = admin_client.get('/admin/audit').text
    assert 'Session IP/UA changed' in audit_text
    assert 'UA:' in audit_text and 'EvilBot/1.0' in audit_text
    assert 'IP: 127.0.0.1 -&gt; 198.51.100.7' in audit_text


def test_default_english_and_polish_language_toggle(client):
    """App defaults to English, toggles to Polish via POST /language, and persists across login/logout."""
    home_en = client.get('/')
    assert home_en.status_code == 200
    assert '<html lang="en">' in home_en.text
    assert 'Report Center' in home_en.text
    assert 'Critical' in home_en.text

    # Switch to Polish and verify redirect back to the requested relative path + hardened cookie flags.
    res_pl = post(client, '/language', {'lang': 'pl', 'next': '/?severity=Krytyczna'})
    assert res_pl.status_code == 302
    assert res_pl.headers['Location'].endswith('/?severity=Krytyczna')
    cookie = res_pl.headers.get('Set-Cookie', '')
    assert 'cyberdesk_lang=pl' in cookie and 'HttpOnly' in cookie and 'SameSite=Lax' in cookie

    home_pl = client.get('/')
    assert '<html lang="pl">' in home_pl.text
    assert 'Centrum zgłoszeń' in home_pl.text
    assert 'Krytyczna' in home_pl.text

    # Language preference survives login() and logout() even though both call session.clear().
    assert login(client).status_code == 302
    assert '<html lang="pl">' in client.get('/my-reports').text
    assert post(client, '/logout').status_code == 302
    assert '<html lang="pl">' in client.get('/').text

    # Switch back to English.
    res_en = post(client, '/language', {'lang': 'en', 'next': '/'})
    assert res_en.status_code == 302
    assert '<html lang="en">' in client.get('/').text


def test_language_toggle_security_csrf_validation_and_open_redirect(client):
    """POST /language enforces CSRF, rejects invalid language codes, and blocks open redirects."""
    assert client.post('/language', data={'lang': 'pl'}).status_code == 400
    assert post(client, '/language', {'lang': 'de'}).status_code == 400
    for evil_next in ('https://evil.example', '//evil.example/phish', '/\\evil.example'):
        res = post(client, '/language', {'lang': 'pl', 'next': evil_next})
        assert res.status_code == 302
        assert res.headers['Location'] == '/'


def test_revoke_all_other_sessions_user_scope(app, client):
    """Regular user bulk kill-switch revokes only their own other sessions and keeps current session."""
    # Unauthenticated request is redirected to login; missing CSRF is rejected with 400.
    assert client.post('/sessions/revoke-all').status_code == 400
    assert post(client, '/sessions/revoke-all').status_code == 302

    # Sign in the same regular user on two browsers, plus an admin on a third browser.
    assert login(client).status_code == 302
    user_second = app.test_client()
    assert login(user_second).status_code == 302
    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302

    # Active button is rendered on /sessions when another session exists.
    sessions_html = client.get('/sessions').text
    assert 'Terminate all other sessions' in sessions_html
    assert 'disabled title="No other active sessions to terminate"' not in sessions_html

    # Regular user revokes all their other sessions.
    res = post(client, '/sessions/revoke-all')
    assert res.status_code == 302
    assert res.headers['Location'].endswith('/sessions')

    # Current session stays signed in (now with button disabled), second user session is revoked,
    # and the admin's session is unaffected.
    after_html = client.get('/sessions').text
    assert 'Terminated 1 other active session(s).' in after_html
    assert 'disabled title="No other active sessions to terminate"' in after_html
    assert user_second.get('/my-reports').status_code == 302
    assert admin_client.get('/sessions').status_code == 200

    # Calling revoke-all when no other sessions remain succeeds gracefully.
    assert post(client, '/sessions/revoke-all').status_code == 302
    assert 'No other active sessions to terminate.' in client.get('/sessions').text


def test_revoke_all_other_sessions_admin_scope(app, client):
    """Admin bulk kill-switch revokes all other users' and own other sessions while keeping current session."""
    assert login(client).status_code == 302
    admin_primary = app.test_client()
    assert login(admin_primary, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    admin_secondary = app.test_client()
    assert login(admin_secondary, 'admin', 'CyberDeskAdmin!2026').status_code == 302

    res = post(admin_primary, '/sessions/revoke-all')
    assert res.status_code == 302

    # Both the regular user and admin's secondary session are immediately revoked.
    assert client.get('/my-reports').status_code == 302
    assert admin_secondary.get('/my-reports').status_code == 302

    # Admin's current session stays active and the bulk revocation is logged in the audit trail.
    audit_page = admin_primary.get('/admin/audit')
    assert audit_page.status_code == 200
    assert 'All other sessions revoked' in audit_page.text
    assert '2 (all users)' in audit_page.text


def test_session_server_side_idle_and_absolute_expiration(app, client):
    """Server-side idle and absolute timeouts invalidate sessions, hide them from /sessions, and exclude them from revoke-all."""
    # 1. Sign in user on two sessions (one will expire via idle TTL, one via absolute TTL) + admin to observe.
    assert login(client).status_code == 302
    with client.session_transaction() as sess:
        idle_sid = sess['sid']

    abs_client = app.test_client()
    assert login(abs_client).status_code == 302
    with abs_client.session_transaction() as sess:
        abs_sid = sess['sid']

    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302

    # Backdate `last_seen` beyond idle TTL (2h) on `idle_sid`, and `created_at` beyond absolute TTL (24h) on `abs_sid`.
    with app.app_context(), database() as db:
        db.execute("UPDATE user_sessions SET last_seen='2020-01-01 00:00:00' WHERE id=%s", (idle_sid,))
        db.execute("UPDATE user_sessions SET created_at='2020-01-01 00:00:00' WHERE id=%s", (abs_sid,))

    # 2. Both expired sessions are immediately rejected and their cookies cleared.
    assert client.get('/my-reports').status_code == 302
    with client.session_transaction() as sess:
        assert 'user_id' not in sess and 'sid' not in sess

    assert abs_client.get('/my-reports').status_code == 302
    with abs_client.session_transaction() as sess:
        assert 'user_id' not in sess and 'sid' not in sess

    # 3. Admin's /sessions list hides both expired sessions, and revoke-all reports none to terminate.
    sessions_html = admin_client.get('/sessions').text
    assert 'disabled title="No other active sessions to terminate"' in sessions_html
    assert post(admin_client, '/sessions/revoke-all').status_code == 302
    assert 'No other active sessions to terminate.' in admin_client.get('/sessions').text


def test_stale_session_pruning_on_login(app, client, monkeypatch):
    """Probabilistic pruning on login removes revoked and expired rows while keeping active sessions."""
    # Create an active session, a revoked session, an idle-expired session, and an absolute-expired session.
    active_client = app.test_client()
    assert login(active_client).status_code == 302
    with active_client.session_transaction() as sess:
        active_sid = sess['sid']

    revoked_client = app.test_client()
    assert login(revoked_client).status_code == 302
    with revoked_client.session_transaction() as sess:
        revoked_sid = sess['sid']
    assert post(revoked_client, '/logout').status_code == 302

    idle_client = app.test_client()
    assert login(idle_client).status_code == 302
    with idle_client.session_transaction() as sess:
        idle_sid = sess['sid']

    abs_client = app.test_client()
    assert login(abs_client).status_code == 302
    with abs_client.session_transaction() as sess:
        abs_sid = sess['sid']

    with app.app_context(), database() as db:
        db.execute("UPDATE user_sessions SET last_seen='2020-01-01 00:00:00' WHERE id=%s", (idle_sid,))
        db.execute("UPDATE user_sessions SET created_at='2020-01-01 00:00:00' WHERE id=%s", (abs_sid,))

    # Force probabilistic pruning to fire on the next login attempt.
    monkeypatch.setattr('app.secrets.randbelow', lambda _n: 0)
    assert login(client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    with client.session_transaction() as sess:
        new_admin_sid = sess['sid']

    with app.app_context(), database() as db:
        remaining = {row['id'] for row in db.all('SELECT id FROM user_sessions')}
    assert remaining == {active_sid, new_admin_sid}
    assert revoked_sid not in remaining and idle_sid not in remaining and abs_sid not in remaining


def test_change_password_validation_session_invalidation_and_audit(app, client):
    """Self-service password change enforces auth/CSRF/validation, revokes other sessions, rotates CSRF, and audits."""
    # Unauthenticated access is blocked; missing CSRF on POST returns 400.
    assert client.get('/account/password').status_code == 302
    assert client.post('/account/password', data={}).status_code == 400

    # Sign in regular user on two devices, plus admin on a separate client.
    assert login(client).status_code == 302
    other_device = app.test_client()
    assert login(other_device).status_code == 302
    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302

    assert client.get('/account/password').status_code == 200
    with client.session_transaction() as sess:
        old_csrf = sess['_csrf']

    # Validation failures return HTTP 400 without changing the password or revoking other sessions.
    for payload in (
        {'current_password': 'WrongPassword!1', 'new_password': 'NewStrongPass!2026', 'confirm_password': 'NewStrongPass!2026'},
        {'current_password': 'CyberDeskUser!2026', 'new_password': 'short', 'confirm_password': 'short'},
        {'current_password': 'CyberDeskUser!2026', 'new_password': 'WeakPassword1234', 'confirm_password': 'WeakPassword1234'},
        {'current_password': 'CyberDeskUser!2026', 'new_password': 'NewStrongPass!2026', 'confirm_password': 'DifferentPass!2026'},
        {'current_password': 'CyberDeskUser!2026', 'new_password': 'CyberDeskUser!2026', 'confirm_password': 'CyberDeskUser!2026'},
    ):
        assert post(client, '/account/password', payload).status_code == 400
    assert other_device.get('/my-reports').status_code == 200

    # Valid password change succeeds, redirects to /sessions, rotates CSRF, and revokes other_device only.
    res = post(client, '/account/password', {
        'current_password': 'CyberDeskUser!2026',
        'new_password': 'NewStrongPass!2026',
        'confirm_password': 'NewStrongPass!2026',
    })
    assert res.status_code == 302
    assert res.headers['Location'].endswith('/sessions')

    with client.session_transaction() as sess:
        assert sess['_csrf'] != old_csrf

    # Current session stays signed in, other_device is immediately revoked, admin is unaffected.
    sessions_html = client.get('/sessions').text
    assert 'Password updated. Terminated 1 other active session(s).' in sessions_html
    assert other_device.get('/my-reports').status_code == 302
    assert admin_client.get('/sessions').status_code == 200

    # Old password no longer authenticates; new password does.
    fresh_client = app.test_client()
    assert login(fresh_client, 'user', 'CyberDeskUser!2026').status_code == 401
    assert login(fresh_client, 'user', 'NewStrongPass!2026').status_code == 302

    # Audit log records the password change.
    assert 'Password changed' in admin_client.get('/admin/audit').text


def test_registration_rate_limit(app, client):
    """10 registration attempts per IP trigger HTTP 429 with `Retry-After` and an audit event; clearing restores registration."""
    for _ in range(10):
        assert register(client, 'aa', 'short').status_code == 400

    # 11th attempt (even with valid credentials) is locked out before creating the account.
    locked = register(client, 'newuser', 'LongPassword!2026')
    assert locked.status_code == 429 and int(locked.headers['Retry-After']) > 0
    with app.app_context(), database() as db:
        assert db.one('SELECT id FROM users WHERE username=%s', ('newuser',)) is None
        assert db.one("SELECT COUNT(*) AS n FROM audit_events WHERE event='Blokada rejestracji'")['n'] == 1

    # Clearing the rate-limit window restores registration.
    with app.app_context(), database() as db:
        db.execute('UPDATE login_attempts SET blocked_until=0,last_attempt=0')
    assert register(client, 'newuser', 'LongPassword!2026').status_code == 302


def test_audit_registration_and_forbidden_access(app, client):
    """Account creation and HTTP 403 authorization failures are recorded in `audit_events`."""
    assert register(client, 'audituser', 'LongPassword!2026').status_code == 302
    assert login(client, 'audituser', 'LongPassword!2026').status_code == 302
    assert client.get('/admin').status_code == 403

    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    audit_text = admin_client.get('/admin/audit').text
    assert 'Account created' in audit_text
    assert 'Access denied' in audit_text
    assert 'GET /admin' in audit_text


def test_revoke_session_idor_404_and_self_revoke(app, client):
    """Revoking another user's session returns 404 (not 403), and revoking one's own session redirects cleanly to /login."""
    assert login(client).status_code == 302
    with client.session_transaction() as sess:
        user_sid = sess['sid']

    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    with admin_client.session_transaction() as sess:
        admin_sid = sess['sid']

    # Non-admin probing admin's session ID receives 404, leaving admin signed in.
    assert post(client, f'/sessions/{admin_sid}/revoke').status_code == 404
    assert admin_client.get('/admin').status_code == 200

    # Revoking own current session clears cookie and redirects directly to /login.
    res = post(client, f'/sessions/{user_sid}/revoke')
    assert res.status_code == 302
    assert res.headers['Location'].endswith('/login')
    with client.session_transaction() as sess:
        assert 'user_id' not in sess and 'sid' not in sess


def test_search_like_wildcards_escaped(client):
    """Literal `%` and `_` in search queries are escaped instead of acting as SQL LIKE wildcards."""
    res_pct = client.get('/?q=%25')
    assert res_pct.status_code == 200
    assert 'Total reports: 0' in res_pct.text
    assert 'CVE-2026-142748' not in res_pct.text


def test_per_request_db_connection_reuse(app, client, monkeypatch):
    """An authenticated request opens only one DB connection (shared between `protect_request` and the route)."""
    assert login(client).status_code == 302

    import app as app_module
    original_open = app_module._open_db_connection
    calls = []

    def counting_open(local):
        calls.append(local)
        return original_open(local)

    monkeypatch.setattr(app_module, '_open_db_connection', counting_open)
    assert client.get('/my-reports').status_code == 200
    assert len(calls) == 1


def test_audit_log_filtering_and_pagination(app, client):
    """Admin audit log supports event-type filtering, actor/detail search (with wildcard escaping), and pagination."""
    assert login(client, 'admin', 'CyberDeskAdmin!2026').status_code == 302

    # Seed 30 synthetic audit events across two event types to span 2 pages (25 per page).
    with app.app_context(), database() as db:
        for i in range(26):
            db.execute(
                "INSERT INTO audit_events (actor, event, detail) VALUES (%s, %s, %s)",
                ('botuser', 'Nieudane logowanie', f'IP: 198.51.100.{i}'),
            )
        db.execute(
            "INSERT INTO audit_events (actor, event, detail) VALUES (%s, %s, %s)",
            ('alice', 'Zmieniono hasło', 'IP: 203.0.113.9'),
        )

    # Pagination: 28 total events (1 admin login + 26 failed logins + 1 password change) -> 2 pages.
    p1 = client.get('/admin/audit')
    assert p1.status_code == 200 and 'page 1 of 2' in p1.text
    p2 = client.get('/admin/audit?page=2')
    assert p2.status_code == 200 and 'page 2 of 2' in p2.text
    assert client.get('/admin/audit?page=abc').status_code == 200
    assert 'page 2 of 2' in client.get('/admin/audit?page=99').text

    # Event-type filter narrows down to the exact event type.
    filtered = client.get('/admin/audit?event=Zmieniono+has%C5%82o')
    assert filtered.status_code == 200
    assert 'Total events: 1' in filtered.text and '203.0.113.9' in filtered.text

    # Actor/detail search works and escapes literal `%` wildcards.
    by_actor = client.get('/admin/audit?q=alice')
    assert 'Total events: 1' in by_actor.text and '203.0.113.9' in by_actor.text
    by_detail = client.get('/admin/audit?q=198.51.100.15')
    assert 'Total events: 1' in by_detail.text
    assert 'Total events: 0' in client.get('/admin/audit?q=%25').text


def test_login_next_redirect_and_open_redirect_defense(app, client):
    """Protected GET routes preserve `?next=` through login, while external open-redirect targets fall back to `/`."""
    # 1. Protected GET redirects to `/login?next=...` and renders the hidden `next` field.
    res = client.get('/my-reports?severity=Wysoka')
    assert res.status_code == 302
    assert res.headers['Location'].startswith('/login?next=')
    login_page = client.get(res.headers['Location'])
    assert 'name="next"' in login_page.text and '/my-reports?severity=Wysoka' in login_page.text

    # 2. Failed login preserves `next` in the re-rendered form, and successful login redirects to it.
    bad = post(client, '/login', {'username': 'user', 'password': 'wrong', 'next': '/my-reports?severity=Wysoka'})
    assert bad.status_code == 401 and '/my-reports?severity=Wysoka' in bad.text
    ok = post(client, '/login', {'username': 'user', 'password': 'CyberDeskUser!2026', 'next': '/my-reports?severity=Wysoka'})
    assert ok.status_code == 302
    assert ok.headers['Location'] == '/my-reports?severity=Wysoka'

    # 3. External/protocol-relative `next` values are blocked and fall back to `/`.
    for evil in ('https://evil.example/phish', '//evil.example/phish', '/\\evil.example'):
        fresh = app.test_client()
        res_evil = post(fresh, '/login', {'username': 'user', 'password': 'CyberDeskUser!2026', 'next': evil})
        assert res_evil.status_code == 302
        assert res_evil.headers['Location'] == '/'


def test_author_can_withdraw_own_pending_report_only(app, client):
    """Authors can delete their own pending reports, cannot delete published ones (403), and others get 404."""
    # Another regular user (`alice`) gets 404 when trying to delete `user`'s pending report (#4).
    assert register(client, 'alice', 'LongPassword!2026').status_code == 302
    assert login(client, 'alice', 'LongPassword!2026').status_code == 302
    assert post(client, '/delete/4').status_code == 404

    # `user` sees Withdraw draft on pending #4, NOT on already-approved #2.
    user_client = app.test_client()
    assert login(user_client).status_code == 302
    assert 'Withdraw draft' in user_client.get('/reports/4').text
    assert 'Withdraw draft' not in user_client.get('/reports/2').text

    # `user` cannot delete their own already-approved report (#2) -> 403.
    assert post(user_client, '/delete/2').status_code == 403

    # `user` can withdraw their own pending report (#4) -> 302 to /my-reports + audit trail.
    res = post(user_client, '/delete/4')
    assert res.status_code == 302
    assert res.headers['Location'].endswith('/my-reports')
    with app.app_context(), database() as db:
        assert db.one('SELECT id FROM reports WHERE id=4') is None
        assert db.one("SELECT COUNT(*) AS n FROM audit_events WHERE actor='user' AND event='Usunięto zgłoszenie' AND report_id=4")['n'] == 1


def test_admin_pending_badge_visible_on_all_pages(app, client):
    """Admins see the live pending-moderation sidebar badge across non-listing pages too; regular users never see it."""
    assert login(client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    for path in ('/', '/admin', '/admin/audit', '/sessions', '/account/password', '/reports/1'):
        html = client.get(path).text
        assert '<span class="nav-count">3</span>' in html

    user_client = app.test_client()
    assert login(user_client).status_code == 302
    assert 'nav-count' not in user_client.get('/sessions').text


def test_admin_report_export_csv_formula_neutralization_and_json(app, client):
    """Admin CSV/JSON export enforces RBAC, neutralizes spreadsheet formulas in CSV, honors filters, and audits exports."""
    import csv
    import io
    import json

    # Unauthenticated -> 302; regular user -> 403.
    assert client.get('/admin/export/csv').status_code == 302
    assert login(client).status_code == 302
    assert client.get('/admin/export/csv').status_code == 403
    assert client.get('/admin/export/json').status_code == 403

    # Seed a report containing spreadsheet formula payloads in title and description.
    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    assert admin_client.get('/admin/export/xml').status_code == 404
    assert post(admin_client, '/add_report', {
        'title': "=CMD|' /C calc'!A0",
        'description': '@SUM(1+1) formula test payload',
        'severity': 'Krytyczna',
    }).status_code == 302

    # CSV export neutralizes leading formula characters and sets attachment headers.
    csv_res = admin_client.get('/admin/export/csv?severity=Krytyczna')
    assert csv_res.status_code == 200
    assert csv_res.mimetype == 'text/csv'
    assert 'attachment; filename="cyberdesk-reports.csv"' in csv_res.headers['Content-Disposition']
    rows = list(csv.DictReader(io.StringIO(csv_res.text)))
    assert all(r['severity'] == 'Krytyczna' for r in rows)
    formula_row = next(r for r in rows if "CMD|' /C calc'!A0" in r['title'])
    assert formula_row['title'].startswith("'=")
    assert formula_row['description'].startswith("'@")

    # JSON export returns valid JSON with raw unmutated values and honors moderation filter.
    json_res = admin_client.get('/admin/export/json?moderation=pending')
    assert json_res.status_code == 200
    assert json_res.mimetype == 'application/json'
    assert 'attachment; filename="cyberdesk-reports.json"' in json_res.headers['Content-Disposition']
    data = json.loads(json_res.text)
    assert len(data) == 3 and all(item['approved'] is False for item in data)

    # Both exports are recorded in the admin audit log.
    audit_text = admin_client.get('/admin/audit').text
    assert 'Reports exported' in audit_text
    assert 'CSV (' in audit_text and 'JSON (3)' in audit_text


def test_admin_audit_export_csv_and_json(app, client):
    """Admin audit log export enforces RBAC, neutralizes CSV formulas, honors filters, and records export events."""
    import csv
    import io
    import json

    assert client.get('/admin/audit/export/csv').status_code == 302
    assert login(client).status_code == 302
    assert client.get('/admin/audit/export/csv').status_code == 403
    assert client.get('/admin/audit/export/json').status_code == 403

    admin_client = app.test_client()
    assert login(admin_client, 'admin', 'CyberDeskAdmin!2026').status_code == 302
    assert admin_client.get('/admin/audit/export/xml').status_code == 404

    with app.app_context(), database() as db:
        db.execute(
            "INSERT INTO audit_events (actor, event, report_id, detail) VALUES (%s, %s, %s, %s)",
            ('attacker', 'Usunięto zgłoszenie', 7, "=HYPERLINK('http://evil.example')"),
        )

    csv_res = admin_client.get('/admin/audit/export/csv?q=attacker')
    assert csv_res.status_code == 200
    assert csv_res.mimetype == 'text/csv'
    assert 'attachment; filename="cyberdesk-audit.csv"' in csv_res.headers['Content-Disposition']
    rows = list(csv.DictReader(io.StringIO(csv_res.text)))
    assert len(rows) == 1
    assert rows[0]['report_code'] == 'CD-007'
    assert rows[0]['detail'].startswith("'=")

    json_res = admin_client.get('/admin/audit/export/json?event=Usuni%C4%99to+zg%C5%82oszenie')
    assert json_res.status_code == 200
    assert json_res.mimetype == 'application/json'
    assert 'attachment; filename="cyberdesk-audit.json"' in json_res.headers['Content-Disposition']
    data = json.loads(json_res.text)
    assert len(data) == 1 and data[0]['actor'] == 'attacker' and data[0]['report_code'] == 'CD-007'

    audit_text = admin_client.get('/admin/audit').text
    assert 'Audit log exported' in audit_text
    assert 'CSV (1)' in audit_text and 'JSON (1)' in audit_text
