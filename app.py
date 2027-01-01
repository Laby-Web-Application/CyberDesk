"""CyberDesk: Flask/PostgreSQL web application, with explicit SQLite preview/test mode.

Used by: ALL environments (AWS Cloud via Gunicorn, Legacy Self-Hosted via Docker
Compose, Local Dev via preview_server.py, and CI/CD via pytest).

Architecture inside this file:
  1. Database Layer   : Thin wrapper (`Database`) + connection context manager (`database()`).
  2. Schema & Seeding : `init_db()` (reads init.sql) and `seed_demo()` (demo accounts/data).
  3. Security Helpers : CSRF tokens, RBAC decorators, IDOR protection (`visible_report`), audit log.
  4. App Factory      : `create_app()` configures Flask, AWS ProxyFix, global before/after
                        security hooks, Jinja2 template filters, and the `/health` check.
  5. Report Listing   : Shared query/filter/pagination engine for `/`, `/my-reports`, `/admin`.
  6. Authentication   : Register, rate-limited login, POST logout, active sessions & kill-switch.
  7. Report CRUD      : Create, detail, edit (with re-moderation), approve, status, delete.
  8. Comments         : Add and delete comments with ownership/admin checks.
  9. Errors & CLI     : Custom Polish HTTP error pages and `flask` operational CLI commands.
  10. WSGI Entrypoint : Top-level `app` object loaded by Gunicorn (`app:app`).
"""

import csv
import functools
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
import click
import psycopg2
from psycopg2.extras import RealDictCursor
from flask import Flask, Response, abort, current_app, flash, g, has_request_context, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from i18n import (
    AUDIT_EVENTS,
    DEFAULT_LANG,
    LANG_COOKIE,
    SUPPORTED_LANGS,
    audit_detail_label,
    audit_event_label,
    comment_count_label,
    normalize_lang,
    severity_label,
    status_label,
    translate,
)

# Project root directory (`/app` in Docker) used to locate `init.sql` and `instance/`.
ROOT = Path(__file__).resolve().parent

# Strict server-side allowlists for report severity and workflow status.
# Used both for validating incoming form data and rendering dropdowns in templates.
SEVERITIES = ('Niska', 'Średnia', 'Wysoka', 'Krytyczna')
STATUSES = ('Nowe', 'W trakcie analizy', 'Naprawione')

# Unrecoverable random password hash assigned to non-loginable demo author accounts.
# Computed once per process from 384 bits of entropy so no password can authenticate.
DEMO_LOCKED_HASH = generate_password_hash(secrets.token_urlsafe(48))


# ==============================================================================
# 1. DATABASE ABSTRACTION LAYER
# ==============================================================================

class Database:
    """Thin wrapper around a raw DB-API connection (psycopg2 or sqlite3).

    Why it exists:
      Production (AWS RDS & Docker Compose) uses PostgreSQL (`%s` placeholders),
      while `pytest` and `preview_server.py` use SQLite (`?` placeholders).
      This class hides that difference so routes only write one SQL dialect.
    """

    def __init__(self, conn, local=False):
        self.conn, self.local = conn, local

    def execute(self, sql, params=()):
        cur = self.conn.cursor()
        # SQL Injection Defense: `sql` is always developer-authored; user input
        # is passed separately in `params` as bound parameters so the database
        # never interprets user text as executable SQL.
        if params:
            cur.execute(sql.replace('%s', '?') if self.local else sql, params)
        else:
            cur.execute(sql)
        return cur
    
    def one(self, sql, params=()):
        """Execute a query and return the first row as a Python dict (or None)."""
        row = self.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, params=()):
        """Execute a query and return all matching rows as a list of dicts."""
        return [dict(row) for row in self.execute(sql, params).fetchall()]


def _open_db_connection(local):
    """Open a fresh SQLite or PostgreSQL DB-API connection."""
    if local:
        # Local Dev / CI Tests (SQLite)
        conn = sqlite3.connect(current_app.config['SQLITE_PATH'], timeout=15)
        conn.row_factory = sqlite3.Row  # Allows accessing columns by name (row['id'])
        # SQLite disables foreign keys by default; turn them ON so ON DELETE CASCADE works.
        conn.execute('PRAGMA foreign_keys = ON')
        return conn

    # Production (AWS RDS & Legacy Docker Compose PostgreSQL)
    # - RealDictCursor returns rows as dicts matching sqlite3.Row behavior.
    # - timezone=UTC ensures timestamps are stored consistently regardless of server locale.
    # Enforce TLS on AWS RDS (`DB_SSLMODE=require`), while defaulting to
    # `prefer` so local Docker Compose works without custom Postgres certs.
    options = dict(cursor_factory=RealDictCursor, connect_timeout=10, options='-c timezone=UTC', sslmode=os.environ.get('DB_SSLMODE', 'prefer'))
    if current_app.config['DATABASE_URL']:
        return psycopg2.connect(current_app.config['DATABASE_URL'], **options)
    return psycopg2.connect(
        host=os.environ.get('DB_HOST', 'localhost'),
        database=os.environ.get('DB_NAME', 'vulntrack'),
        user=os.environ.get('DB_USER', 'postgres'),
        password=os.environ.get('DB_PASS', ''),
        **options,
    )


@contextmanager
def database():
    """Context manager (`with database() as db:`) managing connection lifecycle.

    Guarantees:
      - Automatically opens either SQLite (tests/preview) or PostgreSQL (prod).
      - Reuses a single connection per HTTP request via `g._db_conn` (closed in
        `teardown_request`) to halve TLS handshake overhead on authenticated requests.
      - Commits the transaction if the `with` block finishes without error.
      - Rolls back the transaction if any Python exception is raised.
      - Drops broken connections on DB errors and always closes standalone connections.
    """
    local = current_app.config['DB_ENGINE'] == 'sqlite'
    in_request = has_request_context()
    conn = getattr(g, '_db_conn', None) if in_request else None
    if conn is None:
        conn = _open_db_connection(local)
        if in_request:
            g._db_conn = conn
    try:
        yield Database(conn, local)
        conn.commit()
    except (psycopg2.Error, sqlite3.Error):
        with suppress(Exception):
            conn.rollback()
        if in_request and getattr(g, '_db_conn', None) is conn:
            delattr(g, '_db_conn')
        conn.close()
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        if not in_request:
            conn.close()


# ==============================================================================
# 2. SCHEMA INITIALIZATION & DEMO SEEDING
# ==============================================================================

def init_db():
    """Idempotently create or upgrade all database tables from `init.sql`.

    Called by `scripts/bootstrap_db.py` at container boot (as schema owner),
    by `preview_server.py`, and by `pytest` fixtures.
    """
    with database() as db:
        if not db.local:
            # LEGACY MIGRATION PATH: Safely upgrades databases created by an older
            # version of the project without dropping existing user/report data.
            db.execute("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username VARCHAR(50) UNIQUE NOT NULL, password TEXT NOT NULL, role VARCHAR(20) NOT NULL DEFAULT 'user')")
            db.execute('ALTER TABLE users ALTER COLUMN password TYPE TEXT')
            db.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP')
            db.execute("CREATE TABLE IF NOT EXISTS reports (id SERIAL PRIMARY KEY, author VARCHAR(50) NOT NULL, title VARCHAR(150) NOT NULL, description TEXT NOT NULL, severity VARCHAR(20) NOT NULL, approved BOOLEAN DEFAULT FALSE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
            db.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS status VARCHAR(30) NOT NULL DEFAULT 'Nowe'")
            db.execute('ALTER TABLE reports ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP')

        # Load the canonical schema from init.sql.
        schema = (ROOT / 'init.sql').read_text()
        if db.local:
            # Translate PostgreSQL auto-increment syntax to SQLite syntax.
            schema = schema.replace('SERIAL PRIMARY KEY', 'INTEGER PRIMARY KEY AUTOINCREMENT')
        for statement in schema.split(';'):
            if statement.strip():
                db.execute(statement)

        # LEGACY PASSWORD MIGRATION: If any old database row still has a plaintext
        # password (missing Werkzeug's `scrypt:` or `pbkdf2:` prefix), hash it in place.
        for user in db.all('SELECT id, password FROM users'):
            if not user['password'].startswith(('scrypt:', 'pbkdf2:')):
                db.execute('UPDATE users SET password=%s WHERE id=%s', (generate_password_hash(user['password']), user['id']))


def seed_demo():
    """Populate demo accounts (`admin`, `user`, plus non-loginable author accounts)
    and 20 real-world 2025–2026 CVE sample reports if the DB is empty.

    Only runs when `DEMO_MODE=1`. Safe to call repeatedly (`ON CONFLICT DO NOTHING`
    and early return if reports already exist).
    """
    with database() as db:
        # Interactive demo accounts shown on /login when DEMO_MODE=1.
        for name, password, role in [('admin', 'CyberDeskAdmin!2026', 'admin'), ('user', 'CyberDeskUser!2026', 'user')]:
            db.execute('INSERT INTO users (username,password,role) VALUES (%s,%s,%s) ON CONFLICT (username) DO NOTHING', (name, generate_password_hash(password), role))

        # Additional researcher accounts used solely as report authors (cannot be logged into).
        for author in ('elena.kovacs', 'marcus.chen', 'priya.nair', 'tomasz.nowak', 'sofia.mendez'):
            db.execute("INSERT INTO users (username,password,role) VALUES (%s,%s,'user') ON CONFLICT (username) DO NOTHING", (author, DEMO_LOCKED_HASH))

        if db.one('SELECT COUNT(*) AS n FROM reports')['n']:
            return

        examples = [
            (
                'admin',
                'CVE-2026-142748: Microsoft IIS / ASP.NET Pre-Auth RCE (NemesIIS)',
                'Pre-authentication remote code execution (CVSS 9.8) in the ASP.NET runtime compilation pipeline hosted on Microsoft IIS.\n\n'
                'Impact: An unauthenticated remote attacker can send crafted HTTP requests to achieve arbitrary code execution without user interaction. Actively exploited in the wild and added to the CISA KEV catalog.\n\n'
                'Remediation: Apply the Microsoft .NET Framework security updates from December 2026 and reboot affected IIS servers.',
                'Krytyczna', 'W trakcie analizy', True,
            ),
            (
                'user',
                'CVE-2026-105519: Microsoft IIS ASP.NET Forms Authentication Bypass',
                'Improper path equivalence resolution (CVSS 8.1) in Microsoft IIS affecting web applications protected by ASP.NET Forms authentication.\n\n'
                'Impact: Remote unauthenticated attackers can bypass configuration-based URL authorization rules to reach restricted endpoints. Added to the CISA KEV catalog.\n\n'
                'Remediation: Install Microsoft out-of-band IIS security updates and audit access logs for anomalous path traversal patterns.',
                'Wysoka', 'Nowe', True,
            ),
            (
                'admin',
                'CVE-2026-42772: OpenSSL QUIC Fragment Reassembly CPU DoS',
                'Algorithmic complexity issue in OpenSSL QUIC stream fragment reassembly where out-of-order frames trigger O(n^2) processing.\n\n'
                'Impact: A peer sending specially ordered QUIC stream fragments can cause connection-scoped CPU exhaustion and degraded service responsiveness.\n\n'
                'Remediation: Upgrade OpenSSL to the patched 3.x release containing linear-time fragment handling.',
                'Niska', 'Naprawione', True,
            ),
            (
                'user',
                'CVE-2026-35189: OpenSSL X.509 CRL Distribution Point Memory Exhaustion',
                'Excessive heap allocation in OpenSSL when caching X.509 certificate extensions containing a large number of nameRelativeToCRLIssuer CRL distribution points.\n\n'
                'Impact: Parsing a crafted peer certificate can cause disproportionate heap growth and memory exhaustion (Denial of Service).\n\n'
                'Remediation: Update OpenSSL to a fixed release that caps CRL distribution point expansion during extension caching.',
                'Średnia', 'Nowe', False,
            ),
            (
                'elena.kovacs',
                'CVE-2026-97229: GitLab CI/CD Regex Engine Unauthenticated RCE',
                'Integer overflow leading to server-side remote code execution (CVSS 10.0) in the CI/CD regular expression compilation engine of GitLab CE and EE.\n\n'
                'Impact: Crafted regular expressions in CI/CD configurations allow unauthenticated remote code execution on GitLab instances. Listed in CISA KEV due to active exploitation.\n\n'
                'Remediation: Upgrade immediately to GitLab 19.4.2, 19.3.5, 19.2.8, or later security releases.',
                'Krytyczna', 'W trakcie analizy', True,
            ),
            (
                'marcus.chen',
                'CVE-2026-141110: Citrix NetScaler ADC & Gateway Authentication Bypass',
                'Critical unauthenticated authentication bypass (CVSS 9.4) affecting Citrix NetScaler ADC, NetScaler Gateway, and Console deployments.\n\n'
                'Impact: Remote attackers can bypass authentication controls on internet-facing gateway appliances, enabling unauthorized session access and follow-on compromise.\n\n'
                'Remediation: Apply Citrix emergency NetScaler patches immediately and inspect appliances for indicators of compromise.',
                'Krytyczna', 'Nowe', True,
            ),
            (
                'priya.nair',
                'CVE-2026-76471: Cisco NX-OS NX-API Heap Buffer Overflow RCE',
                'Heap-based buffer overflow (CVSS 9.8) in the NX-API management interface of Cisco NX-OS Software.\n\n'
                'Impact: An unauthenticated remote attacker sending crafted HTTP/HTTPS requests to NX-API can overwrite heap memory and execute arbitrary code with elevated privileges.\n\n'
                'Remediation: Upgrade Cisco NX-OS to a fixed release and restrict NX-API exposure to isolated management VLANs.',
                'Krytyczna', 'Naprawione', True,
            ),
            (
                'tomasz.nowak',
                'CVE-2026-96889: Next.js Image Optimization Remote Code Execution',
                'Critical memory corruption vulnerability in the upstream native image processing library (sharp) invoked by Next.js Image Optimization on glibc-based Linux hosts.\n\n'
                'Impact: Remote unauthenticated attackers can supply a crafted image payload to trigger arbitrary code execution inside the Next.js server process.\n\n'
                'Remediation: Upgrade Next.js and sharp to patched releases and enforce strict remotePatterns allowlists.',
                'Krytyczna', 'W trakcie analizy', True,
            ),
            (
                'sofia.mendez',
                'CVE-2026-124275: Kubernetes kube-apiserver CRD JSONPath Data Race RCE',
                'Data race (CVSS 8.0) in Kubernetes kube-apiserver triggered via the JSONPath range keyword inside CustomResourceDefinition additionalPrinterColumns.jsonPath.\n\n'
                'Impact: An authenticated user authorized to create or update CRDs can trigger memory corruption and potentially execute arbitrary code as kube-apiserver.\n\n'
                'Remediation: Upgrade kube-apiserver and client-go to patched Kubernetes releases and restrict CRD write permissions via RBAC.',
                'Wysoka', 'W trakcie analizy', True,
            ),
            (
                'elena.kovacs',
                'CVE-2026-137827: Apache HTTP Server mod_ssl HTTP/2 Use-After-Free',
                'Use-after-free and heap memory corruption in Apache HTTP Server mod_ssl (versions 2.4.17 through 2.4.71) when handling HTTP/2 connections.\n\n'
                'Impact: An unauthenticated client triggering a TLS protocol error mid-request can crash worker processes or potentially achieve remote code execution.\n\n'
                'Remediation: Upgrade Apache HTTP Server to a patched 2.4.x release.',
                'Wysoka', 'Naprawione', True,
            ),
            (
                'marcus.chen',
                'CVE-2026-131530: Cisco Secure Email Gateway Code Injection',
                'Improper neutralization of dynamically evaluated directives in Cisco Secure Email Gateway.\n\n'
                'Impact: Remote attackers can inject and execute unauthorized commands on exposed email gateway appliances. Added to the CISA KEV catalog following observed exploitation.\n\n'
                'Remediation: Apply the vendor security patch and verify appliance configuration integrity.',
                'Wysoka', 'Nowe', True,
            ),
            (
                'priya.nair',
                'CVE-2026-126533: Kubernetes Controller Manager Service Account Token Leak',
                'Improper access control in Kubernetes allowing an authenticated user with control over Services, Pods, or Nodes to expose the garbage collector service account token.\n\n'
                'Impact: Successful exploitation enables lateral privilege escalation within the cluster using kube-controller-manager credentials.\n\n'
                'Remediation: Upgrade Kubernetes control plane components and enforce least-privilege RBAC for workload controllers.',
                'Wysoka', 'W trakcie analizy', True,
            ),
            (
                'tomasz.nowak',
                'CVE-2025-25249: Fortinet FortiOS Heap-Based Buffer Overflow',
                'Heap-based buffer overflow affecting Fortinet FortiOS and FortiProxy network security appliances.\n\n'
                'Impact: Remote attackers can send crafted protocol payloads to corrupt heap memory, leading to unauthorized code execution or persistent perimeter compromise.\n\n'
                'Remediation: Upgrade FortiOS/FortiProxy firmware to the patched branch and disable unnecessary external management interfaces.',
                'Wysoka', 'Naprawione', True,
            ),
            (
                'sofia.mendez',
                'CVE-2026-6478: PostgreSQL Legacy MD5 Password Timing Side-Channel',
                'Covert timing channel during legacy MD5-hashed password verification in PostgreSQL authentication.\n\n'
                'Impact: Attackers capable of measuring authentication latency on servers still using legacy MD5 hashes can iteratively recover credential material.\n\n'
                'Remediation: Migrate all PostgreSQL roles from md5 to scram-sha-256 and apply the PostgreSQL security update.',
                'Średnia', 'Naprawione', True,
            ),
            (
                'elena.kovacs',
                'CVE-2026-120967: NGINX Stream TLS Client Certificate Verification Bypass',
                'Incorrect TLS verification context reuse in NGINX stream module under non-default shared-socket configurations.\n\n'
                'Impact: Under specific shared listener setups, client certificate verification can be bypassed, allowing unauthorized TLS peers to connect.\n\n'
                'Remediation: Update NGINX to the patched release and avoid sharing stream TLS sockets across distinct verification policies.',
                'Średnia', 'W trakcie analizy', True,
            ),
            (
                'marcus.chen',
                'CVE-2026-19931: libcurl Negotiate Auth Ambient Connection Reuse',
                'Connection reuse flaw in libcurl when Negotiate authentication relies on ambient user credentials.\n\n'
                'Impact: Authenticated connection state may bleed across requests that should remain isolated, exposing unintended user identity to downstream endpoints.\n\n'
                'Remediation: Upgrade curl/libcurl to the patched release that isolates Negotiate-authenticated connections.',
                'Średnia', 'Nowe', True,
            ),
            (
                'priya.nair',
                'CVE-2026-16237: PostgreSQL INSERT ON CONFLICT Auto-Updatable View Bypass',
                'Access control logic flaw where INSERT ... ON CONFLICT statements on auto-updatable views can read or modify rows violating the view WHERE condition.\n\n'
                'Impact: Database users restricted to a subset of rows via an auto-updatable view may interact with out-of-scope records.\n\n'
                'Remediation: Apply the PostgreSQL minor release patch and review security_barrier settings on sensitive views.',
                'Średnia', 'Nowe', False,
            ),
            (
                'tomasz.nowak',
                'CVE-2026-111951: curl -OJ Filename Truncation Edge Case',
                'Edge-case filename parsing defect in the curl -OJ command-line option when servers omit explicit Content-Disposition filename headers.\n\n'
                'Impact: Downloaded output filenames may be unexpectedly truncated, causing automation scripts to overwrite or misplace files.\n\n'
                'Remediation: Upgrade curl CLI to the fixed release and validate output paths explicitly in automated scripts.',
                'Niska', 'Naprawione', True,
            ),
            (
                'sofia.mendez',
                'CVE-2026-124334: libcurl Mishandled SCP Upload Failure Status',
                'Error-handling defect in libcurl where certain SCP upload failures are prematurely ignored in the transfer status flow.\n\n'
                'Impact: Calling applications may assume an SCP upload succeeded despite a partial or failed transfer, leading to silent integrity gaps.\n\n'
                'Remediation: Update libcurl to the patched release and verify remote file checksums after automated uploads.',
                'Niska', 'Nowe', True,
            ),
            (
                'elena.kovacs',
                'CVE-2026-116321: PostgreSQL dict_int Zero-Length Token Memory Disclosure',
                'Minor out-of-bounds memory read in the PostgreSQL dict_int full-text search module when processing zero-length or unterminated token values.\n\n'
                'Impact: An authenticated database user invoking crafted text-search queries could observe small fragments of adjacent server process memory.\n\n'
                'Remediation: Upgrade PostgreSQL to the patched minor version containing bounds checks in dict_int.',
                'Niska', 'Nowe', False,
            ),
        ]
        for author, title, description, severity, status, approved in examples:
            db.execute('INSERT INTO reports (author,title,description,severity,status,approved) VALUES (%s,%s,%s,%s,%s,%s)', (author, title, description, severity, status, approved))

        rid = db.one('SELECT id FROM reports ORDER BY id LIMIT 1')['id']
        db.execute(
            'INSERT INTO comments (report_id,author,content) VALUES (%s,%s,%s)',
            (rid, 'user', 'Confirmed on staging IIS 10 node. Out-of-band .NET Framework patch scheduled for tonight after snapshot verification.'),
        )
        db.execute(
            'INSERT INTO comments (report_id,author,content) VALUES (%s,%s,%s)',
            (rid, 'elena.kovacs', 'WAF virtual patching rule enabled in blocking mode while servers are being cycled and rebooted.'),
        )


# ==============================================================================
# 3. SECURITY, AUTHORIZATION & VALIDATION HELPERS
# ==============================================================================

def csrf_token():
    """Return the current session's anti-CSRF token, generating one if absent.

    Stored inside Flask's cryptographically signed session cookie and embedded
    into every HTML <form> via the `{{ csrf() }}` macro in templates/base.html.
    """
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_urlsafe(32)
    return session['_csrf']


def current_lang():
    """Return the active UI language (`en` default, or `pl` from cookie)."""
    lang = getattr(g, 'lang', None)
    if lang in SUPPORTED_LANGS:
        return lang
    return normalize_lang(request.cookies.get(LANG_COOKIE, DEFAULT_LANG))


def t(key, **kwargs):
    """Translate a UI string key for the active request language."""
    return translate(key, current_lang(), **kwargs)


def safe_next_url(target):
    """Validate a post-action redirect target to prevent open redirects."""
    if target and target.startswith('/') and not target.startswith(('//', '/\\')):
        parts = urlsplit(target)
        if not parts.scheme and not parts.netloc:
            return target
    return url_for('index')


def login_required(view):
    """Route decorator: redirects unauthenticated visitors to `/login`, preserving GET `next`."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash(t('flash.login_required'), 'warning')
            if request.method == 'GET':
                return redirect(url_for('login', next=request.full_path.rstrip('?')))
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def is_admin():
    """Check whether the currently loaded live DB user has the `admin` role."""
    return bool(g.user and g.user['role'] == 'admin')


def admin_required(view):
    """Route decorator: requires login AND `admin` role, otherwise returns HTTP 403."""
    @login_required
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not is_admin():
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def visible_report(db, rid):
    """IDOR Protection: fetch a report ONLY if the current user is allowed to see it.

    A report is visible if:
      - It is publicly approved (`approved == True`), OR
      - The current user is an admin, OR
      - The current user is the report's author.
    Returns HTTP 404 (not 403) when hidden so attackers cannot probe whether a
    private report ID exists.
    """
    report = db.one('SELECT * FROM reports WHERE id=%s', (rid,))
    if not report or not (report['approved'] or is_admin() or (g.user and report['author'] == g.user['username'])):
        abort(404)
    return report


def audit(db, event, rid=None, detail='', actor=None):
    """Record a security or moderation event in `audit_events`.

    `actor` can be passed explicitly for unauthenticated flows (e.g., failed
    login attempts or brute-force lockouts) where `g.user` is not yet populated.
    `detail` is capped at 250 chars to keep audit rows compact and readable.
    """
    who = actor or (g.user['username'] if g.user else 'anonim')
    db.execute(
        'INSERT INTO audit_events (actor,event,report_id,detail) VALUES (%s,%s,%s,%s)',
        (who, event, rid, detail[:250]),
    )


def csv_safe_cell(value):
    """Neutralize spreadsheet formula injection (CSV/DDE) for exported cells."""
    text = '' if value is None else str(value)
    if text and (text.lstrip(' \t\r\n')[:1] in ('=', '+', '-', '@') or text[:1] in ('\t', '\r')):
        return "'" + text
    return text


def iso_timestamp(value):
    """Normalize a database timestamp to an ISO-8601 UTC string for exports."""
    if not value:
        return ''
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def report_values():
    """Validate and extract report form inputs server-side (never trust HTML `required`)."""
    title, description = request.form.get('title', '').strip(), request.form.get('description', '').strip()
    severity = request.form.get('severity', '')
    if not 3 <= len(title) <= 150:
        return None, t('flash.report_title_len')
    if not 10 <= len(description) <= 10000:
        return None, t('flash.report_desc_len')
    if severity not in SEVERITIES:
        return None, t('flash.report_severity')
    return (title, description, severity), None


def password_meets_policy(password):
    """Return True if `password` satisfies length (10–128) and character-class rules."""
    return (
        10 <= len(password) <= 128
        and any(c.islower() for c in password)
        and any(c.isupper() for c in password)
        and any(c.isdigit() for c in password)
        and any(not c.isalnum() and not c.isspace() for c in password)
    )


def password_error(password):
    """Validate a new password and return a localized error string, or None if valid."""
    if not 10 <= len(password) <= 128:
        return t('flash.reg_password_len')
    if not password_meets_policy(password):
        return t('flash.password_complexity')
    return None


# ==============================================================================
# 4. FLASK APPLICATION FACTORY, MIDDLEWARE & HEALTH CHECK
# ==============================================================================

def create_app(test_config=None):
    """Build and configure the Flask application instance.

    Using the Application Factory pattern lets `pytest` create isolated app
    instances with custom SQLite configs without polluting global state.
    """
    app = Flask(__name__)
    app.config.update(
        # Shared cryptographic key for signing session cookies across all EC2 nodes.
        SECRET_KEY=os.environ.get('SECRET_KEY'),
        DB_ENGINE=os.environ.get('APP_DB', 'postgres'),
        SQLITE_PATH=os.environ.get('SQLITE_PATH', str(ROOT / 'instance' / 'preview.db')),
        DATABASE_URL=os.environ.get('DATABASE_URL'),
        DEMO_MODE=os.environ.get('DEMO_MODE') == '1',
        # Cookie Hardening:
        # - HttpOnly: Blocks JavaScript (`document.cookie`) from reading the session (XSS defense).
        # - SameSite=Lax: Stops cross-site POSTs from attaching the cookie (CSRF defense).
        # - Secure: Only sends cookies over HTTPS (enabled in AWS via COOKIE_SECURE=1).
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE') == '1',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        # Hard upper bound on a single server-side session regardless of activity
        # (defense-in-depth alongside the 2-hour idle timeout above).
        SESSION_ABSOLUTE_LIFETIME=timedelta(hours=24),
        # Reject any HTTP request body larger than 64 KB (HTTP 413) to prevent DoS.
        MAX_CONTENT_LENGTH=65536,
    )
    if test_config:
        app.config.update(test_config)

    # CLOUD (AWS ALB) MIDDLEWARE:
    # Behind exactly 1 trusted reverse proxy (AWS ALB), restore the real client IP
    # (`X-Forwarded-For`) and original HTTPS scheme (`X-Forwarded-Proto`).
    # Without this, every user shares the ALB's private IP (breaking per-client
    # login rate limiting) and `request.is_secure` is False (disabling HSTS).
    # Never enable without a proxy in front, or clients could spoof X-Forwarded-For.
    if os.environ.get('TRUST_PROXY') == '1':
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    # LOCAL DEV FALLBACK:
    # If SECRET_KEY wasn't provided via env (e.g., running preview_server.py),
    # atomically generate and persist a random key in `instance/.session-key`.
    # (In AWS Cloud, SECRET_KEY always comes from AWS Secrets Manager.)
    if not app.config['SECRET_KEY']:
        instance = ROOT / 'instance'
        instance.mkdir(exist_ok=True, mode=0o700)
        keyfile = instance / '.session-key'
        try:
            with keyfile.open('x') as handle:
                os.chmod(keyfile, 0o600)
                handle.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        app.config['SECRET_KEY'] = keyfile.read_text().strip()

    def session_cutoffs():
        """Return UTC `(idle_cutoff, absolute_cutoff)` timestamps for active sessions.

        Formatted as `YYYY-MM-DD HH:MM:SS` UTC so comparisons work identically against
        both PostgreSQL `TIMESTAMP` (session timezone UTC) and SQLite `CURRENT_TIMESTAMP`.
        """
        now = datetime.now(timezone.utc)
        idle_ttl = app.config['PERMANENT_SESSION_LIFETIME']
        abs_ttl = app.config['SESSION_ABSOLUTE_LIFETIME']
        return (
            (now - idle_ttl).strftime('%Y-%m-%d %H:%M:%S'),
            (now - abs_ttl).strftime('%Y-%m-%d %H:%M:%S'),
        )

    def prune_stale_sessions(db):
        """Delete revoked or expired rows from `user_sessions` to prevent table bloat."""
        idle_cutoff, abs_cutoff = session_cutoffs()
        db.execute(
            'DELETE FROM user_sessions WHERE revoked=TRUE OR last_seen < %s OR created_at < %s',
            (idle_cutoff, abs_cutoff),
        )

    # --------------------------------------------------------------------------
    # GLOBAL PRE-REQUEST SECURITY GATEKEEPER
    # --------------------------------------------------------------------------
    @app.before_request
    def protect_request():
        """Runs automatically before EVERY route handler."""
        g.user = None
        g.lang = normalize_lang(request.cookies.get(LANG_COOKIE, DEFAULT_LANG))
        # Static assets and ALB/Docker health checks don't need sessions or CSRF.
        if request.endpoint in ('static', 'health'):
            return

        # 1. Global CSRF Enforcement: Every state-changing POST request must
        #    present a form `csrf_token` matching the session's `_csrf` secret.
        #    `hmac.compare_digest` prevents timing side-channel attacks.
        if request.method == 'POST':
            token, expected = request.form.get('csrf_token', ''), session.get('_csrf', '')
            if not expected or not hmac.compare_digest(expected.encode(), token.encode()):
                abort(400, description=t('error.csrf'))

        # 2. Live Identity, Role & Server-Side Session Lookup:
        #    Never trust a `role` stored in a cookie. Both `user_id` and opaque
        #    `sid` must match an active (non-revoked, non-expired) row in
        #    `user_sessions` joined with `users`, so role changes, idle/absolute
        #    timeouts, account deletions, or remote revocations take effect
        #    immediately on the very next request.
        if session.get('user_id') and session.get('sid'):
            ip = (request.remote_addr or 'unknown')[:64]
            ua = (request.headers.get('User-Agent', 'unknown'))[:255]
            idle_cutoff, abs_cutoff = session_cutoffs()
            with database() as db:
                row = db.one(
                    'SELECT s.ip, s.user_agent, u.id, u.username, u.role '
                    'FROM user_sessions s JOIN users u ON u.id = s.user_id '
                    'WHERE s.id=%s AND s.user_id=%s AND s.revoked=FALSE '
                    'AND s.last_seen >= %s AND s.created_at >= %s',
                    (session['sid'], session['user_id'], idle_cutoff, abs_cutoff),
                )
                if row:
                    g.user = {'id': row['id'], 'username': row['username'], 'role': row['role']}
                    # Anomaly detection: log IP and/or User-Agent shifts to `audit_events`
                    # (possible cookie theft) without hard-blocking legitimate mobile
                    # network switches.
                    changes = []
                    if row['ip'] != ip:
                        changes.append(f"IP: {row['ip']} -> {ip}")
                    if row['user_agent'] != ua:
                        changes.append(f"UA: {row['user_agent'][:80]} -> {ua[:80]}")
                    if changes:
                        audit(db, 'Zmiana IP/UA w sesji', detail=' | '.join(changes))
                    db.execute(
                        'UPDATE user_sessions SET last_seen=CURRENT_TIMESTAMP, ip=%s, user_agent=%s WHERE id=%s',
                        (ip, ua, session['sid']),
                    )
                else:
                    # Session was revoked, expired, or user was deleted; drop the stale cookie.
                    session.clear()
        elif session.get('user_id'):
            # Legacy/incomplete cookie without a server-side `sid`; force re-login.
            session.clear()

    # --------------------------------------------------------------------------
    # GLOBAL POST-REQUEST SECURITY HEADERS
    # --------------------------------------------------------------------------
    @app.after_request
    def security_headers(response):
        """Stamp defense-in-depth HTTP security headers onto every outgoing response."""
        response.headers.update({
            'X-Content-Type-Options': 'nosniff',     # Prevent MIME-type sniffing
            'X-Frame-Options': 'SAMEORIGIN',         # Prevent Clickjacking
            'Referrer-Policy': 'same-origin',        # Don't leak internal URLs externally
            # Disable unused browser hardware/payment APIs to reduce attack surface.
            'Permissions-Policy': 'geolocation=(), microphone=(), camera=(), payment=(), usb=()',
            # Isolate browsing context and block cross-origin resource embedding (Spectre/XS-Leaks defense).
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin',
            # Strict Content Security Policy: blocks inline <script> and external CDNs
            'Content-Security-Policy': "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
        })
        # Prevent browsers/proxies from caching sensitive authenticated HTML pages.
        if request.endpoint != 'static':
            response.headers['Cache-Control'] = 'no-store'
        # Tell browsers to enforce HTTPS for 1 year (only sent when behind HTTPS/ALB).
        if request.is_secure:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        return response

    @app.teardown_request
    def close_request_db(_exc=None):
        """Close the per-request database connection once the HTTP response is complete."""
        conn = g.pop('_db_conn', None)
        if conn is not None:
            conn.close()

    # --------------------------------------------------------------------------
    # JINJA2 TEMPLATE CONTEXT & FILTERS
    # --------------------------------------------------------------------------
    @app.context_processor
    def context():
        """Inject common helpers/constants into every Jinja2 template automatically."""
        lang = current_lang()
        pending = None
        if is_admin():
            try:
                with database() as db:
                    pending = db.one('SELECT COUNT(*) AS n FROM reports WHERE approved=FALSE')['n']
            except (psycopg2.Error, sqlite3.Error):
                pending = None
        return dict(
            csrf_token=csrf_token,
            severities=SEVERITIES,
            statuses=STATUSES,
            admin=is_admin(),
            pending=pending,
            demo=app.config['DEMO_MODE'],
            lang=lang,
            t=t,
            comment_count_label=lambda count: comment_count_label(count, lang),
            audit_detail_label=lambda event, detail: audit_detail_label(event, detail, lang),
        )

    @app.template_filter('shortdate')
    def shortdate(value):
        """Convert UTC database timestamps into local time (`Europe/Warsaw`)."""
        if not value:
            return '—'
        moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(ZoneInfo('Europe/Warsaw')).strftime('%Y-%m-%d %H:%M')

    # Map canonical severity/status labels to CSS class suffixes and localized display labels.
    app.add_template_filter(lambda value: dict(zip(SEVERITIES, ('low', 'medium', 'high', 'critical'))).get(value, 'low'), 'severity_class')
    app.add_template_filter(lambda value: dict(zip(STATUSES, ('new', 'analysis', 'fixed'))).get(value, 'new'), 'status_class')
    app.add_template_filter(lambda value: severity_label(value, current_lang()), 'severity_label')
    app.add_template_filter(lambda value: status_label(value, current_lang()), 'status_label')
    app.add_template_filter(lambda value: audit_event_label(value, current_lang()), 'audit_event_label')

    @app.post('/language')
    def set_language():
        """Switch UI language (`en` or `pl`) using a hardened preference cookie."""
        lang = request.form.get('lang', '')
        if lang not in SUPPORTED_LANGS:
            abort(400, description=t('error.invalid_lang'))
        response = redirect(safe_next_url(request.form.get('next', '')))
        response.set_cookie(
            LANG_COOKIE,
            lang,
            max_age=60 * 60 * 24 * 365,
            httponly=True,
            samesite='Lax',
            secure=app.config['SESSION_COOKIE_SECURE'],
        )
        return response

    # --------------------------------------------------------------------------
    # HEALTH CHECK ENDPOINT (AWS ALB + Docker Compose + CI/CD Smoke Test)
    # --------------------------------------------------------------------------
    @app.get('/health')
    def health():
        """Lightweight liveness + DB connectivity check.

        Polled every 15s by AWS ALB TargetGroup, every 10s by docker-compose.yml,
        and by `cyberdesk-deploy.sh` / GitHub Actions after every rollout.
        Returns 200 OK only if PostgreSQL responds to `SELECT 1`; otherwise 503.
        """
        try:
            with database() as db:
                db.one('SELECT 1 AS ok')
            return {'status': 'ok'}
        except (psycopg2.Error, sqlite3.Error):
            return {'status': 'unavailable'}, 503

    # ==========================================================================
    # 5. REPORT LISTING, FILTERING & PAGINATION ENGINE
    # ==========================================================================

    def report_filter_clause(scope, default_moderation='pending'):
        """Build a parameterized SQL WHERE clause for report listing and admin exports."""
        conditions, params = [], []
        if scope == 'mine':
            conditions.append('r.author=%s')
            params.append(g.user['username'])
        elif scope == 'admin':
            moderation = request.args.get('moderation', default_moderation)
            if moderation in ('pending', 'approved'):
                conditions.append('r.approved=%s')
                params.append(moderation == 'approved')
        else:
            conditions.append('r.approved=TRUE')

        # Free-text search across title and description (capped at 150 chars).
        # Literal LIKE wildcards (`\`, `%`, `_`) are escaped so searching for `%`
        # does not act as a match-all query; values remain bound parameters.
        q = request.args.get('q', '').strip()[:150]
        if q:
            escaped_q = q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            conditions.append("(LOWER(r.title) LIKE LOWER(%s) ESCAPE '\\' OR LOWER(r.description) LIKE LOWER(%s) ESCAPE '\\')")
            params.extend([f'%{escaped_q}%', f'%{escaped_q}%'])

        # Strict allowlist filtering for severity and status.
        # Because `name` comes from the hardcoded tuple below and `value` is checked
        # against SEVERITIES/STATUSES, no user input can ever alter the SQL structure.
        for name, choices in [('severity', SEVERITIES), ('status', STATUSES)]:
            value = request.args.get(name, '')
            if value in choices:
                conditions.append('r.' + name + '=%s')
                params.append(value)

        return ' AND '.join(conditions) or '1=1', params

    def listing(scope):
        """Shared query builder for `/`, `/my-reports`, and `/admin`.

        Instead of duplicating SQL and pagination logic across three routes,
        this helper scopes the query dynamically:
          - 'all'   : Only publicly approved reports (`r.approved = TRUE`).
          - 'mine'  : All reports authored by the logged-in user (including pending).
          - 'admin' : Filtered by `?moderation=pending|approved|all`.
        """
        where, params = report_filter_clause(scope)
        # `type=int` safely falls back to 1 if someone visits `/?page=abc`.
        page = max(1, request.args.get('page', 1, type=int))

        with database() as db:
            # Bandit SAST (B608) flags string concatenation in SQL queries.
            # nosec justification: `where` joins only hard-coded fragments (column names
            # from fixed tuples); every user-supplied value is passed separately in `params`.
            total = db.one('SELECT COUNT(*) AS n FROM reports r WHERE ' + where, params)['n']  # nosec B608
            pages = max(1, (total + 9) // 10)  # Ceiling division for 10 reports per page
            page = min(page, pages)            # Clamp out-of-range page numbers
            reports = db.all(
                'SELECT r.*, (SELECT COUNT(*) FROM comments c WHERE c.report_id=r.id) AS comment_count '
                'FROM reports r WHERE ' + where + ' ORDER BY r.created_at DESC,r.id DESC LIMIT %s OFFSET %s', # nosec B608
                params + [10, (page - 1) * 10],
            )

            # Top dashboard KPI cards (always computed over publicly approved reports).
            stats = db.one(
                "SELECT COUNT(*) AS total, "
                "COALESCE(SUM(CASE WHEN status <> 'Naprawione' THEN 1 ELSE 0 END),0) AS active, "
                "COALESCE(SUM(CASE WHEN status = 'Naprawione' THEN 1 ELSE 0 END),0) AS fixed, "
                "COALESCE(SUM(CASE WHEN severity = 'Krytyczna' AND status <> 'Naprawione' THEN 1 ELSE 0 END),0) AS critical "
                "FROM reports WHERE approved=TRUE"
            )

        def page_url(n):
            """Preserve active search/filter query params when clicking Next/Prev."""
            args = request.args.to_dict()
            args['page'] = n
            return url_for(request.endpoint, **args)

        def export_url(fmt):
            """Build an admin export URL preserving active moderation/search/filter params."""
            args = {k: v for k, v in request.args.items() if k in ('moderation', 'q', 'severity', 'status') and v}
            args.setdefault('moderation', 'pending')
            return url_for('export_reports', fmt=fmt, **args)

        return render_template('index.html', scope=scope, reports=reports, stats=stats, total=total, page=page, pages=pages, page_url=page_url, export_url=export_url)

    @app.get('/admin/export/<fmt>')
    @admin_required
    def export_reports(fmt):
        """Export filtered reports as CSV (with formula-injection defense) or JSON (admin only)."""
        if fmt not in ('csv', 'json'):
            abort(404)
        where, params = report_filter_clause('admin', default_moderation='all')
        with database() as db:
            # nosec B608: `where` joins only hardcoded fragments; user input is bound in `params`.
            rows = db.all(
                'SELECT id, author, title, description, severity, status, approved, created_at, updated_at '
                'FROM reports r WHERE ' + where + ' ORDER BY r.created_at DESC, r.id DESC',  # nosec B608
                params,
            )
            audit(db, 'Wyeksportowano zgłoszenia', detail=f'{fmt.upper()} ({len(rows)})')

        if fmt == 'json':
            payload = [
                {
                    'id': row['id'],
                    'code': f"CD-{row['id']:03d}",
                    'author': row['author'],
                    'title': row['title'],
                    'description': row['description'],
                    'severity': row['severity'],
                    'status': row['status'],
                    'approved': bool(row['approved']),
                    'created_at': iso_timestamp(row['created_at']),
                    'updated_at': iso_timestamp(row['updated_at']),
                }
                for row in rows
            ]
            return Response(
                json.dumps(payload, ensure_ascii=False, indent=2),
                mimetype='application/json; charset=utf-8',
                headers={'Content-Disposition': 'attachment; filename="cyberdesk-reports.json"'},
            )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['id', 'code', 'author', 'title', 'description', 'severity', 'status', 'approved', 'created_at', 'updated_at'])
        for row in rows:
            writer.writerow([
                row['id'],
                f"CD-{row['id']:03d}",
                csv_safe_cell(row['author']),
                csv_safe_cell(row['title']),
                csv_safe_cell(row['description']),
                csv_safe_cell(row['severity']),
                csv_safe_cell(row['status']),
                'true' if row['approved'] else 'false',
                iso_timestamp(row['created_at']),
                iso_timestamp(row['updated_at']),
            ])
        return Response(
            buf.getvalue(),
            mimetype='text/csv; charset=utf-8',
            headers={'Content-Disposition': 'attachment; filename="cyberdesk-reports.csv"'},
        )

    @app.get('/')
    def index():
        """Public dashboard of approved vulnerability reports."""
        return listing('all')

    @app.get('/my-reports')
    @login_required
    def my_reports():
        """Authenticated user's own reports (including pending moderation)."""
        return listing('mine')

    @app.get('/admin')
    @admin_required
    def admin_panel():
        """Admin moderation queue filtered by pending, approved, or all."""
        return listing('admin')

    def audit_filter_clause():
        """Build a parameterized SQL WHERE clause for `/admin/audit` and its exports."""
        conditions, params = [], []
        q = request.args.get('q', '').strip()[:100]
        if q:
            escaped_q = q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            conditions.append("(LOWER(actor) LIKE LOWER(%s) ESCAPE '\\' OR LOWER(detail) LIKE LOWER(%s) ESCAPE '\\')")
            params.extend([f'%{escaped_q}%', f'%{escaped_q}%'])

        event = request.args.get('event', '')
        if event in AUDIT_EVENTS:
            conditions.append('event=%s')
            params.append(event)

        return ' AND '.join(conditions) or '1=1', params

    @app.get('/admin/audit')
    @admin_required
    def audit_log():
        """Display filterable, paginated security and moderation events."""
        where, params = audit_filter_clause()
        per_page = 25
        page = max(1, request.args.get('page', 1, type=int))

        with database() as db:
            # nosec B608: `where` joins only hardcoded SQL fragments; user input is bound in `params`.
            total = db.one('SELECT COUNT(*) AS n FROM audit_events WHERE ' + where, params)['n']  # nosec B608
            pages = max(1, (total + per_page - 1) // per_page)
            page = min(page, pages)
            events = db.all(
                'SELECT * FROM audit_events WHERE ' + where + ' ORDER BY id DESC LIMIT %s OFFSET %s',  # nosec B608
                params + [per_page, (page - 1) * per_page],
            )

        def page_url(n):
            """Preserve active search/event filters across pagination links."""
            args = request.args.to_dict()
            args['page'] = n
            return url_for('audit_log', **args)

        def export_url(fmt):
            """Build an audit export URL preserving active search/event filters."""
            args = {k: v for k, v in request.args.items() if k in ('q', 'event') and v}
            return url_for('export_audit_events', fmt=fmt, **args)

        return render_template(
            'audit.html',
            events=events,
            audit_events=AUDIT_EVENTS,
            total=total,
            page=page,
            pages=pages,
            page_url=page_url,
            export_url=export_url,
        )

    @app.get('/admin/audit/export/<fmt>')
    @admin_required
    def export_audit_events(fmt):
        """Export filtered audit events as CSV (with formula-injection defense) or JSON (admin only)."""
        if fmt not in ('csv', 'json'):
            abort(404)
        where, params = audit_filter_clause()
        with database() as db:
            # nosec B608: `where` joins only hardcoded SQL fragments; user input is bound in `params`.
            rows = db.all(
                'SELECT id, actor, event, report_id, detail, created_at '
                'FROM audit_events WHERE ' + where + ' ORDER BY id DESC',  # nosec B608
                params,
            )
            audit(db, 'Wyeksportowano dziennik', detail=f'{fmt.upper()} ({len(rows)})')

        if fmt == 'json':
            payload = [
                {
                    'id': row['id'],
                    'actor': row['actor'],
                    'event': row['event'],
                    'report_id': row['report_id'],
                    'report_code': f"CD-{row['report_id']:03d}" if row['report_id'] else None,
                    'detail': row['detail'],
                    'created_at': iso_timestamp(row['created_at']),
                }
                for row in rows
            ]
            return Response(
                json.dumps(payload, ensure_ascii=False, indent=2),
                mimetype='application/json; charset=utf-8',
                headers={'Content-Disposition': 'attachment; filename="cyberdesk-audit.json"'},
            )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(['id', 'created_at', 'actor', 'event', 'report_code', 'detail'])
        for row in rows:
            writer.writerow([
                row['id'],
                iso_timestamp(row['created_at']),
                csv_safe_cell(row['actor']),
                csv_safe_cell(row['event']),
                f"CD-{row['report_id']:03d}" if row['report_id'] else '',
                csv_safe_cell(row['detail']),
            ])
        return Response(
            buf.getvalue(),
            mimetype='text/csv; charset=utf-8',
            headers={'Content-Disposition': 'attachment; filename="cyberdesk-audit.csv"'},
        )

    # ==========================================================================
    # 6. AUTHENTICATION (REGISTER, LOGIN WITH RATE LIMITING, LOGOUT)
    # ==========================================================================

    def record_rate_limit(db, key, now, limit, window=900):
        """Increment a rate-limit bucket in `login_attempts` and lock it when `limit` is reached."""
        db.execute(
            'INSERT INTO login_attempts (key,attempts,last_attempt,blocked_until) VALUES (%s,1,%s,0) '
            'ON CONFLICT (key) DO UPDATE SET '
            'attempts=CASE WHEN login_attempts.last_attempt < %s THEN 1 ELSE login_attempts.attempts+1 END, '
            'last_attempt=%s',
            (key, now, now - window, now),
        )
        db.execute(
            'UPDATE login_attempts SET blocked_until=%s WHERE key=%s AND attempts >= %s',
            (now + window, key, limit),
        )

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        """Create a new standard (user) account with server-side validation and IP rate limiting."""
        if g.user:
            return redirect(url_for('index'))
        if request.method == 'POST':
            username = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            now = int(time.time())
            ip = request.remote_addr or 'unknown'
            reg_key = hashlib.sha256(f'register:{ip}'.encode()).hexdigest()

            with database() as db:
                if secrets.randbelow(20) == 0:
                    db.execute('DELETE FROM login_attempts WHERE last_attempt < %s AND blocked_until < %s', (now - 900, now))
                    prune_stale_sessions(db)

                attempt = db.one('SELECT * FROM login_attempts WHERE key=%s', (reg_key,))
                if attempt and attempt['blocked_until'] > now:
                    audit(db, 'Blokada rejestracji', detail=f'IP: {ip}', actor=username[:50] or 'anonim')
                    flash(t('flash.reg_locked'), 'danger')
                    response = app.make_response((render_template('auth.html', mode='register'), 429))
                    response.headers['Retry-After'] = str(attempt['blocked_until'] - now)
                    return response

                # Count every registration attempt (valid or invalid) against the per-IP bucket
                # to deter account spam, username enumeration, and scrypt CPU exhaustion.
                record_rate_limit(db, reg_key, now, limit=10)

                error = None
                if not re.fullmatch(r'[a-z0-9_.-]{3,50}', username):
                    error = t('flash.reg_username')
                elif (pw_error := password_error(password)):
                    error = pw_error
                elif password != request.form.get('confirm_password', ''):
                    error = t('flash.reg_password_match')
                if not error:
                    # Mass-Assignment Defense: role is hardcoded to 'user' in SQL,
                    # ignoring any `role=admin` field an attacker might inject in POST data.
                    # ON CONFLICT DO NOTHING works with `users_username_lower` to block
                    # case-insensitive duplicates cleanly without leaking DB exceptions.
                    cur = db.execute(
                        "INSERT INTO users (username,password,role) VALUES (%s,%s,'user') ON CONFLICT DO NOTHING",
                        (username, generate_password_hash(password)),
                    )
                    if not cur.rowcount:
                        error = t('flash.reg_username_taken')
                    else:
                        audit(db, 'Utworzono konto', detail=f'IP: {ip}', actor=username)
                if not error:
                    flash(t('flash.reg_success'), 'success')
                    return redirect(url_for('login'))
            flash(error, 'danger')
            return render_template('auth.html', mode='register'), 400
        return render_template('auth.html', mode='register')

    # Timing-Attack Defense: Pre-computed hash used when a login username doesn't
    # exist so `check_password_hash` still takes the same CPU time, preventing
    # attackers from enumerating valid usernames by measuring response latency.
    dummy_hash = generate_password_hash(secrets.token_urlsafe(20))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        """Authenticate user with dual-bucket rate limiting and session registration."""
        next_url = request.form.get('next') if request.method == 'POST' else request.args.get('next', '')
        if g.user:
            return redirect(safe_next_url(next_url))
        if request.method == 'POST':
            username = request.form.get('username', '').strip().lower()[:50]
            password = request.form.get('password', '')
            now = int(time.time())
            # Behind AWS ALB, ProxyFix populates `request.remote_addr` with the real client IP.
            ip = request.remote_addr or 'unknown'

            # Dual-Bucket Brute-Force Protection (stored in PostgreSQL so all EC2 nodes share state):
            #   1. Per-account+IP bucket : 5 failed attempts -> 15-minute lockout.
            #   2. Per-IP bucket         : 30 failed attempts across any accounts -> 15-minute lockout.
            buckets = [
                (hashlib.sha256(f'account:{ip}:{username}'.encode()).hexdigest(), 5),
                (hashlib.sha256(f'ip:{ip}'.encode()).hexdigest(), 30),
            ]
            with database() as db:
                # Probabilistic Pruning: On ~5% of login attempts, purge expired
                # rate-limit and stale session rows using their indexes so bot
                # sprays and old logins don't bloat the tables indefinitely.
                # Uses `secrets` so Bandit SAST stays happy.
                if secrets.randbelow(20) == 0:
                    db.execute('DELETE FROM login_attempts WHERE last_attempt < %s AND blocked_until < %s', (now - 900, now))
                    prune_stale_sessions(db)

                # Check if either bucket is currently locked out (HTTP 429).
                for key, limit in buckets:
                    attempt = db.one('SELECT * FROM login_attempts WHERE key=%s', (key,))
                    if attempt and attempt['blocked_until'] > now:
                        # Audit brute-force lockouts so admins can spot targeted attacks.
                        audit(db, 'Blokada logowania', detail=f'IP: {ip}', actor=username or 'anonim')
                        flash(t('flash.login_locked'), 'danger')
                        response = app.make_response((render_template('auth.html', mode='login', next_url=next_url), 429))
                        response.headers['Retry-After'] = str(attempt['blocked_until'] - now)
                        return response

                user = db.one('SELECT * FROM users WHERE LOWER(username)=%s', (username,))
                # Cap password length at 128 chars before hashing to prevent CPU DoS.
                valid = len(password) <= 128 and check_password_hash(user['password'] if user else dummy_hash, password)
                if not user or not valid:
                    for key, limit in buckets:
                        record_rate_limit(db, key, now, limit)
                    # Audit failed credential checks with source IP (never log passwords).
                    audit(db, 'Nieudane logowanie', detail=f'IP: {ip}', actor=username or 'anonim')
                    flash(t('flash.login_invalid'), 'danger')
                    return render_template('auth.html', mode='login', next_url=next_url), 401

                # Successful login: clear the per-account+IP failure counter and
                # register a server-side session for monitoring and remote revocation.
                db.execute('DELETE FROM login_attempts WHERE key=%s', (buckets[0][0],))
                sid = secrets.token_urlsafe(32) 
                ua = (request.headers.get('User-Agent', 'unknown'))[:255]
                db.execute(
                    'INSERT INTO user_sessions (id, user_id, ip, user_agent) VALUES (%s,%s,%s,%s)',
                    (sid, user['id'], ip[:64], ua),
                )
                audit(db, 'Zalogowano', detail=f'IP: {ip}', actor=user['username'])

            # Session Fixation Defense: wipe the pre-login session and rotate the
            # CSRF token so any pre-authentication token becomes invalid.
            session.clear()
            session['user_id'] = user['id']
            session['sid'] = sid
            session.permanent = True
            csrf_token()
            flash(t('flash.login_success'), 'success')
            return redirect(safe_next_url(next_url))
        return render_template('auth.html', mode='login', next_url=next_url)

    @app.post('/logout')
    def logout():
        """Terminate the current session both server-side and in the browser cookie.

        POST-only (with CSRF validation) so malicious pages cannot force logouts
        via `<img>` or link prefetches.
        """
        if session.get('sid'):
            with database() as db:
                db.execute('UPDATE user_sessions SET revoked=TRUE WHERE id=%s', (session['sid'],))
                if g.user:
                    audit(db, 'Wylogowano')
        session.clear()
        flash(t('flash.logout_success'), 'info')
        return redirect(url_for('index'))

    @app.get('/sessions')
    @login_required
    def active_sessions():
        """Display active (non-revoked, non-expired) sessions.

        - Regular users see only their own devices/sessions.
        - Admins see the 100 most recently active sessions across all users
          for centralized incident response.
        """
        idle_cutoff, abs_cutoff = session_cutoffs()
        with database() as db:
            if is_admin():
                rows = db.all(
                    'SELECT s.*, u.username FROM user_sessions s '
                    'JOIN users u ON u.id = s.user_id '
                    'WHERE s.revoked=FALSE AND s.last_seen >= %s AND s.created_at >= %s '
                    'ORDER BY s.last_seen DESC LIMIT 100',
                    (idle_cutoff, abs_cutoff),
                )
            else:
                rows = db.all(
                    'SELECT s.*, u.username FROM user_sessions s '
                    'JOIN users u ON u.id = s.user_id '
                    'WHERE s.user_id=%s AND s.revoked=FALSE AND s.last_seen >= %s AND s.created_at >= %s '
                    'ORDER BY s.last_seen DESC',
                    (g.user['id'], idle_cutoff, abs_cutoff),
                )
        current_sid = session.get('sid')
        has_other_sessions = any(r['id'] != current_sid for r in rows)
        return render_template(
            'sessions.html',
            sessions=rows,
            current_sid=current_sid,
            has_other_sessions=has_other_sessions,
        )

    @app.post('/sessions/revoke-all')
    @login_required
    def revoke_all_sessions():
        """Immediately revoke all other active sessions server-side (bulk kill-switch).

        Authorization & Scope (matches `/sessions`):
        - Admins revoke all other active sessions across all users.
        - Regular users revoke only their own other active sessions.
        The caller's current session always remains signed in. Protected by CSRF
        token validation in `protect_request()`.
        """
        current_sid = session.get('sid')
        idle_cutoff, abs_cutoff = session_cutoffs()
        with database() as db:
            if is_admin():
                cur = db.execute(
                    'UPDATE user_sessions SET revoked=TRUE '
                    'WHERE revoked=FALSE AND last_seen >= %s AND created_at >= %s AND id<>%s',
                    (idle_cutoff, abs_cutoff, current_sid),
                )
                scope = 'all users'
            else:
                cur = db.execute(
                    'UPDATE user_sessions SET revoked=TRUE '
                    'WHERE user_id=%s AND revoked=FALSE AND last_seen >= %s AND created_at >= %s AND id<>%s',
                    (g.user['id'], idle_cutoff, abs_cutoff, current_sid),
                )
                scope = 'own account'
            revoked_count = cur.rowcount or 0
            if revoked_count:
                audit(db, 'Unieważniono wszystkie sesje', detail=f'{revoked_count} ({scope})')
        if revoked_count:
            flash(t('flash.sessions_revoked_all', count=revoked_count), 'info')
        else:
            flash(t('flash.sessions_revoked_none'), 'info')
        return redirect(url_for('active_sessions'))

    @app.post('/sessions/<sid>/revoke')
    @login_required
    def revoke_session(sid):
        """Immediately revoke a single session server-side (kill-switch).

        Authorization: Users may revoke only their own sessions (other users'
        session IDs return 404 to stay consistent with `visible_report()`);
        admins may revoke any user's session. Protected by CSRF token in `protect_request()`.
        """
        with database() as db:
            if is_admin():
                row = db.one('SELECT * FROM user_sessions WHERE id=%s', (sid,))
            else:
                row = db.one('SELECT * FROM user_sessions WHERE id=%s AND user_id=%s', (sid, g.user['id']))
            if not row:
                abort(404)
            db.execute('UPDATE user_sessions SET revoked=TRUE WHERE id=%s', (sid,))
            audit(db, 'Unieważniono sesję', detail=f"IP: {row['ip']}")
        if sid == session.get('sid'):
            session.clear()
            flash(t('flash.session_revoked'), 'info')
            return redirect(url_for('login'))
        flash(t('flash.session_revoked'), 'info')
        return redirect(url_for('active_sessions'))

    @app.route('/account/password', methods=['GET', 'POST'])
    @login_required
    def change_password():
        """Allow an authenticated user to rotate their password and revoke other sessions.

        Security guarantees:
          - Requires the current password (capped at 128 chars before hashing to prevent CPU DoS).
          - Enforces the same 10–128 char policy as registration and blocks reusing the current password.
          - Automatically revokes all other active `user_sessions` for this user (keeping `current_sid`).
          - Rotates the session's anti-CSRF token and writes an `audit_events` record.
        """
        if request.method == 'POST':
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')
            ip = (request.remote_addr or 'unknown')[:64]

            with database() as db:
                user = db.one('SELECT id, password FROM users WHERE id=%s', (g.user['id'],))
                valid_current = bool(user and len(current_password) <= 128 and check_password_hash(user['password'], current_password))
                error = None
                if not valid_current:
                    error = t('flash.password_current_invalid')
                elif (pw_error := password_error(new_password)):
                    error = pw_error
                elif new_password != confirm_password:
                    error = t('flash.reg_password_match')
                elif new_password == current_password:
                    error = t('flash.password_same')

                if error:
                    flash(error, 'danger')
                    return render_template('password.html'), 400

                current_sid = session.get('sid')
                idle_cutoff, abs_cutoff = session_cutoffs()
                db.execute('UPDATE users SET password=%s WHERE id=%s', (generate_password_hash(new_password), g.user['id']))
                cur = db.execute(
                    'UPDATE user_sessions SET revoked=TRUE '
                    'WHERE user_id=%s AND revoked=FALSE AND last_seen >= %s AND created_at >= %s AND id<>%s',
                    (g.user['id'], idle_cutoff, abs_cutoff, current_sid),
                )
                revoked_count = cur.rowcount or 0
                audit(db, 'Zmieniono hasło', detail=f'IP: {ip}')

            # Rotate anti-CSRF token after credential change.
            session['_csrf'] = secrets.token_urlsafe(32)
            if revoked_count:
                flash(t('flash.password_changed_sessions', count=revoked_count), 'success')
            else:
                flash(t('flash.password_changed'), 'success')
            return redirect(url_for('active_sessions'))
        return render_template('password.html')
    
    # ==========================================================================
    # 7. REPORT CRUD & ADMIN MODERATION
    # ==========================================================================

    @app.route('/add_report', methods=['GET', 'POST'])
    @login_required
    def add_report():
        """Submit a new vulnerability report (auto-approved only for admins)."""
        if request.method == 'POST':
            values, error = report_values()
            if error:
                flash(error, 'danger')
                return render_template('add_report.html', report=None), 400
            with database() as db:
                # Admin reports are auto-approved; regular user reports start hidden (`approved=False`).
                report = db.one(
                    'INSERT INTO reports (author,title,description,severity,approved) VALUES (%s,%s,%s,%s,%s) RETURNING id',
                    (g.user['username'], *values, is_admin()),
                )
                audit(db, 'Dodano zgłoszenie', report['id'])
            flash(t('flash.report_published') if is_admin() else t('flash.report_saved_pending'), 'success')
            return redirect(url_for('report_detail', report_id=report['id']))
        return render_template('add_report.html', report=None)

    @app.get('/reports/<int:report_id>')
    def report_detail(report_id):
        """Display a single report and its comments (IDOR-protected)."""
        with database() as db:
            report = visible_report(db, report_id)
            comments = db.all('SELECT * FROM comments WHERE report_id=%s ORDER BY created_at,id', (report_id,))
        can_edit = bool(g.user and (is_admin() or g.user['username'] == report['author']))
        can_withdraw = bool(g.user and not is_admin() and report['author'] == g.user['username'] and not report['approved'])
        return render_template('report.html', report=report, comments=comments, can_edit=can_edit, can_withdraw=can_withdraw)

    @app.route('/reports/<int:report_id>/edit', methods=['GET', 'POST'])
    @login_required
    def edit_report(report_id):
        """Edit an existing report (non-admin edits reset moderation state)."""
        with database() as db:
            report = visible_report(db, report_id)
            # Ownership check: only admins or the original author may edit.
            if not is_admin() and report['author'] != g.user['username']:
                abort(403)
            if request.method == 'POST':
                values, error = report_values()
                if error:
                    flash(error, 'danger')
                    return render_template('add_report.html', report=report), 400
                # Moderation Integrity: if a regular user edits an already-approved
                # report, reset `approved=False` and `status='Nowe'` so an admin
                # must re-verify the new content before it becomes public again.
                approved = bool(report['approved']) if is_admin() else False
                status = report['status'] if is_admin() else 'Nowe'
                db.execute(
                    'UPDATE reports SET title=%s,description=%s,severity=%s,approved=%s,status=%s,updated_at=CURRENT_TIMESTAMP WHERE id=%s',
                    (*values, approved, status, report_id),
                )
                audit(db, 'Edytowano zgłoszenie', report_id)
                flash(t('flash.report_updated') if is_admin() else t('flash.report_updated_pending'), 'success')
                return redirect(url_for('report_detail', report_id=report_id))
        return render_template('add_report.html', report=report)

    @app.post('/approve/<int:report_id>')
    @admin_required
    def approve_report(report_id):
        """Approve and publish a pending report (admin only)."""
        with database() as db:
            visible_report(db, report_id)
            db.execute('UPDATE reports SET approved=TRUE,updated_at=CURRENT_TIMESTAMP WHERE id=%s', (report_id,))
            audit(db, 'Zaakceptowano zgłoszenie', report_id)
        flash(t('flash.report_approved'), 'success')
        return redirect(url_for('report_detail', report_id=report_id))

    @app.post('/reports/<int:report_id>/status')
    @admin_required
    def change_status(report_id):
        """Update a report's workflow status and record the transition in audit logs."""
        status = request.form.get('status', '')
        if status not in STATUSES:
            abort(400, description=t('error.invalid_status'))
        with database() as db:
            report = visible_report(db, report_id)
            db.execute('UPDATE reports SET status=%s,updated_at=CURRENT_TIMESTAMP WHERE id=%s', (status, report_id))
            audit(db, 'Zmieniono status', report_id, f"{report['status']} → {status}")
        flash(t('flash.status_updated'), 'success')
        return redirect(url_for('report_detail', report_id=report_id))

    @app.post('/delete/<int:report_id>')
    @login_required
    def delete_report(report_id):
        """Delete a report (admins can delete any report; authors can withdraw own pending drafts)."""
        with database() as db:
            report = visible_report(db, report_id)
            if not is_admin() and not (report['author'] == g.user['username'] and not report['approved']):
                abort(403)
            # Log audit event BEFORE deleting so the report title is preserved.
            audit(db, 'Usunięto zgłoszenie', report_id, report['title'])
            db.execute('DELETE FROM reports WHERE id=%s', (report_id,))
        flash(t('flash.report_deleted') if is_admin() else t('flash.report_withdrawn'), 'info')
        return redirect(url_for('admin_panel') if is_admin() else url_for('my_reports'))

    # ==========================================================================
    # 8. COMMENTS
    # ==========================================================================

    @app.post('/comment/<int:report_id>')
    @login_required
    def add_comment(report_id):
        """Post a comment on an approved report."""
        content = request.form.get('content', '').strip()
        with database() as db:
            report = visible_report(db, report_id)
            if not report['approved']:
                abort(403, description=t('error.comment_unapproved'))
            if not 1 <= len(content) <= 2000:
                abort(400, description=t('error.comment_length'))
            db.execute('INSERT INTO comments (report_id,author,content) VALUES (%s,%s,%s)', (report_id, g.user['username'], content))
            audit(db, 'Dodano komentarz', report_id)
        flash(t('flash.comment_added'), 'success')
        return redirect(url_for('report_detail', report_id=report_id) + '#comments')

    @app.post('/comments/<int:comment_id>/delete')
    @login_required
    def delete_comment(comment_id):
        """Delete a comment (allowed for admins or the comment's author)."""
        with database() as db:
            comment = db.one('SELECT * FROM comments WHERE id=%s', (comment_id,))
            if not comment:
                abort(404)
            visible_report(db, comment['report_id'])
            if not is_admin() and comment['author'] != g.user['username']:
                abort(403)
            db.execute('DELETE FROM comments WHERE id=%s', (comment_id,))
            audit(db, 'Usunięto komentarz', comment['report_id'])
        flash(t('flash.comment_deleted'), 'info')
        return redirect(url_for('report_detail', report_id=comment['report_id']) + '#comments')

    # ==========================================================================
    # 9. CUSTOM ERROR HANDLERS & FLASK CLI COMMANDS
    # ==========================================================================

    @app.errorhandler(HTTPException)
    def http_error(error):
        """Render friendly localized error pages and audit unauthorized 403 attempts."""
        if error.code == 403 and g.get('user'):
            with database() as db:
                audit(db, 'Odmowa dostępu', detail=f'{request.method} {request.path}')
        messages = {
            403: t('error.403'),
            404: t('error.404'),
            405: t('error.405'),
            413: t('error.413'),
        }
        return render_template('error.html', code=error.code, message=messages.get(error.code, error.description)), error.code

    @app.errorhandler(500)
    def internal_error(error):
        """Never leak Python stack traces or SQL errors to end users."""
        return render_template('error.html', code=500, message=t('error.500')), 500

    # Manual operational CLI commands (e.g. `flask create-admin jan` when DEMO_MODE=0).
    @app.cli.command('init-db')
    def init_command():
        """CLI: initialize or migrate the database schema."""
        init_db()
        click.echo('Schemat bazy i migracja gotowe.')

    @app.cli.command('seed-demo')
    def seed_command():
        """CLI: populate demo accounts and sample reports."""
        seed_demo()
        click.echo('Dodano dane demonstracyjne. Dane logowania opisano w README.')

    @app.cli.command('create-admin')
    @click.argument('username')
    @click.password_option(confirmation_prompt=True)
    def admin_command(username, password):
        """CLI: create an administrator account when DEMO_MODE=0."""
        username = username.strip().lower()
        if not re.fullmatch(r'[a-z0-9_.-]{3,50}', username) or not password_meets_policy(password):
            raise click.ClickException(
                'Nieprawidłowy login lub hasło (10–128 znaków, wielka i mała litera, cyfra oraz znak specjalny).'
            )
        with database() as db:
            cur = db.execute("INSERT INTO users (username,password,role) VALUES (%s,%s,'admin') ON CONFLICT DO NOTHING", (username, generate_password_hash(password)))
            if not cur.rowcount:
                raise click.ClickException('Login jest zajęty. Nie zmieniono istniejącego konta.')
        click.echo('Utworzono administratora.')

    return app


# ==============================================================================
# 10. WSGI ENTRY POINT
# ==============================================================================
# Gunicorn loads this `app` object (`gunicorn ... app:app` in Dockerfile).
app = create_app()

if __name__ == '__main__':
    # LOCAL DEV ONLY: binds to 127.0.0.1 by default (Bandit B104 safe) with debug=False.
    # Production always runs via Gunicorn inside the Docker container.
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', 5000)), debug=False)
