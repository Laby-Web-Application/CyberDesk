# CyberDesk

**CyberDesk** is a security-hardened vulnerability reporting, moderation, and audit-tracking web application built with **Python 3.12 / Flask**, **PostgreSQL 15**, **Docker**, **AWS CloudFormation**, and **GitHub Actions DevSecOps pipelines**. Developed for a university cybersecurity engineering course at Wrocław University of Science and Technology (Grupa 5), it runs in production on AWS at `https://app.cyberdesk.com.pl`.

Rather than treating security as an afterthought, CyberDesk is engineered end-to-end with **defense in depth** across every layer — application logic, database privilege separation, container hardening, 3-tier cloud networking, and automated CI/CD security gates.

### Documentation Map
- **[README.md](README.md)** *(this file)* — Full overview of CyberDesk: features, internal request flow, database schema, AWS 3-tier architecture, L1–L10 roadmap, and local quickstart.
- **[CICD.md](CICD.md)** — CI/CD architecture, 6 blocking GitHub Actions security gates, keyless AWS OIDC + least-privilege IAM setup, and zero-downtime SSM rolling deployments.
- **[VALIDATION.md](VALIDATION.md)** — Verification strategy, all 51 automated `pytest` security/functional tests, SAST/SCA/IaC/Container/DAST scanner results, live audits, and accepted risks.

---

## 1. What CyberDesk Does

CyberDesk models a real-world **Vulnerability Disclosure & Triage Portal** with three distinct roles and strict isolation between public, draft, and administrative data:

- **Anonymous Visitors** can browse, filter (by severity, status, or keyword), and paginate **approved** vulnerability reports (pre-seeded in demo mode with 20 realistic 2025–2026 CVE disclosures), read report details and comments, switch the interface between **English** (default) and **Polish**, and register or sign in.
- **Authenticated Users** can submit new vulnerability reports (which enter a private **pending moderation** queue invisible to other users), edit their own reports (editing an already-approved report automatically returns it to moderation), withdraw their own unapproved drafts, post and delete their own comments on approved reports, change their password on `/account/password`, and monitor or remotely revoke their active login sessions on `/sessions`.
- **Administrators** see a persistent live pending-moderation count badge across all pages, review and approve pending reports on `/admin`, transition report workflow statuses (`New` → `Under Review` → `Fixed`), moderate any report or comment (cascading comment cleanup on report deletion), revoke any user's active sessions globally, search/filter/paginate the security audit log on `/admin/audit`, and export filtered reports or audit logs to **formula-safe CSV** or **JSON**.

### Application Tour

#### Report Center — Published Vulnerability Feed (`/`)
![CyberDesk Report Center](docs/screenshots/readme/01-report-center.png)

#### Report Detail & Discussion (`/reports/<id>`)
![CyberDesk Report Detail](docs/screenshots/readme/02-report-detail.png)

#### Admin Moderation Queue & CSV/JSON Exports (`/admin`)
![CyberDesk Admin Moderation Panel](docs/screenshots/readme/03-admin-moderation.png)

#### Security Audit Log (`/admin/audit`)
![CyberDesk Security Audit Log](docs/screenshots/readme/04-audit-log.png)

#### Active Session Monitoring & Remote Kill-Switch (`/sessions`)
![CyberDesk Active Session Monitoring](docs/screenshots/readme/05-active-sessions.png)

#### Self-Service Password Rotation (`/account/password`)
![CyberDesk Change Password](docs/screenshots/readme/06-change-password.png)

---

## 2. Inside the Application (`app.py`, `i18n.py`, `init.sql`)

### 2.1 Request Lifecycle

Every HTTP request entering CyberDesk passes through a uniform security pipeline before reaching any route handler or returning a response:

```text
  HTTPS Client
       │  (Route 53 -> AWS WAFv2 -> ALB TLS 1.2+ termination)
       ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ Gunicorn (PID 1, UID 10001 `cyberdesk`, DML-only DB role `cyberdesk_app`)
  │   1. ProxyFix (active ONLY when TRUST_PROXY=1)                          │
  │      -> Resolves real client IP (`X-Forwarded-For`) & `https` scheme    │
  │   2. `before_request` (`protect_request`)                               │
  │      -> Opens 1 reusable DB connection per request (`flask.g`)          │
  │      -> Global CSRF check (`hmac.compare_digest`) on ALL `POST` routes  │
  │      -> Validates `user_sessions` row (not revoked, idle <= 2h,         │
  │         absolute <= 24h); logs distinct IP / User-Agent changes         │
  │      -> Reads user `role` LIVE from `users` table (never from cookie)   │
  │   3. Route Handler                                                      │
  │      -> Enforces RBAC (`login_required` / `admin_required`) & IDOR 404  │
  │      -> Parameterized SQL (`%s`), LIKE wildcard escaping, CSV escaping  │
  │   4. `after_request` (`security_headers`)                               │
  │      -> Attaches CSP, HSTS, X-Frame-Options, X-Content-Type-Options,    │
  │         Referrer-Policy, Permissions-Policy, COOP, CORP, no-store       │
  └─────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Route Map

| Area | Endpoints | Access Control & Notes |
|---|---|---|
| **Public & Feed** | `GET /`, `GET /reports/<id>`, `GET /health`, `POST /language` | Public approved reports (`404` on unauthorized pending reports); `/language` enforces CSRF, allowlist (`en`/`pl`), and `safe_next_url()`. |
| **Authentication** | `GET/POST /register`, `GET/POST /login`, `POST /logout` | Per-IP registration rate limit (10/window), dual-bucket login rate limit (5/window → HTTP `429` + `Retry-After`), timing-safe `dummy_hash`, safe `?next=` redirect, POST-only logout. |
| **Account & Sessions** | `GET/POST /account/password`, `GET /sessions`, `POST /sessions/<sid>/revoke`, `POST /sessions/revoke-all` | Authenticated users only; password change revokes all other sessions & rotates CSRF; foreign session revocation returns `404` (IDOR defense); admins can revoke globally. |
| **Reports & Comments** | `GET /my-reports`, `GET/POST /add_report`, `GET/POST /reports/<id>/edit`, `POST /delete/<id>`, `POST /comment/<id>`, `POST /comments/<id>/delete` | Ownership checks enforced server-side; editing an approved report resets `approved=FALSE`; authors may withdraw only their own pending drafts; commenting on pending reports returns `403`. |
| **Administration** | `GET /admin`, `POST /approve/<id>`, `POST /reports/<id>/status`, `GET /admin/audit`, `GET /admin/export/<fmt>`, `GET /admin/audit/export/<fmt>` | Strict live-DB `admin` role required (`403` + audit event on violation); exports support `csv` (formula-neutralized) and `json` honoring active query filters. |

### 2.3 Database Schema (`init.sql`)

The schema is 100% idempotent (`CREATE TABLE/INDEX IF NOT EXISTS`) and runs identically on **PostgreSQL 15** (production & Docker Compose) and **SQLite** (local preview & `pytest` via the built-in dialect wrapper in `app.py`):

| Table | Purpose & Key Constraints |
|---|---|
| `users` | Accounts with salted Werkzeug password hashes, DB-level `CHECK (role IN ('user','admin'))`, and functional unique index `users_username_lower` (`LOWER(username)`) blocking case-variant duplicates. |
| `reports` | Vulnerability disclosures with DB-level allowlists on `severity` and `status`, `approved` moderation flag, and indexes on `author` and `approved`. |
| `comments` | Report discussions linked via `report_id REFERENCES reports(id) ON DELETE CASCADE` so deleting a report never leaves orphaned comments. |
| `login_attempts` | Distributed brute-force & registration rate-limiting buckets keyed by SHA-256 hashes of client IP / account — shared across all Gunicorn workers and EC2 instances behind the ALB. |
| `audit_events` | Append-only security and moderation trail (logins, failures, rate-limit lockouts, `403` denials, session anomalies/revocations, password changes, moderation actions, exports). Indexed on `event`. |
| `user_sessions` | Server-side session registry (`secrets.token_urlsafe(32)` IDs, `user_id` FK with cascade, `ip`, `user_agent`, `created_at`, `last_seen`, `revoked`) powering expiration, anomaly auditing, and remote kill-switches. |

---

## 3. Defense-in-Depth Security Architecture

### 3.1 Application & Configuration Hardening (`app.py`, `static/`)
- **Authentication & Passwords:** Salted Werkzeug hashing, enforced password complexity (length ≥ 10, uppercase, lowercase, digit, special character), constant-time dummy hash check on unknown usernames, and per-IP + per-account HTTP `429` rate limiting.
- **Session & CSRF Defense:** Global CSRF check (`hmac.compare_digest`) on every `POST` route; CSRF rotation on login and password change; `HttpOnly; SameSite=Lax` cookies (`Secure` in production); server-side idle (2h) and absolute (24h) session expiration with probabilistic stale-session pruning on login; mid-session IP and User-Agent change auditing; single-session and bulk remote kill-switches.
- **Injection & Output Hardening:** 100% parameterized SQL queries, escaped `LIKE` wildcards (`%`, `_`), Jinja2 auto-escaping against stored XSS, `safe_next_url()` open-redirect defense, and spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@` prefixed with `'`) in CSV exports.
- **Strict HTTP Headers & Zero External CDNs:** Locally bundled Bootstrap 5.3.3 (`static/vendor/`) and zero inline JavaScript allow a strict `Content-Security-Policy`, paired with `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Cache-Control: no-store`.

### 3.2 Container & Database Least Privilege (`Dockerfile`, `entrypoint.sh`, `scripts/bootstrap_db.py`)
- **Hardened Container Image:** Built on `python:3.12-slim` with `apt-get upgrade`, upgraded `pip`/`setuptools`, stripped `ensurepip`/`.whl` archives, application code owned by `root:root`, and execution dropped to unprivileged user `cyberdesk` (UID `10001`).
- **Hardened Runtime:** Read-only root filesystem, `cap_drop: ALL`, `no-new-privileges:true`, `/tmp` mounted `noexec,nosuid,nodev`, and Gunicorn request-line/header-size limits.
- **Two-Phase DB Privilege Drop:** On boot, `entrypoint.sh` runs `scripts/bootstrap_db.py` as schema owner `cyberdesk` under PostgreSQL advisory lock `pg_advisory_lock(74210001)` (safe when multiple EC2 instances boot simultaneously), grants DML-only privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) to `cyberdesk_app`, erases `ADMIN_DB_PASS` and `APP_DB_PASS` via `unset`, and `exec`s Gunicorn as PID 1 using `cyberdesk_app`. Even under RCE, the web process cannot `DROP` or `ALTER` tables.

### 3.3 Cloud Infrastructure — 3-Tier AWS Stack (`cyberdesk-template.yaml`)

Deployed in `eu-north-1` across two Availability Zones with zero public SSH access:

```text
  Internet Users (https://app.cyberdesk.com.pl)
       │  Route 53 A-Alias  (+ optional CloudFront CDN)
       ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ PUBLIC SUBNETS (AZ-a, AZ-b)                                             │
  │   • AWS WAFv2 (Common, SQLi, KnownBadInputs, IP Rep, Anon IP, RateLimit)│
  │     └── Logs -> CloudWatch Logs (`aws-waf-logs-CyberDesk`)              │
  │   • Application Load Balancer (ACM TLS 1.2+, HTTP 80 -> HTTPS 301)      │
  │   • NAT Gateway (outbound ECR/Secrets/SSM access for private EC2)       │
  └─────────────────────────────────────────────────────────────────────────┘
       │  HTTP :5000 (ALBSG -> AppSG only)
       ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ PRIVATE APP SUBNETS (AZ-a, AZ-b) — No public IPs, No SSH (port 22)      │
  │   • EC2 Auto Scaling Group (Amazon Linux 2023, IMDSv2 required,         │
  │     encrypted EBS, SSM Session Manager & Run Command only)              │
  │   • Pulls immutable image from Amazon ECR + secrets from Secrets Manager│
  └─────────────────────────────────────────────────────────────────────────┘
       │  PostgreSQL :5432 + TLS (`DB_SSLMODE=require`, AppSG -> DBSG only)
       ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ PRIVATE DB SUBNETS (AZ-a, AZ-b) — PubliclyAccessible: false             │
  │   • Amazon RDS PostgreSQL 15 (Multi-AZ, encrypted storage,              │
  │     DBParameterGroup: rds.force_ssl=1, log_connections=1,               │
  │     log_disconnections=1)                                               │
  └─────────────────────────────────────────────────────────────────────────┘
  Cross-cutting: VPC Flow Logs (TrafficType: REJECT -> CloudWatch, CIS 3.9)
                 AWS Secrets Manager (DbAdminSecret, DbAppSecret, FlaskSecret)
                 Opt-in AWS GuardDuty detector
```

---

## 4. CI/CD & Automated Verification

Every pull request into `main` must pass **6 blocking GitHub Actions security gates** (`.github/workflows/ci.yml`):
1. **Lint & Test:** `ruff check .` + **51 / 51** `pytest` functional and security tests.
2. **SAST & Dependencies:** `bandit -r . -ll -x ./tests` + `pip-audit -r requirements.txt` (0 CVEs).
3. **Secret Scan:** `Gitleaks` across full Git history.
4. **IaC Scan:** `cfn-lint` (0 errors) + `Checkov` (**63 passed, 0 failed, 11 documented skips**).
5. **Container Scan:** Docker build + `Trivy` (**0 fixable HIGH/CRITICAL CVEs**).
6. **DAST:** Live `docker compose` (Gunicorn + PostgreSQL 15) scanned by **OWASP ZAP Baseline**.

After merging to `main`, `.github/workflows/deploy.yml` pauses for **manual reviewer approval** in the `production` GitHub Environment, authenticates via **keyless AWS OIDC** (`infra/cyberdesk-cicd.yaml`), syncs CloudFormation, pushes an immutable commit-SHA image to ECR, updates `/cyberdesk/image-tag` in SSM Parameter Store, runs a zero-downtime one-instance-at-a-time rolling deploy (`infra/rollout.sh`), and verifies `https://app.cyberdesk.com.pl/health`.

See **[CICD.md](CICD.md)** for full pipeline setup and **[VALIDATION.md](VALIDATION.md)** for detailed test and scanner evidence.

---

## 5. Course Milestones & Feature Roadmap (L1–L10)

| Phase | Scope | Status & Key Deliverables |
|---|---|---|
| **L1–L2** | Core Web Application & Security Baseline | **Completed** — Flask + PostgreSQL app, auth/RBAC/IDOR/CSRF/XSS/SQLi defenses, moderation & comments, local Bootstrap 5.3.3, 20 realistic CVE demo reports. |
| **L3–L4** | Cloud Architecture & AWS Implementation | **Completed** — 3-tier `cyberdesk-template.yaml` in `eu-north-1` (ALB + ACM TLS on `app.cyberdesk.com.pl`, private EC2 ASG, private Multi-AZ RDS PostgreSQL 15). |
| **L5–L6** | CI/CD & DevSecOps Security Gates | **Completed** — 6 blocking CI gates, keyless OIDC (`infra/cyberdesk-cicd.yaml`), immutable ECR tags, manual `production` gate, SSM rolling deploy (`infra/rollout.sh`), `ProxyFix`, `bootstrap_db.py`. |
| **L7** | Security in Code, Config & Environment | **Completed** — Server-side `user_sessions` (idle/absolute TTL, IP/UA anomaly auditing, single & bulk kill-switches), login & registration rate limiting, strict HTTP headers, `DB_SSLMODE=require`, AWS WAFv2, opt-in CloudFront & GuardDuty. |
| **L8** | Infrastructure & Container Hardening (CIS / STIG / OWASP) | **Completed** — RDS `DBParameterGroup` (`rds.force_ssl=1`, connection/disconnection logs), `VPCFlowLog` (`REJECT` to CloudWatch, CIS 3.9), hardened Docker/Gunicorn runtime, SecurityHeaders.com & SSL Labs audits. |
| **L9** | Solution Security Testing | **Pending** — Reserved for the upcoming broad application and infrastructure security testing campaign. |
| **L10** | Beyond-Requirements Features & UX/Admin Enhancements | **Completed** — Bilingual **EN/PL** switcher (`i18n.py`), self-service password change (`/account/password`), safe `?next=` post-login redirect, author draft withdrawal, audit log filtering/search/pagination, formula-safe CSV & JSON exports, global admin pending badge. |

---

## 6. Quickstart — Running CyberDesk Locally

### Option A — Instant Local Preview (SQLite, No Docker Required)
Ideal for inspecting the UI and testing routes in seconds:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt
python preview_server.py
```

Open `http://127.0.0.1:5000`. With `DEMO_MODE=1` (enabled by default in preview mode), two interactive demo accounts are seeded:
- **Admin:** `admin` / `CyberDeskAdmin!2026`
- **User:** `user` / `CyberDeskUser!2026`

### Option B — Full Production-Like Stack (Docker Compose + PostgreSQL 15 + Gunicorn)
Runs the hardened read-only container, `entrypoint.sh` privilege drop, and PostgreSQL 15 locally:

```bash
python3 setup_local.py                  # Generates chmod 0600 .env with CSPRNG secrets
docker compose up -d --build --wait
curl -fsS http://localhost:5000/health  # -> {"status":"ok"}
```

To tear down the local stack and volumes:
```bash
docker compose down -v
```

### Option C — Run the Automated Test & Security Verification Suite
```bash
pip install -r requirements-dev.txt -r requirements-ci.txt
ruff check .
python -m pytest tests -v               # 51 functional & security tests
bandit -r . -ll -x ./tests,./venv
pip-audit -r requirements.txt
cfn-lint cyberdesk-template.yaml infra/cyberdesk-cicd.yaml
checkov -f cyberdesk-template.yaml -f infra/cyberdesk-cicd.yaml --framework cloudformation --compact --quiet
```

---

## 7. Repository Layout

```text
CyberDesk/
├── app.py                       # Main Flask app, DB wrapper, auth/sessions, CSRF, routes, headers
├── i18n.py                      # Bilingual EN/PL translation catalog & localization helpers
├── init.sql                     # Idempotent PostgreSQL/SQLite schema (6 tables + constraints/indexes)
├── entrypoint.sh                # Bootstraps DB as owner, unsets admin secret, execs Gunicorn as cyberdesk_app
├── Dockerfile                   # Hardened non-root Python 3.12-slim + Gunicorn container image
├── docker-compose.yml           # Local hardened PostgreSQL 15 + Gunicorn stack (also used by CI DAST)
├── preview_server.py            # Zero-Docker local SQLite preview server (127.0.0.1:5000)
├── setup_local.py               # Atomic chmod 0600 `.env` generator with CSPRNG passwords
├── scripts/
│   └── bootstrap_db.py          # Advisory-locked RDS/Postgres schema & `cyberdesk_app` DML privilege setup
├── templates/                   # Jinja2 templates (auto-escaped, EN/PL localized, zero inline JS)
├── static/                      # Local CSS, JS, SVG icons, and vendored Bootstrap 5.3.3 (no CDNs)
├── tests/
│   ├── test_app.py              # 48 functional & security tests (auth, RBAC, IDOR, CSRF, XSS, export, i18n)
│   └── test_proxy.py            # 3 reverse-proxy tests (ALB ProxyFix, HSTS, per-client rate limiting)
├── cyberdesk-template.yaml      # 3-tier AWS CloudFormation application stack (VPC, WAFv2, ALB, ASG, RDS)
├── infra/
│   ├── cyberdesk-cicd.yaml      # Decoupled AWS CI/CD bootstrap stack (GitHub OIDC, ECR, least-privilege IAM)
│   └── rollout.sh               # Zero-downtime SSM Run Command rolling deploy script (no SSH)
├── .github/workflows/
│   ├── ci.yml                   # 6 blocking CI security gates (SHA-pinned actions)
│   └── deploy.yml               # Production CD workflow with manual approval & HTTPS smoke test
├── requirements*.txt            # Pinned runtime (`requirements.txt`), dev, and CI scanner dependencies
├── ruff.toml / .trivyignore / .zap/rules.tsv  # Linter, Trivy exception, and OWASP ZAP rule configs
├── CICD.md                      # Detailed CI/CD & AWS OIDC documentation
└── VALIDATION.md                # Comprehensive testing, SAST/DAST/IaC validation & accepted risks
```
