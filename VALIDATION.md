# CyberDesk — Verification, Testing & Security Validation

This document explains **how CyberDesk is verified end-to-end** — from isolated unit and security tests on a developer laptop, through six blocking CI/CD security gates, to live infrastructure hardening and external HTTPS/header checks on AWS (`https://app.cyberdesk.com.pl`).

It is written so that someone reading the repository for the first time can follow one continuous chain of reasoning: *what risks exist at each layer of the system, which automated or manual checks verify our defenses against them, where those checks live in the codebase, and what boundaries or accepted risks remain.*

---

## 1. Defense-in-Depth Validation Architecture

No single scanner or test suite can prove that a web application and its cloud infrastructure are secure. CyberDesk therefore validates every change across **five concentric layers**. A failure at any automated gate blocks merging into `main` and prevents deployment to production.

```text
  Developer / Pull Request
             │
             ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ LAYER 1 — Code Quality & Application Security Tests (Local + CI Gate 1) │
  │   • ruff (E4/E7/E9/F lint rules)                                        │
  │   • pytest: 51 functional & security tests (48 in tests/test_app.py +   │
  │     3 in tests/test_proxy.py) covering auth, password policy, CSRF,     │
  │     RBAC, IDOR, XSS, SQLi, rate-limiting, session expiration & kill-    │
  │     switches, audit filtering/export, CSV formula defense, i18n & ALB   │
  └─────────────────────────────────────────────────────────────────────────┘
             │
             ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ LAYER 2 — Static Analysis, Supply Chain & Secrets (CI Gates 2 & 3)      │
  │   • Bandit (SAST, Medium/High severity fails build)                     │
  │   • pip-audit (SCA against PyPI/OSV advisories on pinned requirements)  │
  │   • Gitleaks (full git history scan for leaked credentials)             │
  └─────────────────────────────────────────────────────────────────────────┘
             │
             ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ LAYER 3 — Infrastructure-as-Code & CIS/STIG Compliance (CI Gate 4)      │
  │   • cfn-lint (CloudFormation schema, intrinsic functions, properties)   │
  │   • Checkov (63 passed, 0 failed, 11 documented exceptions)             │
  └─────────────────────────────────────────────────────────────────────────┘
             │
             ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ LAYER 4 — Container, DB Least Privilege & Live DAST (CI Gates 5 & 6)    │
  │   • Docker build + Trivy (0 fixable HIGH/CRITICAL CVEs)                 │
  │   • Real PostgreSQL + Gunicorn stack (`docker compose`)                 │
  │   • OWASP ZAP Baseline DAST (enforcing `.zap/rules.tsv`)                │
  └─────────────────────────────────────────────────────────────────────────┘
             │  (merge to `main` + manual Production approval)
             ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ LAYER 5 — Live AWS Runtime & External Audits (app.cyberdesk.com.pl)     │
  │   • Post-deploy `/health` smoke test in `deploy.yml`                    │
  │   • External TLS & header audits (SSL Labs, SecurityHeaders.com)        │
  │   • Runtime AWS controls (WAFv2, VPC Flow Logs, RDS forced SSL)         │
  └─────────────────────────────────────────────────────────────────────────┘
```

### Verification Summary at a Glance

| Layer | Tool / Mechanism | Scope | Current Result | Blocking? |
|---|---|---|---|---|
| **Code Lint** | `ruff==0.17.6` (`ruff.toml`) | All Python files | **0 errors** | Yes (CI Gate 1) |
| **Functional & Security Tests** | `pytest==8.3.5` (`tests/`) | 48 app + 3 reverse-proxy tests | **51 / 51 passed** | Yes (CI Gate 1) |
| **SAST** | `bandit==1.9.4` | Application & scripts (`-ll -x ./tests`) | **0 Medium/High findings** | Yes (CI Gate 2) |
| **SCA (Dependencies)** | `pip-audit==2.10.1` | Pinned `requirements.txt` | **0 known CVEs** | Yes (CI Gate 2) |
| **Secret Scanning** | `Gitleaks` (`v3.0.0`, SHA-pinned) | Full Git history (`fetch-depth: 0`) | **Clean on all PRs** | Yes (CI Gate 3) |
| **IaC Syntax** | `cfn-lint==1.61.0` | `cyberdesk-template.yaml`, `infra/cyberdesk-cicd.yaml` | **0 errors** | Yes (CI Gate 4) |
| **IaC Security (CIS/STIG)** | `checkov==3.4.6` | Both CloudFormation templates | **63 passed, 0 failed, 11 skips** | Yes (CI Gate 4) |
| **Container CVEs** | `Trivy` (`v0.69.3`, SHA-pinned) | Built `cyberdesk:<sha>` image | **0 fixable HIGH/CRITICAL** | Yes (CI Gate 5) |
| **DAST** | `OWASP ZAP Baseline` (`v0.15.0`) | Live Gunicorn + PostgreSQL 15 stack | **0 FAIL alerts** | Yes (CI Gate 6) |
| **Live Production** | Smoke test, SSL Labs, SecurityHeaders.com | `https://app.cyberdesk.com.pl` | **Verified post-deploy** | Smoke test yes |

---

## 2. Verification Mapped to Course Phases (L1–L10)

Rather than listing commits strictly in chronological order, the summary below groups CyberDesk's verified capabilities by **which course milestone requirement they fulfill** (L1–L8), leaves **L9** reserved for the upcoming comprehensive security testing phase, and collects all beyond-requirements enhancements under **L10**.

1. **L1–L2 — Core Application & Security Baseline:**
   - Flask + PostgreSQL vulnerability reporting & moderation app (with an isolated SQLite test adapter in `app.py`) and local Bootstrap 5.3.3 assets (`static/` — zero CDN dependency).
   - Verified authentication and registration (salted Werkzeug password hashes, password complexity policy, case-insensitive username uniqueness, mass-assignment defense, parameterized SQLi-safe queries), global CSRF protection, Jinja2 XSS auto-escaping, RBAC & IDOR (`404` on unauthorized pending reports), report moderation/re-approval, comment cascade deletion, filtering & pagination (including SQL `LIKE` wildcard escaping), and idempotent schema/demo seeding (20 realistic 2025–2026 CVE reports).
2. **L3–L4 — Cloud Architecture & AWS Deployment:**
   - Provisioned the 3-tier AWS stack (`cyberdesk-template.yaml`) in `eu-north-1`: Application Load Balancer with ACM TLS certificate on `app.cyberdesk.com.pl`, HTTP-to-HTTPS `301` redirect, EC2 Auto Scaling Group in private subnets, and private Multi-AZ RDS PostgreSQL 15.
   - Verified public HTTPS reachability, TLS termination, and private database connectivity across availability zones.
3. **L5–L6 — CI/CD & DevSecOps Security Gates:**
   - Validated the real PostgreSQL deployment path on PostgreSQL 16 configured to mirror AWS RDS (non-superuser schema owner with `CREATEROLE`): three concurrent executions of `scripts/bootstrap_db.py` serialized by `pg_advisory_lock(74210001)`, `entrypoint.sh` scrubbing admin/app passwords and launching Gunicorn as DML-only `cyberdesk_app`, `/health` checks, and confirmed inability of `cyberdesk_app` to execute `DROP TABLE`.
   - Verified reverse-proxy behavior in `tests/test_proxy.py` (`TRUST_PROXY=1`, `ProxyFix`, HSTS emission behind ALB TLS termination, header-spoofing rejection without a trusted proxy, and per-client brute-force isolation).
   - Enforced all 6 blocking GitHub Actions CI gates (`.github/workflows/ci.yml`) — `ruff`, `pytest`, `bandit`, `pip-audit`, `Gitleaks`, `cfn-lint`, `Checkov`, Docker + `Trivy`, and live `OWASP ZAP` DAST against `docker compose`.
4. **L7 — Security in Code, Configuration & Environment:**
   - **Code:** Server-side session lifecycle (`user_sessions`, 2-hour idle & 24-hour absolute server-side timeouts, probabilistic stale-session pruning on login), distinct IP vs. User-Agent anomaly detection logged to `audit_events`, single-session and role-scoped bulk remote kill-switches (`/sessions/<sid>/revoke` with IDOR `404` & self-revoke, `/sessions/revoke-all`), dual-bucket login rate limiting + per-IP registration rate limiting (HTTP `429` + `Retry-After`), security event auditing (account creation, failed logins, registration lockouts, HTTP `403` access denials), and open-redirect defense (`safe_next_url()`).
   - **Configuration:** Strict HTTP security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`, `Cache-Control: no-store`), `DB_SSLMODE=require`, and per-request DB connection reuse.
   - **Environment:** AWS WAFv2 (AWS Managed Common, SQLi, KnownBadInputs, IP Reputation, Anonymous IP, and rate-limit rules), plus opt-in CloudFront and GuardDuty.
5. **L8 — Infrastructure & Container Hardening (CIS Benchmarks, DISA STIGs, OWASP Secure Headers):**
   - Added hardened RDS PostgreSQL 15 `DBParameterGroup` (`rds.force_ssl = 1`, `log_connections = 1`, `log_disconnections = 1`) and `VPCFlowLog` (`TrafficType: REJECT` to CloudWatch Logs with 7-day retention, CIS AWS 3.9).
   - Hardened the Docker & Gunicorn runtime (`cyberdesk` UID 10001, `root:root` code ownership, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges:true`, `/tmp` with `noexec,nosuid,nodev`, Gunicorn request/header caps).
   - Verified via `cfn-lint`, `checkov` (0 failures), SecurityHeaders.com, and Qualys SSL Labs on `https://app.cyberdesk.com.pl`.
6. **L9 — Solution Security Testing *(Pending — To Be Added)*:**
   - *Reserved for the upcoming broad application and infrastructure security testing campaign (full SAST, active DAST, and cloud posture testing results will be documented here once completed).*
7. **L10 — Beyond-Requirements Features & Security-Hardened Enhancements:**
   - Additional capabilities implemented beyond the core L1–L8 course scope, each verified with dedicated automated tests in `tests/test_app.py`:
     - **Bilingual EN/PL Interface (`i18n.py`, `POST /language`):** English default with instant EN/PL toggle, hardened `cyberdesk_lang` cookie (`HttpOnly; SameSite=Lax`) persisting across `session.clear()`, CSRF enforcement, language allowlist, and open-redirect blocking.
     - **Self-Service Password Change (`/account/password`):** Current-password check, complexity enforcement, automatic revocation of all other active sessions, CSRF rotation, and audit logging.
     - **Safe Post-Login Redirect (`?next=`):** Preserves protected target URLs across login and failed-login retries while blocking external/protocol-relative open redirects.
     - **Draft Withdrawal for Authors:** Authors can withdraw their own pending reports (`POST /delete/<id>`), while published reports stay protected (`403`) and other users receive `404`.
     - **Admin Audit Log Filtering, Search & Pagination (`/admin/audit`):** Event-type filter, wildcard-safe actor/detail search, and pagination.
     - **Safe CSV & JSON Export (`/admin/export/<fmt>`, `/admin/audit/export/<fmt>`):** RBAC-protected exports honoring active filters, neutralizing CSV spreadsheet formula injection (`=`, `+`, `-`, `@`), and logging every export in `audit_events`.
     - **Global Admin Pending-Moderation Badge:** Live pending-report count rendered in the sidebar across all pages for admins only.

---

## 3. Layer 1 — Automated Functional & Security Test Suite (`pytest`)

Every test in `tests/test_app.py` (48 tests) and `tests/test_proxy.py` (3 tests) executes against a **fresh, isolated Flask application** created via `create_app()` and backed by a disposable SQLite database inside pytest's `tmp_path`. Before each test runs, `init_db()` builds the schema and `seed_demo()` populates the 2 interactive demo accounts (`admin`, `user`), 5 non-loginable realistic author personas, and 20 realistic vulnerability reports (17 approved, 3 pending).

### 3.1 Security & Functional Domains Covered (51 Tests)

| Security Domain | Test Functions | What Is Proven | Code Reference |
|---|---|---|---|
| **Registration, Password Policy & Rate Limit** | `test_registration_hash_and_fixed_user_role`, `test_registration_validation` (×7), `test_duplicate_case_insensitive_registration`, `test_registration_rate_limit` | Passwords are stored as salted Werkzeug hashes; mass-assigned `role=admin` is ignored; username rules and password complexity (length, upper, lower, digit, symbol) return `400`; case-variant duplicates (`Alice` vs `ALICE`) are blocked by `users_username_lower`; 10 registration attempts per IP trigger HTTP `429` + `Retry-After` + audit event. | `app.py` (`/register`, `login_attempts`), `init.sql` (`users_username_lower`) |
| **Authentication, SQLi, Brute Force & `?next=`** | `test_sql_injection_is_not_login`, `test_login_rate_limit`, `test_login_next_redirect_and_open_redirect_defense` | `' OR 1=1 --` fails with `401` via parameterized queries; 5 bad logins trigger HTTP `429` + `Retry-After`; protected GET routes preserve safe `?next=` targets through login and failed-login retries while external/protocol-relative URLs fall back to `/`. | `app.py` (`/login`, `safe_next_url()`) |
| **Self-Service Password Change** | `test_change_password_validation_session_invalidation_and_audit` | `/account/password` enforces auth, CSRF, current-password check, complexity, and non-reuse; on success, rotates CSRF, immediately revokes all other active sessions for that user (leaving current session & other users intact), invalidates the old password, and writes `Password changed` to `audit_events`. | `app.py` (`/account/password`, `user_sessions`) |
| **CSRF & Session Integrity** | `test_missing_and_wrong_csrf`, `test_login_rotation_logout_and_cookie_flags`, `test_sessions_cannot_supply_admin_role` | Missing, forged, or non-ASCII CSRF tokens return `400` globally on all `POST` routes; login rotates `_csrf`; cookies set `HttpOnly; SameSite=Lax`; `GET /logout` returns `405`; tampering with `session['role']` fails because roles are read live from the database on every request. | `app.py` (`csrf_token()`, `before_request`, `is_admin()`) |
| **Session Lifecycle, Anomaly Auditing & Kill-Switches** | `test_session_monitoring_revocation_and_anomaly`, `test_revoke_all_other_sessions_user_scope`, `test_revoke_all_other_sessions_admin_scope`, `test_revoke_session_idor_404_and_self_revoke`, `test_session_server_side_idle_and_absolute_expiration`, `test_stale_session_pruning_on_login` | Tracks sessions in `user_sessions`; logs IP/UA changes to `audit_events`; enforces 2h idle and 24h absolute server-side expiration and prunes stale/revoked rows probabilistically on login; `/sessions/<sid>/revoke` returns `404` on other users' sessions (IDOR defense) and cleanly redirects self-revocations to `/login`; `/sessions/revoke-all` revokes only own other sessions for regular users and all other sessions globally for admins. | `app.py` (`user_sessions`, `/sessions`, `/sessions/<sid>/revoke`, `/sessions/revoke-all`) |
| **IDOR, RBAC & Report Workflow** | `test_public_and_hidden_reports`, `test_create_and_view_own_pending`, `test_report_server_validation` (×3), `test_user_cannot_edit_others_or_moderate`, `test_hidden_report_no_access_by_id`, `test_edit_requires_reapproval`, `test_admin_approval_status_edit_and_audit`, `test_author_can_withdraw_own_pending_report_only`, `test_admin_pending_badge_visible_on_all_pages` | Pending reports return `404` to anonymous and other users; mass-assigned `approved`/`author`/`status` are ignored; regular users get `403` on others' edits and `/admin*`; editing an approved report resets `approved=False` and `status='Nowe'`; authors can withdraw only their own pending drafts (published → `403`, others → `404`); live admin pending badge renders across all pages for admins only. | `app.py` (`visible_report()`, `admin_required()`, `report_values()`, `/delete/<id>`) |
| **Stored XSS, Comments & Wildcard-Safe Search** | `test_stored_xss_in_title_and_description`, `test_comments_escaping_authorization_and_cascade`, `test_pending_cannot_be_commented_and_empty_rejected`, `test_filters_and_pagination`, `test_search_like_wildcards_escaped` | `<script>` and `<img onerror=...>` payloads are HTML-escaped; pending reports reject comments (`403`); comment delete enforces ownership/admin; deleting a report cascades comments and logs an audit event; `?q=` safely handles SQLi payloads and escapes literal `%`/`_` SQL `LIKE` wildcards. | `app.py` (`/` list query, `/comment/<id>`, `/delete/<id>`) |
| **Audit Trail & Safe CSV/JSON Export** | `test_audit_registration_and_forbidden_access`, `test_audit_log_filtering_and_pagination`, `test_admin_report_export_csv_formula_neutralization_and_json`, `test_admin_audit_export_csv_and_json` | Logs account creation and HTTP `403` denials; `/admin/audit` supports event filtering, wildcard-safe search, and pagination; `/admin/export/<fmt>` and `/admin/audit/export/<fmt>` enforce admin RBAC, honor active filters, neutralize CSV formula injection (`=CMD\|...`, `@SUM(...)`, `=HYPERLINK(...)` prefixed with `'`), emit `Content-Disposition: attachment`, and audit every export. | `app.py` (`/admin/audit`, `/admin/export/<fmt>`, `/admin/audit/export/<fmt>`) |
| **Headers, DB Reuse & Idempotency** | `test_headers_error_pages_and_post_csrf`, `test_idempotent_database_init`, `test_per_request_db_connection_reuse` | Verifies all 7 security headers + `Cache-Control: no-store`, `/health`, custom `404`, and global POST CSRF; confirms `init_db()` / `seed_demo()` never duplicate rows and extra author personas remain non-loginable; confirms each authenticated request reuses a single DB connection across `before_request` and the route handler. | `app.py` (`security_headers()`, `database()`, `init_db()`, `seed_demo()`) |
| **Bilingual i18n & Open-Redirect Defense** | `test_default_english_and_polish_language_toggle`, `test_language_toggle_security_csrf_validation_and_open_redirect` | Defaults to English (`<html lang="en">`), toggles to Polish via CSRF-protected `POST /language` with `HttpOnly; SameSite=Lax` cookie `cyberdesk_lang`, survives `login()`/`logout()`, rejects unsupported languages (`de` → `400`), and neutralizes external redirects. | `app.py` (`current_lang()`, `safe_next_url()`, `/language`), `i18n.py` |
| **Reverse Proxy (`ProxyFix`)** | `test_hsts_sent_when_alb_terminates_tls`, `test_forwarded_headers_ignored_without_trusted_proxy`, `test_login_lockout_is_per_client_behind_proxy` | Behind AWS ALB (`TRUST_PROXY=1`), `X-Forwarded-Proto: https` enables 1-year `Strict-Transport-Security` and `X-Forwarded-For` isolates HTTP `429` lockouts per real client IP; without `TRUST_PROXY=1`, spoofed `X-Forwarded-*` headers are ignored. | `app.py` (`ProxyFix`), `tests/test_proxy.py` |

### 3.2 Concrete Examples from the Test Suite

**Example 1 — Proving CSV Formula-Injection Neutralization & Export Auditing (`tests/test_app.py:813-857`):**

```python
assert post(admin_client, '/add_report', {
    'title': "=CMD|' /C calc'!A0",
    'description': '@SUM(1+1) formula test payload',
    'severity': 'Krytyczna',
}).status_code == 302

csv_res = admin_client.get('/admin/export/csv?severity=Krytyczna')
rows = list(csv.DictReader(io.StringIO(csv_res.text)))
formula_row = next(r for r in rows if "CMD|' /C calc'!A0" in r['title'])
assert formula_row['title'].startswith("'=")
assert formula_row['description'].startswith("'@")
```

**Example 2 — Proving Server-Side Idle & Absolute Session Expiration (`tests/test_app.py:514-548`):**

Even if an attacker retains a valid signed Flask cookie, backdating `last_seen` beyond the 2-hour idle TTL or `created_at` beyond the 24-hour absolute TTL causes `before_request` to reject the request (`302` to `/login`), clear the cookie, hide the expired row from `/sessions`, and exclude it from `/sessions/revoke-all`.

**Example 3 — Proving Per-Client Rate Limiting Behind AWS ALB (`tests/test_proxy.py:74-96`):**

Without `ProxyFix`, every user behind an Application Load Balancer appears to share the ALB's private IP, so one attacker triggering HTTP `429` would lock out all legitimate users. `test_login_lockout_is_per_client_behind_proxy` sends 8 bad logins from `X-Forwarded-For: 203.0.113.7` (confirming `429`), and then immediately verifies that a second client at `198.51.100.9` still receives `401` (not `429`).

---

## 4. Layer 2 — Static Analysis (SAST), Dependency Auditing (SCA) & Secret Scanning

Code tests prove that known scenarios work; static and supply-chain scanners catch subtle bug classes, vulnerable third-party libraries, and accidental credential leaks before code ever reaches production.

### 4.1 Linting (`ruff==0.17.6`)
Configured explicitly in `ruff.toml` (`target-version = "py312"`, `line-length = 200`, selecting `E4`, `E7`, `E9`, `F`, with `E701`/`E702` ignored for compact single-line guards). Running `ruff check .` passes with **0 errors**.

### 4.2 Static Application Security Testing (`bandit==1.9.4`)
CI runs `bandit -r . -ll -x ./tests`, failing the build on any **Medium** or **High** severity finding in application or bootstrap code (`./tests` is excluded because `pytest` intentionally uses `assert`).

Only **six** lines in the entire codebase carry an explicit suppression (`app.py:861, 866, 904` for report listing/export and `app.py:996, 1000, 1037` for audit log listing/export):
```python
# nosec justification: `where` joins only hard-coded fragments (column names
# and `%s` placeholders); every user value goes through `params`.
total = db.one('SELECT COUNT(*) AS n FROM reports r WHERE ' + where, params)['n']  # nosec B608
```
Bandit's `B608` rule flags string concatenation inside SQL calls generically. In all six places, `where` is assembled solely from static string literals (column names and `%s` placeholders), while every user-supplied filter value is bound exclusively through `params`.

### 4.3 Software Composition Analysis (`pip-audit==2.10.1`)
Every runtime package in `requirements.txt` (`Flask==3.1.3`, `psycopg2-binary==2.9.9`, `gunicorn==23.0.0`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`) is pinned to an exact version and audited against PyPI/OSV vulnerability advisories in CI (**0 known CVEs**).

- **Real-world catch:** During L6 integration, `pip-audit` detected a known CVE in the initial `Flask==3.0.0` pin and blocked the pipeline until Flask was upgraded to `3.1.3`.

### 4.4 Secret Scanning (`Gitleaks`)
`gitleaks/gitleaks-action` (pinned to immutable 40-char commit SHA `e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e`) runs with `fetch-depth: 0` on every pull request and push to `main`. Production secrets (`DbAdminSecret`, `DbAppSecret`, `FlaskSecret`) are generated inside AWS Secrets Manager and never stored in Git or `.env` files.

---

## 5. Layer 3 — Infrastructure-as-Code (IaC) & CIS / DISA STIG Validation

Both CloudFormation templates — `cyberdesk-template.yaml` (application stack) and `infra/cyberdesk-cicd.yaml` (CI/CD OIDC + ECR stack) — are validated on every PR in CI Gate 4.

### 5.1 CloudFormation Linting (`cfn-lint==1.61.0`)
`cfn-lint cyberdesk-template.yaml infra/cyberdesk-cicd.yaml` validates resource schemas, IAM policy syntax, parameter types, and `Fn::Sub`/`!Ref` wiring with **0 errors**. One informational rule (`W3691` on `RDSDatabase`) is explicitly suppressed in template metadata because `eu-north-1` accepts the major-version alias `15`.

### 5.2 Security Posture & Compliance Scanning (`checkov==3.4.6`)
Running `checkov -f cyberdesk-template.yaml -f infra/cyberdesk-cicd.yaml --framework cloudformation --compact --quiet` produces:

```text
Passed checks: 63, Failed checks: 0, Skipped checks: 11
```

**Key CIS / DISA STIG controls enforced and verified by Checkov:**
- **Compute & Metadata:** EC2 Launch Template enforces IMDSv2 (`HttpTokens: required`, `HttpPutResponseHopLimit: 1`), encrypted EBS volumes (`Encrypted: true`), and zero SSH port exposure (remote administration strictly via AWS Systems Manager Session Manager).
- **Network & Edge:** ALB enforces TLS 1.2+ (`ELBSecurityPolicy-TLS13-1-2-2021-06`), redirects port 80 → 443 with HTTP `301`, attaches AWS WAFv2 (`CyberDeskWAF`), and logs rejected VPC traffic via `VPCFlowLog` to CloudWatch Logs (CIS AWS 3.9).
- **Database Hardening:** Private RDS PostgreSQL 15 (`PubliclyAccessible: false`, reachable only from `AppSG` on port 5432), encrypted storage, Multi-AZ enabled by default, and custom `DBParameterGroup` enforcing `rds.force_ssl = 1`, `log_connections = 1`, and `log_disconnections = 1`.
- **Secrets & Supply Chain:** Secrets Manager dynamic references (`{{resolve:secretsmanager:...}}`), immutable ECR image tags (`IMMUTABLE`), and ECR scan-on-push.

**Documented Checkov Exceptions (11 skips across both templates):**
Every skipped check is recorded directly in the owning resource's `Metadata: checkov:` block rather than globally suppressed:

| Check ID | Resource(s) | Justification |
|---|---|---|
| `CKV_AWS_260` | `ALBSG` | Port `80` is open exclusively to serve permanent HTTP `301` redirects to HTTPS (`443`). |
| `CKV_AWS_158` | `VPCFlowLogGroup`, `WAFLogGroup` | Uses default CloudWatch Logs encryption instead of a customer-managed KMS key for demo cost control. |
| `CKV_AWS_149` | `DbAdminSecret`, `DbAppSecret`, `FlaskSecret` | Encrypted with AWS-managed KMS key (`aws/secretsmanager`) instead of a paid customer-managed KMS key. |
| `CKV_AWS_136` | `CyberDeskECR` (`infra/cyberdesk-cicd.yaml`) | Uses AWS-managed AES-256 encryption instead of a customer-managed KMS key. |
| `CKV_AWS_91` | `ALB` | ALB S3 access logging omitted for demo cost control (WAF logs capture edge requests). |
| `CKV_AWS_161` | `RDSDatabase` | Database credentials are managed via Secrets Manager rather than RDS IAM auth token rotation. |
| `CKV_AWS_118` | `RDSDatabase` | RDS Enhanced Monitoring omitted intentionally to control demo stack costs. |
| `CKV_AWS_157` | `RDSDatabase` | `MultiAZ` defaults to `true` and is parameterized (`DBMultiAZ`) only so low-cost test stacks can opt out. |
| `CKV_AWS_68`, `86`, `174`, `310`, `374` | `CyberDeskCDN` (opt-in `CreateCloudFront`) | Optional CloudFront distribution keeps WAFv2 on the regional `eu-north-1` ALB, omits S3 logs/geo-restriction/origin-failover, and uses default CloudFront cert when no `us-east-1` ACM cert is supplied. |

---

## 6. Layer 4 — Container, PostgreSQL Least Privilege & Live DAST

### 6.1 Container Hardening & Trivy Image Scan (CI Gate 5)
The runtime container (`Dockerfile` + `docker-compose.yml`) is hardened with:
- OS security updates applied during build (`apt-get update && apt-get upgrade -y`), plus `pip` and `setuptools` upgraded and `ensurepip` / leftover `.whl` archives removed.
- Non-root user `cyberdesk` (UID `10001`), with application files owned by `root:root` (read-only to the running process).
- Read-only root filesystem (`read_only: true`), `cap_drop: [ALL]`, `no-new-privileges:true`, and mounted `/tmp` with `noexec,nosuid,nodev`.

CI Gate 5 builds `cyberdesk:${{ github.sha }}` and scans it with `aquasecurity/trivy-action` (`severity: HIGH,CRITICAL`, `ignore-unfixed: true`, `exit-code: '1'`). **CyberDesk currently has 0 fixable HIGH or CRITICAL CVEs** in both its Python dependencies and Debian OS packages:
- **`ignore-unfixed: true`** is standard DevSecOps practice so the pipeline is not deadlocked by upstream Debian OS advisories for which no patched package exists yet; the moment a fix is released upstream, Trivy flags it and fails the build until the image is rebuilt/upgraded.
- **Single documented base-image exception (`.trivyignore`):** `CVE-2025-47273` (path traversal in `setuptools`'s legacy `easy_install` `PackageIndex`) originated from an unused wheel bundled in `python:3.12-slim`. In `Dockerfile:48-51`, `setuptools` is actively upgraded and `ensurepip` / leftover `setuptools-*.whl` archives are deleted; moreover, the runtime container serves Gunicorn on a read-only filesystem and never invokes `setuptools`.

### 6.2 Real PostgreSQL Least-Privilege Bootstrap Verification
Because `pytest` runs on SQLite for speed, the real PostgreSQL path was explicitly validated against **PostgreSQL 16** configured like AWS RDS (a non-superuser schema owner `cyberdesk` with `CREATEROLE`):
1. **Concurrency safety:** Launched **three parallel instances** of `scripts/bootstrap_db.py` simultaneously. All three serialized cleanly using `pg_advisory_lock(74210001)` without race conditions or duplicate schema/seed errors.
2. **Credential scrubbing & privilege drop:** Verified `entrypoint.sh` executes `scripts/bootstrap_db.py` as `cyberdesk`, unsets `ADMIN_DB_PASS` and `APP_DB_PASS` from the process environment, and `exec`s Gunicorn as the DML-only role `cyberdesk_app`.
3. **DDL lockout:** Confirmed that connecting as `cyberdesk_app` serves `/health` and normal application traffic, while attempting `DROP TABLE` is denied by PostgreSQL.

### 6.3 Dynamic Application Security Testing — OWASP ZAP (CI Gate 6)
Every PR spins up the full production-like container stack (`python3 setup_local.py && docker compose up -d --build --wait`) with Gunicorn and PostgreSQL 15, checks `http://localhost:5000/health`, and crawls the live application with **OWASP ZAP Baseline** (`zaproxy/action-baseline`).

Rules are explicitly tuned in `.zap/rules.tsv`:
- **Enforced (`FAIL` blocks the PR):**
  - `10020` — Anti-clickjacking header (`X-Frame-Options` + CSP `frame-ancestors`)
  - `10021` — `X-Content-Type-Options: nosniff`
  - `10038` — `Content-Security-Policy` header present
  - `10010` — Cookies carry `HttpOnly`
  - `10054` — Cookies carry `SameSite`
- **Scoped `IGNORE` (HTTP-only CI runner limitation):**
  - `10011` (`Cookie Without Secure Flag`) and `10035` (`Strict-Transport-Security`) are ignored *only* during local HTTP ZAP runs because TLS terminates at the AWS ALB in production (`COOKIE_SECURE=1`, `TRUST_PROXY=1`). Both protections are independently verified by `tests/test_proxy.py` and live HTTPS scans on `https://app.cyberdesk.com.pl`.

---

## 7. Layer 5 — Live Production & External Security Audits

After a PR passes all 6 CI gates, merges to `main`, and receives manual reviewer approval in the GitHub `production` environment, `deploy.yml` rolls out the new image via SSM Run Command (one EC2 instance at a time) and runs a live smoke test against `https://app.cyberdesk.com.pl/health`.

In addition to CI/CD checks, the live production endpoint (`https://app.cyberdesk.com.pl`) was externally audited after L7/L8 hardening:
- **HTTP Security Headers (SecurityHeaders.com — Grade `A+`):** Verified presence and strictness of `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`.
- **TLS Configuration (Qualys SSL Labs — Grade `A+` on both ALB nodes):** Verified ALB TLS termination using `ELBSecurityPolicy-TLS13-1-2-2021-06` (TLS 1.2/1.3 only, modern cipher suites, valid ACM certificate, HSTS enabled).
- **AWS Runtime Controls:** Verified WAFv2 association on the ALB (AWS Managed Common, SQLi, KnownBadInputs, IP Reputation, Anonymous IP, and 1000 req/5min rate limit), CloudWatch log groups for WAF and VPC Flow Logs (`REJECT` traffic), and RDS SSL enforcement (`rds.force_ssl = 1`).

### External Security Audits & Live AWS WAFv2 Telemetry

#### HTTP Security Headers — SecurityHeaders.com (Grade A+)
![SecurityHeaders.com Grade A+ for app.cyberdesk.com.pl](docs/screenshots/validation/01-securityheaders-a-plus.png)

#### TLS Configuration — Qualys SSL Labs (Grade A+ on Both ALB Nodes)
![Qualys SSL Labs Grade A+ for app.cyberdesk.com.pl](docs/screenshots/validation/02-ssllabs-a-plus.png)

#### AWS WAFv2 Traffic Summary & Threat Insights (`CyberDesk-web-acl`)
![AWS WAFv2 Traffic Summary](docs/screenshots/validation/03-waf-traffic-summary.png)

#### AWS WAFv2 Sequential Rule Evaluation Flow
![AWS WAFv2 Rule Activity Flow](docs/screenshots/validation/04-waf-rule-activity.png)

#### AWS WAFv2 Managed Rules & Anti-DDoS Rate Limit Configuration
![AWS WAFv2 Managed Rules](docs/screenshots/validation/05-waf-managed-rules.png)

---

## 8. Reproducing Validation Locally

Anyone with Python 3.12 (and optionally Docker) can reproduce Layers 1–4 locally using the exact same commands executed by `.github/workflows/ci.yml`:

```bash
# 1. Create a virtual environment and install pinned dev + CI tools
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt -r requirements-ci.txt

# 2. Layer 1: Lint & 51 functional/security tests
ruff check .
python -m pytest tests -v

# 3. Layer 2: SAST & dependency CVE audit
bandit -r . -ll -x ./tests,./venv
pip-audit -r requirements.txt

# 4. Layer 3: CloudFormation syntax & CIS/STIG security posture
cfn-lint cyberdesk-template.yaml infra/cyberdesk-cicd.yaml
checkov -f cyberdesk-template.yaml -f infra/cyberdesk-cicd.yaml \
  --framework cloudformation --compact --quiet

# 5. Layer 4 (optional, requires Docker): Full Gunicorn + PostgreSQL smoke test
python3 setup_local.py
docker compose up -d --build --wait
curl -fsS http://localhost:5000/health
docker compose down -v
```

---

## 9. Verification Boundaries & Consciously Accepted Risks

A credible security validation document states not only what was verified, but also **where the boundaries lie**:

1. **SQLite Unit Tests vs. PostgreSQL Production Dialect:** The 51 `pytest` tests run on SQLite for fast, isolated execution. PostgreSQL-specific behavior (advisory locks, `CREATEROLE` bootstrap, `cyberdesk_app` DML grants, and `psycopg2` TLS connections) is validated separately via CI Gate 6 (`docker compose` + PostgreSQL 15) and the dedicated PostgreSQL 16 RDS-simulation run.
2. **Baseline DAST vs. Full L9 Security Testing:** OWASP ZAP Baseline in CI performs passive and light active checks on unauthenticated routes. Authenticated business-logic threats (IDOR, RBAC bypass, CSRF, stored XSS, session expiration/revocation, CSV formula injection) are covered by `tests/test_app.py`, while edge attacks are mitigated by AWS WAFv2. Broader active application & infrastructure security testing is scheduled for the upcoming **L9** phase.
3. **`DEMO_MODE=1` During Course Demonstrations:** When `DEMO_MODE=1`, CyberDesk seeds two interactive demo accounts (`admin`, `user`) and displays their credentials on `/login` for presentation convenience. For real public operation, set the repository/stack variable `DEMO_MODE=0` so demo accounts are never created or displayed.
4. **Legacy Secrets in Early Git History:** Early pre-L5 commits contained a development Flask key and a template placeholder DB password. Neither is used anywhere in production — all live credentials are generated in AWS Secrets Manager. Git history was intentionally preserved to avoid rewriting shared commit SHAs; Gitleaks prevents any new secret from entering the repository.
5. **Demo Cost-Control Trade-offs:** Customer-managed KMS keys, S3 ALB access logs, and RDS Enhanced Monitoring are omitted in favor of AWS-managed encryption, WAF/VPC Flow Logs, and Secrets Manager — each explicitly documented in CloudFormation `Metadata: checkov:` blocks.
