# CyberDesk — CI/CD Pipeline & DevSecOps Security (L5 & L6)

This document explains **how CyberDesk is built, tested, secured, and deployed to AWS** through GitHub Actions. It is written as a continuous end-to-end walkthrough so that anyone reviewing the repository — even without prior context — can understand how code travels from a developer's pull request to the live production service at `https://app.cyberdesk.com.pl`, how every security gate works, and how to set up or operate the pipeline.

For the detailed breakdown of all 51 application tests, static/dynamic scanner configurations, and live security audits, see [VALIDATION.md](VALIDATION.md).

---

## 1. End-to-End Pipeline Architecture

CyberDesk separates **Continuous Integration** (`.github/workflows/ci.yml`) from **Continuous Deployment** (`.github/workflows/deploy.yml`). Every pull request must pass **six blocking quality and security gates** before it can merge into `main`. Once merged, deployment never happens silently: it pauses at a mandatory human approval gate (`production` GitHub Environment) before authenticating to AWS via short-lived OIDC tokens and performing a zero-downtime rolling rollout.

```text
  feature branch + PR
          │
          ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ CI (.github/workflows/ci.yml) — 6 Blocking Gates                        │
  │   1. Lint & Test         ruff + 51 tests (pytest)       │ ANY red gate  │
  │   2. SAST & dependencies Bandit (-ll) + pip-audit (CVE) │ blocks merge  │
  │   3. Secret scan         Gitleaks (full git history)    │ into `main`   │
  │   4. IaC scan            cfn-lint + Checkov             │               │
  │   5. Build & scan image  docker build + Trivy           │               │
  │   6. DAST (OWASP ZAP)    live Gunicorn + Postgres scan  │               │
  └─────────────────────────────────────────────────────────────────────────┘
          │  all 6 gates green -> PR merged to `main` -> CI re-runs on `main`
          ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ CD (.github/workflows/deploy.yml)                                       │
  │   ⏸  MANUAL HUMAN APPROVAL (GitHub Environment: "production")           │
  │          │  approved by Required Reviewer                               │
  │          ▼                                                              │
  │   1. AWS OIDC Login   -> short-lived STS credentials (no static keys)   │
  │   2. CloudFormation   -> `cyberdesk-template.yaml` (no-op if unchanged) │
  │   3. Amazon ECR       -> build & push immutable image (tag = git SHA)   │
  │   4. SSM Parameter    -> `/cyberdesk/image-tag` (for Auto Scaling)      │
  │   5. SSM Run Command  -> `infra/rollout.sh` (1 EC2 instance at a time)  │
  │   6. HTTPS Smoke Test -> poll `https://app.cyberdesk.com.pl/health`     │
  └─────────────────────────────────────────────────────────────────────────┘
```

Three core invariants govern this pipeline:
- **Tests block deployment:** `deploy.yml` only triggers when `CI` finishes with `conclusion == 'success'` on a `push` to `main` (or via an explicit manual `workflow_dispatch`).
- **Production changes require human sign-off:** The `deploy` job is bound to the `production` GitHub Environment, pausing until a designated reviewer clicks **Approve**.
- **Infrastructure is delivered through CI/CD too:** Both CloudFormation templates (`cyberdesk-template.yaml` and `infra/cyberdesk-cicd.yaml`) are linted and security-scanned in CI, and the application stack is provisioned/updated directly by the deployment pipeline.

---

## 2. Continuous Integration — Six Blocking Security Gates (`.github/workflows/ci.yml`)

Triggered on every `pull_request` to `main`, every `push` to `main`, and manual `workflow_dispatch`. To save runner minutes, `concurrency: cancel-in-progress: true` cancels outdated runs whenever a new commit is pushed to the same branch.

### Supply-Chain Hardening of the Workflow Itself
- **Pinned GitHub Actions:** Every third-party action (`actions/checkout`, `actions/setup-python`, `gitleaks/gitleaks-action`, `aquasecurity/trivy-action`, `zaproxy/action-baseline`, `aws-actions/configure-aws-credentials`) is pinned to an **immutable 40-character commit SHA** rather than a mutable tag like `@v6`, neutralizing tag-hijacking attacks.
- **Pinned CI Tooling:** All Python scanners (`ruff==0.17.6`, `bandit==1.9.4`, `pip-audit==2.10.1`, `cfn-lint==1.61.0`, `checkov==3.4.6`) are pinned in `requirements-ci.txt` for reproducible runs.
- **Least-Privilege Workflow Tokens:** `permissions: contents: read` is set globally, and every checkout sets `persist-credentials: false` so Git never leaves credentials on disk.

### The Six Gates

| # | Job Name | Tools & Exact Command / Action | What Fails the Build |
|---|---|---|---|
| **1** | **Lint & Test** | `ruff check .` (`ruff.toml`) + `python -m pytest tests -q` | Any syntax/import/undefined-name lint error or any failure among the **51** functional and security tests (`tests/test_app.py` + `tests/test_proxy.py`). |
| **2** | **SAST & dependencies** | `bandit -r . -ll -x ./tests` + `pip-audit -r requirements.txt` | Any Medium/High Bandit security finding in application/bootstrap code, or any known CVE in pinned production dependencies. |
| **3** | **Secret scan** | `gitleaks/gitleaks-action` (`fetch-depth: 0`) | Any hardcoded API key, password, private key, or token committed to the repository. |
| **4** | **IaC scan** | `cfn-lint cyberdesk-template.yaml infra/cyberdesk-cicd.yaml` + `checkov -f ... --framework cloudformation` | Any CloudFormation schema/syntax error or any undocumented security misconfiguration (currently **63 passed, 0 failed, 11 documented skips**). |
| **5** | **Build & scan image** *(needs: test)* | `docker build -t cyberdesk:${{ github.sha }} .` + `aquasecurity/trivy-action` (`severity: HIGH,CRITICAL`, `ignore-unfixed: true`, `exit-code: '1'`) | Any Docker build failure or any fixable HIGH/CRITICAL CVE in the built container image. |
| **6** | **DAST (OWASP ZAP)** *(needs: test)* | `python3 setup_local.py` → `docker compose up -d --build --wait` → `curl -fsS http://localhost:5000/health` → `zaproxy/action-baseline` (`.zap/rules.tsv`) | Any live-app startup failure or any `FAIL`-level OWASP ZAP alert (clickjacking, `X-Content-Type-Options`, CSP, `HttpOnly`, `SameSite`). |

Jobs 5 and 6 declare `needs: test` so broken code fails fast without wasting runner minutes building containers or spinning up PostgreSQL.

#### Live CI Run — All Six Gates Passing
![GitHub Actions CI — 6 Blocking Gates Green](docs/screenshots/cicd/01-ci-gates-green.png)

---

## 3. Continuous Deployment & Zero-Downtime Rollout (`.github/workflows/deploy.yml` & `infra/rollout.sh`)

Unlike CI, the deployment workflow uses `concurrency: cancel-in-progress: false` so an active production rollout is **never** abruptly aborted mid-flight (which could leave infrastructure or EC2 instances half-updated).

### Step-by-Step Deployment Flow

1. **Trigger Guard & Manual Approval Gate:**
   - Runs only after a green `CI` run on a `push` to `main` (or manual `workflow_dispatch`), with `timeout-minutes: 75` to accommodate first-time Multi-AZ RDS creation.
   - Immediately pauses at `environment: production` until a Required Reviewer approves the deployment in GitHub Actions.
2. **Exact-Commit Checkout (`IMAGE_TAG`):**
   - Captures `IMAGE_TAG: ${{ github.event.workflow_run.head_sha || github.sha }}` and checks out that exact commit SHA (`ref: ${{ env.IMAGE_TAG }}`). This prevents a race condition where a newer, unapproved commit lands on `main` while a deployment is waiting for approval.
3. **Keyless AWS Authentication (OIDC):**
   - Requests a short-lived signed JWT (`permissions: id-token: write`) and exchanges it via `aws-actions/configure-aws-credentials` for temporary 1-hour STS credentials assuming `AWS_DEPLOY_ROLE_ARN` (`cyberdesk-gha-deploy`).
4. **Infrastructure-as-Code Sync (`aws cloudformation deploy`):**
   - Applies `cyberdesk-template.yaml` to the `CyberDesk` stack using `--role-arn "$CFN_ROLE"` and `--no-fail-on-empty-changeset`. When the template has not changed, this step is a fast no-op.
5. **Immutable Image Build & Push to Amazon ECR:**
   - Checks `aws ecr describe-images` first — if `cyberdesk:<sha>` already exists (for example during a manual redeploy), the build is skipped. Otherwise it builds and pushes the commit-SHA-tagged image to ECR.
   - ECR enforces `ImageTagMutability: IMMUTABLE` (a deployed tag can never be silently overwritten), `ScanOnPush: true` (independent AWS-side vulnerability scan), and a lifecycle policy keeping the 10 most recent images.
6. **Publish Release Tag to SSM Parameter Store:**
   - Writes `$IMAGE_TAG` to `/cyberdesk/image-tag` (`aws ssm put-parameter --overwrite`). Whenever the Auto Scaling Group launches a fresh EC2 instance in the future, its boot script reads this parameter and automatically starts the current production release.
7. **Zero-Downtime Rolling Deploy via SSM (`infra/rollout.sh`):**
   - Discovers all running EC2 instances tagged `Project=CyberDesk` (zero SSH keys, port 22 closed).
   - Waits up to 10 minutes until the AWS SSM Agent reports `PingStatus == 'Online'` on every instance.
   - Dispatches `AWS-RunShellScript` with `--max-concurrency 1 --max-errors 0`:
     ```bash
     cloud-init status --wait >/dev/null || true
     /usr/local/bin/cyberdesk-deploy.sh <commit-sha>
     ```
   - Because `--max-concurrency 1` updates **one instance at a time**, the Application Load Balancer always keeps at least one healthy instance serving traffic. Because `--max-errors 0` halts immediately on the first failure, a broken release stops before taking down the remaining fleet.
   - Polls invocation status and prints each instance's `cyberdesk-deploy.sh` stdout into the GitHub Actions log for auditing.
8. **End-to-End Public HTTPS Smoke Test:**
   - Polls `https://<APP_DOMAIN>/health` (up to 40 attempts × 15s) through Route 53 → AWS WAFv2 → ALB (TLS 1.2+) → EC2 Gunicorn → RDS PostgreSQL until the response body is exactly `{"status":"ok"}`.

#### Live Production Deployment with Manual Approval Gate
![GitHub Actions Deploy — Manual Production Approval](docs/screenshots/cicd/02-deploy-production-approval.png)

---

## 4. Identity, Privilege Separation & Trust Boundaries (`infra/cyberdesk-cicd.yaml`)

The CI/CD bootstrap stack (`cyberdesk-cicd`) is deliberately separated from the application stack (`CyberDesk`). That decoupling lets the team delete `CyberDesk` (EC2, ALB, RDS, NAT Gateway) after a course demo to stop daily AWS credit burn **without** breaking GitHub OIDC authentication or losing ECR image history.

```text
  GitHub Actions (only repo: Laby-Web-Application/CyberDesk, env: production)
         │  short-lived OIDC JWT (aud: sts.amazonaws.com)
         ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │ IAM Role: cyberdesk-gha-deploy (MaxSessionDuration: 3600s)           │
  │   Allowed ONLY to:                                                   │
  │   • Push/pull images in the single `cyberdesk` ECR repository        │
  │   • Create/execute ChangeSets on the single `CyberDesk` CFN stack    │
  │   • `iam:PassRole` ONLY for `cyberdesk-cfn-execution`                │
  │     AND ONLY when `iam:PassedToService == cloudformation.amazonaws.com`
  │   • Read `/aws/service/*` AMI params & write `/cyberdesk/image-tag`  │
  │   • Run `AWS-RunShellScript` ONLY on EC2 tagged `Project=CyberDesk`  │
  │     (enforced via ABAC `ssm:resourceTag` & `aws:ResourceTag`)        │
  └──────────────────────────────────────────────────────────────────────┘
         │  passes execution role to AWS CloudFormation service
         ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │ IAM Role: cyberdesk-cfn-execution                                    │
  │   Trust policy: `cloudformation.amazonaws.com` ONLY                  │
  │   (GitHub Actions can NEVER assume this role directly)               │
  └──────────────────────────────────────────────────────────────────────┘
```

- **Zero static AWS keys in GitHub:** Neither an `AWS_ACCESS_KEY_ID` nor an `AWS_SECRET_ACCESS_KEY` exists anywhere in GitHub Secrets.
- **Environment-locked OIDC subject:** AWS STS rejects any OIDC token whose `sub` claim does not match `repo:Laby-Web-Application/CyberDesk:environment:production`. An unapproved PR or a job running outside the `production` environment cannot obtain AWS credentials even if someone modifies a workflow file.

---

## 5. One-Time Setup Guide (Before the First Merge)

> **Order matters** — especially Step 3. If you trigger `Deploy` before creating the `production` environment with Required Reviewers, GitHub will auto-create an unprotected environment **without an approval gate** and deploy immediately.

### Step 1 — Deploy the AWS CI/CD Bootstrap Stack (AWS Account Admin, once, ~1 min)
1. Open **AWS CloudFormation** → **Create stack** → *With new resources* → *Upload a template file* → select `infra/cyberdesk-cicd.yaml`.
2. Set Stack name to `cyberdesk-cicd` and leave parameters at their defaults.
   - *Note:* AWS allows only one OIDC provider per URL per account. If `token.actions.githubusercontent.com` already exists in **IAM → Identity providers**, copy its ARN into the `ExistingOIDCProviderArn` parameter.
3. Acknowledge **“I acknowledge that AWS CloudFormation might create IAM resources with custom names”** and click **Submit**.
4. Once the stack reaches `CREATE_COMPLETE`, copy `AwsDeployRoleArn` and `CfnExecutionRoleArn` from the **Outputs** tab.
5. In **Route 53 → Hosted zones → `cyberdesk.com.pl`**, copy the **Hosted zone ID** (starts with `Z`).
6. Confirm no conflicting stack already owns `app.cyberdesk.com.pl` and no orphaned `cyberdesk-rdsdatabase-*` RDS instance exists. Do **not** create the `CyberDesk` application stack manually — `deploy.yml` creates and manages it.

### Step 2 — Configure GitHub Repository Variables (Repo Admin)
Go to **Settings → Secrets and variables → Actions → Variables → New repository variable**:

| Variable Name | Value | Required |
|---|---|---|
| `AWS_DEPLOY_ROLE_ARN` | `AwsDeployRoleArn` output from `cyberdesk-cicd` | Yes |
| `CFN_EXECUTION_ROLE_ARN` | `CfnExecutionRoleArn` output from `cyberdesk-cicd` | Yes |
| `HOSTED_ZONE_ID` | Route 53 Hosted Zone ID (`Z...`) | Yes |
| `AWS_REGION` | `eu-north-1` (default) | No |
| `APP_DOMAIN` | `app.cyberdesk.com.pl` (default) | No |
| `DEMO_MODE` | `1` = seed demo accounts (default), `0` = disabled | No |
| `DB_MULTI_AZ` | `true` (default), `false` = lower cost for test runs | No |

> These are plain **Variables**, not Secrets — IAM role ARNs and Hosted Zone IDs are not confidential, and no AWS credentials or database passwords are ever stored in GitHub.

### Step 3 — Create the `production` GitHub Environment (Repo Admin)
Go to **Settings → Environments → New environment** and name it exactly `production`:
- **Required reviewers:** Add the team members authorized to approve production releases.
- **Deployment branches and tags:** Select *Selected branches and tags* and add the rule `main`.

### Step 4 — Protect the `main` Branch (Repo Admin)
Go to **Settings → Branches** (or **Rules → Rulesets**) and add a protection rule for `main`:
- Enable **Require a pull request before merging**.
- Enable **Require status checks to pass before merging** and select all six CI gates (they appear after the first PR run):
  `Lint & Test`, `SAST & dependencies`, `Secret scan`, `IaC scan`, `Build & scan image`, `DAST (OWASP ZAP)`.

> *Organization repositories:* Because `Laby-Web-Application/CyberDesk` is owned by a GitHub Organization, Gitleaks requires a free organization license stored as a repository Secret named `GITLEAKS_LICENSE` (obtained from `gitleaks.io`).

---

## 6. Day-to-Day Developer & Release Workflow

1. Create a feature/docs branch → implement changes → commit → open a Pull Request to `main`. All 6 CI gates run automatically.
2. Once all 6 gates are green and reviewed, merge the PR into `main`.
3. Open **GitHub Actions → Deploy → Review deployments → Approve**.
4. Within a few minutes, the new commit-SHA image is live at `https://app.cyberdesk.com.pl` and verified by the `/health` smoke test.

- **Timing expectations:** The very first deployment provisions the entire VPC, NAT Gateway, ALB, ACM certificate, WAFv2, ASG, and Multi-AZ RDS instance and takes **~25–35 minutes** (RDS Multi-AZ is the longest step). Subsequent deployments take **~3–6 minutes**.
- **Manual redeploy:** To redeploy the current `main` commit (e.g., after changing a repository variable like `DEMO_MODE`), run **Actions → Deploy → Run workflow**.

---

## 7. Application Adaptations Driven by Cloud CI/CD

Moving CyberDesk from a local prototype to a cloud-native, CI/CD-deployed service required three concrete architectural changes in the application itself:

1. **Idempotent RDS Bootstrap & Privilege Drop (`entrypoint.sh` + `scripts/bootstrap_db.py`):**
   - Managed AWS RDS does not execute Docker's `/docker-entrypoint-initdb.d/` scripts, and an Auto Scaling Group may start multiple EC2 instances simultaneously.
   - At container startup, `entrypoint.sh` runs `scripts/bootstrap_db.py` as schema owner `cyberdesk` under PostgreSQL advisory lock `pg_advisory_lock(74210001)` to create/migrate tables and grant DML-only privileges to `cyberdesk_app`.
   - `entrypoint.sh` then runs `unset ADMIN_DB_PASS APP_DB_PASS` (scrubbing owner credentials from the environment) and `exec`s Gunicorn as **PID 1** using `cyberdesk_app`, so Gunicorn receives `SIGTERM` gracefully during rolling deploys and cannot execute `DROP TABLE` even under RCE.
2. **Reverse-Proxy Awareness (`TRUST_PROXY=1` + `ProxyFix`):**
   - Behind the AWS ALB, all requests arrive from the load balancer's private IP over plain HTTP (TLS terminates at the ALB). Without `ProxyFix(x_for=1, x_proto=1)`, one brute-force attacker triggering HTTP `429` would lock out **every user simultaneously**, and Flask would omit `Strict-Transport-Security`.
   - `ProxyFix` is strictly gated behind `TRUST_PROXY=1` and verified by 3 dedicated tests in `tests/test_proxy.py`.
3. **Proactive Dependency Upgrade (`Flask 3.0.0 → 3.1.3`):**
   - `pip-audit` in CI Gate 2 caught a known CVE in the initial `Flask==3.0.0` pin and blocked the pipeline until Flask was upgraded to `3.1.3`.

---

## 8. Course Requirements Mapping (L5 & L6)

### L5 — CI/CD Process

| Requirement | Implementation in CyberDesk | Reference |
|---|---|---|
| Automated tests on repo changes | `ci.yml` runs on every PR and push to `main` | `.github/workflows/ci.yml` |
| Tests gate merges into `main` | Branch protection requires all 6 CI status checks | Section 5 (Step 4) |
| Failing tests halt deployment | `deploy.yml` runs only when `CI` on `main` ends with `conclusion == 'success'` | `.github/workflows/deploy.yml` |
| Deployment is not fully automatic | GitHub Environment `production` pauses for Required Reviewers | `.github/workflows/deploy.yml` |
| Production deployment mechanism | Immutable commit-SHA image in ECR → SSM Parameter Store → SSM Run Command rolling deploy (1 instance at a time) → HTTPS `/health` smoke test | `infra/rollout.sh`, `deploy.yml` |
| CI/CD for Infrastructure (IaC) | `cfn-lint` + `Checkov` in CI; `aws cloudformation deploy` in CD | `ci.yml`, `deploy.yml`, `cyberdesk-template.yaml` |
| Protecting `main` and `production` | Branch protection + Environment approval gate + OIDC subject lock on `environment:production` | `infra/cyberdesk-cicd.yaml` |

### L6 — Security in CI/CD

| Security Control | Tool / Mechanism | Reference |
|---|---|---|
| **SAST** | `bandit==1.9.4` (`-ll -x ./tests`); all 6 `# nosec B608` annotations justified inline | `ci.yml`, `app.py` |
| **SCA (Dependencies)** | `pip-audit==2.10.1` against pinned `requirements.txt` (caught Flask 3.0.0 CVE → 3.1.3) | `ci.yml`, `requirements.txt` |
| **Secret Scanning** | `Gitleaks` on full git history (`fetch-depth: 0`); hardcoded DB password removed from template | `ci.yml` |
| **Container Scanning** | `Trivy` in CI (`HIGH,CRITICAL`, `ignore-unfixed: true`) + AWS ECR `ScanOnPush: true` | `ci.yml`, `infra/cyberdesk-cicd.yaml`, `.trivyignore` |
| **IaC Security Scanning** | `cfn-lint==1.61.0` + `checkov==3.4.6` (63 passed, 0 failed; all 11 exceptions documented in `Metadata`) | `ci.yml`, `cyberdesk-template.yaml` |
| **DAST** | `OWASP ZAP Baseline` against live `docker compose` (Gunicorn + PostgreSQL 15) | `ci.yml`, `.zap/rules.tsv` |
| **Keyless Identity (OIDC)** | GitHub OIDC → AWS STS; zero long-lived IAM keys; locked to repo + `production` environment | `infra/cyberdesk-cicd.yaml` |
| **Least-Privilege Pipeline** | `cyberdesk-gha-deploy` scoped to 1 ECR repo, 1 CFN stack, 1 SSM param, and `Project=CyberDesk` EC2 instances | `infra/cyberdesk-cicd.yaml` |
| **Application Secrets** | Generated dynamically inside AWS Secrets Manager (`DbAdminSecret`, `DbAppSecret`, `FlaskSecret`) | `cyberdesk-template.yaml` |
| **Supply-Chain Hygiene** | All GitHub Actions pinned to 40-char commit SHAs; CI tools pinned in `requirements-ci.txt` | `ci.yml`, `deploy.yml`, `requirements-ci.txt` |
| **Runtime Hardening** | IMDSv2, encrypted EBS & RDS, `rds.force_ssl = 1`, TLS 1.2+ on ALB, HTTP→HTTPS 301, WAFv2, VPC Flow Logs, read-only non-root container (`UID 10001`, `cap_drop: ALL`), DML-only `cyberdesk_app` | `Dockerfile`, `entrypoint.sh`, `cyberdesk-template.yaml` |

---

## 9. Cost Control, Teardown & Consciously Accepted Risks

### Cost Control & Teardown
- A running `CyberDesk` stack (NAT Gateway, ALB, WAFv2, 2× EC2, Multi-AZ RDS) consumes a few USD per day in AWS credits.
- After a presentation or testing window, open **CloudFormation → `CyberDesk` → Delete** (`DeletionPolicy: Delete` removes RDS without retaining paid snapshots).
- Leave the `cyberdesk-cicd` stack intact — it costs essentially $0 (only storing up to 10 compressed ECR images) and allows re-provisioning the entire production stack in one click via **Actions → Deploy → Run workflow**.

### Consciously Accepted Risks
1. **`DEMO_MODE=1` for Presentations:** Seeding interactive demo accounts (`admin`, `user`) and showing their credentials on `/login` is convenient for live grading demos, but unsuitable for real public production. Set repository variable `DEMO_MODE=0` after presentations.
2. **Demo Cost-Control Omissions:** While AWS WAFv2, VPC Flow Logs (`REJECT`), RDS forced SSL, and CloudWatch WAF logs *are* enabled, customer-managed KMS keys (CMKs), ALB S3 access logs, and RDS Enhanced Monitoring are intentionally omitted to stay within student AWS credit budgets. Every exception is documented in `Metadata: checkov:` inside the CloudFormation templates.
3. **`CfnExecutionRole` Scope:** `cyberdesk-cfn-execution` holds `AdministratorAccess` so CloudFormation can create/update VPC, IAM, ACM, WAF, and RDS resources cleanly. However, its trust policy restricts assumption exclusively to `cloudformation.amazonaws.com`, and GitHub Actions can only pass it when updating the single `CyberDesk` stack.
4. **Legacy Pre-L5 Git History:** Early prototype commits contained a development Flask key and a placeholder template password. Neither is used anywhere in production (all live secrets originate in AWS Secrets Manager). Git history was intentionally left intact to avoid rewriting commit SHAs across a shared team repository, while Gitleaks blocks any new secret from entering the codebase.
