# Part 4 – quote-service: scan, triage, fix

## Conclusions first

The release is blocked by **four Critical issues**. The two that can be fixed in code are fixed on `fix/ci-takeover-and-yaml-rce` (`fixes.diff`):
1. **Anyone on the internet can get AWS admin.** CI runs `pull_request_target`, checks out the PR's head and assumes a role with `Action "*"`, trusted for every repo in the org. Fixed.
2. **Unauthenticated remote code execution.** `POST /api/quotes/import` uses `yaml.load(FullLoader)` on PyYAML 5.3.1 (CVE-2020-14343). **Proved**: the payload created a file on the server. Fixed.
3. **An AWS access key is in git history** (added `9452476`, "removed" `e4bba21`). This needs revocation, not code.
4. **The image ships `.git` (and so that key) and `.env`.** There is no `.dockerignore`.

## 1. Scan – commands and versions

Clone: `git clone quote-service.bundle` (outside the submission repo). Python 3.10, Linux aarch64. **Docker was not available**, so I did not build or scan the image; image findings come from reading the `Dockerfile`.

| Kind | Tool + version | Command |
|---|---|---|
| Secrets, **every commit** | detect-secrets 1.5.55 | `for c in $(git rev-list --all); do git archive $c \| tar -x -C /tmp/ds; (cd /tmp/ds && detect-secrets scan --all-files .); done` |
| Dependencies (SCA) | pip-audit 2.10.1 | `pip-audit -r requirements.txt --no-deps --desc -f json` and `-r requirements-dev.txt` |
| SAST (Python) | bandit 1.9.4 | `bandit -r . -x ./tests` |
| IaC + Dockerfile | checkov 3.4.15 | `checkov -d . --compact --quiet` |
| CI workflow SAST | zizmor 1.30.1 | `zizmor --offline .github/workflows/ci.yml` |
| Proof (manual) | pytest 7.4.0 + PoC | YAML payload `!!python/object/new:tuple [!!python/object/new:map [!!python/name:eval, [...]]]` → marker file created; `GET /api/quotes/search?author=' UNION SELECT 1,name,sql FROM sqlite_master--` → schema returned |

## 2. Triage

| # | Finding | Where | Tool(s) | TP/FP | Severity here | Why |
|---|---|---|---|---|---|---|
| 1 | CI: `pull_request_target` + checkout of PR head + OIDC role with `Action "*"`; trust `sub` = `repo:learnapp/*` with no `aud` | `ci.yml` L3, L14-20; `infra/main.tf` L107-111, L120-131 | zizmor `dangerous-triggers`; checkov CKV_AWS_62/63/286-290 (policy only). **Trust policy and the trigger + checkout combination: no tool** | TP | **Critical** | A fork PR's `requirements-dev.txt`/tests run with AWS admin. Any other repo in the org can also assume the role. |
| 2 | Unsafe YAML on an **unauthenticated** import endpoint | `app.py` L84-87; PyYAML 5.3.1 | bandit B506; pip-audit PYSEC-2021-142 (CVE-2020-14343). **Missing auth: no tool** | TP (PoC executed) | **Critical** | Remote code execution as the app user on the app host. |
| 3 | AWS key `AKIAQ4…` in history | `config.py` in `9452476` (removed in `e4bba21`) | detect-secrets (AWS Access Key) | TP | **Critical** | Removing a line does not revoke a key; it stays in every clone and in the image (#4). |
| 4 | `COPY . .` with no `.dockerignore` → `.git` in image; `COPY .env` bakes secrets in | `Dockerfile` L6-7 | **no tool** (checkov: only USER/HEALTHCHECK) | TP | **High** | Anyone who can pull the image gets #3 and any secret in `.env`. |
| 5 | SQL injection in search | `app.py` L79 | bandit B608 (rated *Medium, low confidence*) | TP (PoC dumped schema) | **High** | Read-only on SQLite with only public quotes today. It becomes data theft after next quarter's move to Postgres. One-line fix. |
| 6 | Postgres SG open to `0.0.0.0/0`, **and attached to the app host** | `infra/main.tf` L53-59, L73 | **no tool** (checkov flagged only description/egress) | TP | **High** | Exposes 5432 on the app host now and the DB later. Also the wrong SG: port 8080 is not allowed at all. |
| 7 | IMDSv1 allowed | `infra/main.tf` L75-78 | checkov CKV_AWS_79 | TP | Medium | Turns any SSRF into instance credentials. No role is attached today. |
| 8 | Export bucket public read (`Principal "*"`), no Block Public Access | `infra/main.tf` L28-44 | checkov CKV_AWS_70, CKV2_AWS_6 | TP | Medium | Quotes are public content, but the nightly export may grow. Owner must confirm that public is intended; otherwise use CloudFront + OAC. |
| 9 | Base image `python:3.8` (end of life Oct 2024), runs as root | `Dockerfile` L1 | checkov CKV_DOCKER_3; image not scanned | TP | Medium | No more security patches for Python 3.8. Root makes #2-style bugs worse. |
| 10 | paramiko 2.4.0 (CVE-2018-1000805 auth bypass, etc.) | `requirements.txt` L5 | pip-audit | TP, **not reachable** | Low | Never imported (`grep -rn paramiko` = 0), so remove it. |
| 11 | requests 2.19.1 (5 CVEs) | `requirements-dev.txt` L3 | pip-audit | TP, dev only | Low | Runs only in CI tests, never in the image. |
| 12 | Flask 3.0.3 `Vary: Cookie` (CVE-2026-27205) | `requirements.txt` L1 | pip-audit | **FP here** | Low | App uses no session. Upgrade with the routine bump. |
| 13 | Werkzeug 3.0.6 `safe_join` ×4 (Windows device names) | `requirements.txt` L2 | pip-audit | **FP here** | Low | Windows-only; Linux container, no `send_from_directory`. |
| 14 | MD5 | `app.py` L50 | bandit B324 (**High**) | **FP** | – | Cache key, not security. Mark `usedforsecurity=False`. |
| 15 | subprocess / partial path / bind 0.0.0.0 | `app.py` L5, L61, L103 | bandit B404, B603, B607, B104 | **FP** | – | Fixed argument list, no user input; a container must bind all interfaces. |
| 16 | "AWS key" in test fixture | `tests/fixtures/fake_credentials.json` | detect-secrets, checkov CKV_SECRET_2/6 | **FP** | – | Fake fixture value; allowlist by fingerprint. |
| 17 | "Secret keyword" `http_tokens`, hex thumbprint | `infra/main.tf` L77, L94 | detect-secrets | **FP** | – | Not secrets. |
| 18 | S3 versioning/logging/replication/KMS/lifecycle, EC2 monitoring/EBS-optimised, Docker HEALTHCHECK | `infra/main.tf`, `Dockerfile` | checkov (10 checks) | TP, hygiene | Low | Not security-relevant for a public-quotes service; batch later. |
| 19 | Actions not pinned to SHA; no body size limit on import | `ci.yml` L14; `app.py` | zizmor `unpinned-uses`; size limit: **no tool** | TP | Low / Medium | Size limit fixed with #2. |

## 3. Fixes (`fixes.diff` = `git diff main..fix/ci-takeover-and-yaml-rce`)

**Why these two:** both give an outsider full control with no credentials. #1 gives the whole AWS account, from a fork PR; #2 gives the app host, from one HTTP request. Both are fixable in code today. #3 is equally critical but is fixed by revoking the key, not by a diff. #5 is a one-line fix but is limited to public data on SQLite today, so it is next (release note).

- **Fix 1:** `pull_request` instead of `pull_request_target`; no AWS credentials in test CI; `permissions: contents: read`; `persist-credentials: false`. The role now needs `aud` + `sub = repo:learnapp/quote-service:environment:production`, and its policy is ECR push to `quote-service` only (assumption: that is all CI needs). *Checked:* zizmor `dangerous-triggers` and `artipacked` are gone; the checkov IAM admin, privilege-escalation and exfiltration checks (CKV_AWS_62/63/286-290, CKV2_AWS_40) now pass.
- **Fix 2:** `yaml.safe_load`, PyYAML 6.0.2, schema check (`{author: str, text: str}`, ≤ 1000 items, ≤ 1000 chars), 256 KB body limit, and a bearer token compared in constant time that **fails closed** when `IMPORT_TOKEN` is unset. *Checked:* 5 new tests (exploit payload → 400 and no marker file; no or wrong token → 401; wrong shape → 400; valid → 201). On `main`, **4 of them fail** (proves they test the bug); on the branch **9/9 pass**, even with PyYAML 5.3.1, so `safe_load` alone already closes it. pip-audit: no PyYAML findings.
- **Key #3, in order:** (1) deactivate `AKIAQ4QUOTE…` now (the service is not in production, so nothing breaks); (2) search CloudTrail for the key since 9 Nov 2026 (Part 2's detection pattern); (3) delete the key and give the export job an IAM role; (4) add `.dockerignore` (`.git`, `.env`, `tests/`) and rebuild; delete images built so far; (5) purge history with `git filter-repo` before the repo or any image is shared further.

## 4. Release note (to the dev team)

1. **Blocks release (merge by Fri 18 Dec):** branch `fix/ci-takeover-and-yaml-rce` (CI takeover, YAML RCE). Set `IMPORT_TOKEN` in the deploy config.
2. **Blocks release (Fri 18 Dec):** AWS key in history revoked and replaced by a role (security does this today), `.dockerignore` added, images rebuilt; SQL injection in `/api/quotes/search` fixed with a parameterised `LIKE ?`.
3. **Blocks release (Mon 21 Dec):** DB security group not attached to the app host and no `0.0.0.0/0`; IMDSv2 required (`http_tokens = "required"`, one line).
4. **Can wait:** remove paramiko, bump Flask/Werkzeug/requests, by **Fri 8 Jan**; decide whether the export bucket is public on purpose, by **Fri 8 Jan**.
5. **Can wait:** base image `python:3.12-slim` as non-root and pin actions to SHAs, by **Fri 15 Jan**; checkov hygiene items, by **Fri 29 Jan**.

## 5. CI gate

| Scanner | On PR (blocks merge) | On schedule (nightly on `main`, opens a ticket) |
|---|---|---|
| gitleaks | **any** finding in the PR's commits | full history |
| pip-audit / Trivy (image) | Critical/High **with a fix available**, only when `requirements*.txt` or `Dockerfile` change | all severities (new CVEs arrive without code changes) |
| bandit (or semgrep) | High severity **and** High confidence only; the rest as PR annotations | full report |
| checkov | a short **blocking list**: public bucket (CKV_AWS_70, CKV2_AWS_6), admin or `*` IAM (CKV_AWS_62/63/286-290), IMDSv1 (CKV_AWS_79), plus a custom check for `0.0.0.0/0` on any port except 80/443 | all checks |
| zizmor | `dangerous-triggers`, `excessive-permissions`, `template-injection` | all audits |

**False positives:** the developer suppresses one finding at a time, **next to the code** with a reason, a ticket and an expiry:
- bandit: `# nosec B324 -- cache key, not security (SEC-41, until 2027-06-30)`
- checkov: `#checkov:skip=CKV_AWS_70:public quotes by design (SEC-42)`
- gitleaks: the fingerprint in `.gitleaksignore`
- pip-audit: `--ignore-vuln <ID>` in a reviewed ignore file

Suppression files and comments are owned in `CODEOWNERS` by security, so **every suppression needs a security reviewer's approval**. Nobody turns a scanner off: the workflow file is CODEOWNERS-protected too. A monthly job lists suppressions and fails the build when one passes its expiry.

**Not looked at (time):** dynamic testing of the running app, and Trivy on a built image (no Docker here).
