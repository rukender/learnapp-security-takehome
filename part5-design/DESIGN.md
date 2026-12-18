# Part 5 – Security design for learnapp

## 1. Target

```mermaid
flowchart LR
  subgraph TB1[Trust boundary: staff identity]
    GW[Google Workspace SSO<br/>MFA, security keys for admins] --> IC[AWS Identity Center<br/>roles, no IAM users]
    GW --> ACC[Cloudflare Access]
    GW --> GH[GitHub org SSO]
    BG[Break-glass: 2 sealed root/admin creds,<br/>use pages everyone]
  end
  subgraph TB2[Trust boundary: delivery]
    GH -->|PR: no cloud creds,<br/>gitleaks, SCA, SAST, IaC| CI[GitHub Actions]
    CI -->|OIDC, env-bound role| ECR[ECR immutable, scanned]
    CI -->|digest commit| GO[platform-gitops]
    GO --> ARGO[Argo CD, project per team]
  end
  subgraph TB3[Trust boundary: runtime, AWS prod account]
    CF[Cloudflare WAF + rate limits] -->|Tunnel, no inbound| EKS[EKS]
    ACC --> CF
    ARGO --> EKS
    EKS -->|IRSA + ESO| SM[Secrets Manager]
    EKS --> RDS[(RDS, KMS)] & S3[(S3, KMS, BPA)]
  end
  subgraph TB4[Trust boundary: log archive account, object lock]
    LOG[(CloudTrail org trail, GuardDuty, EKS audit,<br/>Cloudflare Logpush, GitHub + Workspace audit)]
  end
  TB3 & TB2 & TB1 -.-> LOG
  LOG --> DET[Detections -> on-call pager]
  LOG --> CAP[Compliance platform:<br/>evidence via read-only integrations]
  GH -.-> CAP
  GW -.-> CAP
```

## 2. Top 5 risks today

| # | Risk | Seen in | Control |
|---|---|---|---|
| 1 | **Long-lived credentials leak and are used within minutes** | Part 2 key (used in 7 min, data stolen); PSP key and never-rotated CI key in git (P3); key in history (P4); AWS key on the blog VM (P1) | No IAM users or access keys (SCP denies `iam:CreateAccessKey`); OIDC/IRSA/roles only; Secrets Manager + rotation; GitHub push protection; alerts to a pager, not a mailbox |
| 2 | **CI/CD is a path to production for outsiders** | `pull_request_target` + admin role (P4); PRs get a key that reads every secret (P3); Argo `default` project | PRs get no credentials; deploy roles bound to a GitHub environment; Argo projects per team; CODEOWNERS on infra |
| 3 | **Origins and admin tools reachable around the edge** | Public ALB/EC2, SSH open, admin-tool without MFA (P1) | Cloudflare Tunnel + Access with Workspace SSO; no inbound security-group rules |
| 4 | **Exploitable app bugs ship unreviewed** | SQLi on API and WordPress webshell (P1); YAML RCE (P4) | Managed WAF rules on the API; CI gates; WordPress moved off our network; pentest before SOC 2 |
| 5 | **We find out late** | Two days to notice the key (P2); webshell active for a week (P1) | Central logs + 10 high-signal detections routed to on-call; incident runbooks |

## 3. Plan (*me* = I build; *platform* = I build, they review; *hand-off* = someone else builds)

**Months 0–2: stop the bleeding**
- Rotate/revoke leaked keys, delete IAM users, SCP against new access keys — *me*. Evidence: IAM credential report with 0 user keys.
- Workspace: enforce 2-Step Verification, security keys for admins; Identity Center for AWS; break-glass procedure — *me*. Evidence: Workspace MFA report, Identity Center assignments.
- Cloudflare: WAF rewrite, Access for admin/blog, origin lock phase A (Part 1) — *platform*. Evidence: Terraform history, Access logs.
- CI: OIDC roles, no creds on PRs, gitleaks + SCA gates (Parts 3–4) — *me*. Evidence: workflow files, branch protection export.
- Org CloudTrail, GuardDuty and Security Hub into a log-archive account with object lock — *platform*. Evidence: trail configuration, retention settings.
- Connect AWS, GitHub, Workspace and Cloudflare to the compliance platform; write the core policies from its templates — *me*; CEO approves policies.

**Months 2–4: make it the default**
- Secrets Manager + ESO for all services, rotation schedules (Part 3 plan) — *platform*. Evidence: secret inventory with age and rotation status.
- Tunnel cutover, public ALB removed — *platform*. Evidence: security groups with no inbound rules.
- Argo projects per team, Kyverno (audit → enforce): no raw Secrets, non-root, signed images — *platform*. Evidence: policy reports.
- Detections + on-call runbooks; first tabletop exercise (Part 2 scenario) — *me*. Evidence: alert history, tabletop notes.
- Access reviews each quarter from the compliance platform — *me* runs, managers approve.
- WordPress to a managed host — *hand-off* to marketing/agency: not our product, pure risk to run.

**Months 4–6: prove it works (SOC 2 window opens)**
- External pentest — *hand-off* (must be independent; ~$18k).
- Vulnerability management SLAs measured (Critical 7 d, High 30 d), with an exceptions register — *me*.
- Restore test of RDS backups, incident-response test, vendor reviews — *platform* (restore), *hand-off* (vendor reviews to ops/finance).
- Security awareness training and background checks — *hand-off* to HR via the compliance platform.

**Deliberately later:** a SIEM (Athena + compliance platform cover the audit; a SIEM eats the budget), service mesh/mTLS (no requirement yet), Vault dynamic credentials (rotation suffices), ISO-only items like internal audit (months 6–12).

**My first 30 days, hands-on:** key revocation and the SCP; Workspace MFA enforcement; OIDC deploy roles and the CI gates; the WAF rewrite and Access on admin; org CloudTrail to the log account with the first 5 detections (Part 2 query plus root login, SCP change, GuardDuty High, Access policy change); compliance platform connected.

## 4. Developer friction

1. **No long-lived keys and no secrets in git.** This would hurt if adding a secret still took a ticket. Instead it takes one PR plus a write-only role (Part 3 DEV-GUIDE): same day, no platform engineer involved. Local development uses `aws sso login`, which is shorter than copying keys.
2. **CI security gates.** These would hurt if they fail on noise. So PRs block only on secrets, *fixable* High/Critical vulnerabilities and a short list of IaC checks. Scans run only when the relevant files change, in parallel, in under 2 minutes. Everything else is a comment. A false positive is suppressed in one line with a reason and an expiry, approved by security within one working day (Part 4). When time-to-unblock rises, I fix the rule.

**Budget (~$40k/yr):**

| Item | Cost |
|---|---|
| Pentest | $18k |
| GuardDuty + Security Hub + log storage | ~$10k |
| Cloudflare Zero Trust above 50 users, if needed | ~$5k |
| Security keys | ~$2k |
| Reserve | the rest |
