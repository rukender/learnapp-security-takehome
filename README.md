# learnapp – Security Engineer take-home

**Start here:** `part1-cloudflare/FINDINGS.md`, then `part3-secrets/terraform/`, then `part4-vulnscan/SCAN.md`. Each file opens with its conclusions.

## What I did

| Part | Result | Key evidence |
|---|---|---|
| 1 Cloudflare | Found an **active WordPress webshell**, SQLi through a WAF skip, credential stuffing (4 accounts taken over), voucher enumeration (130 codes), and our own rules blocking Android downloads and a school NAT. Rewrote the WAF (18 → 10 rules, every removal explained), added the voucher rate limit, Full (strict), and Tunnel + Access with a two-phase origin lock. | `scripts/simulate_waf.py` replays the 7-day log: old config stopped 52/2,054 attack requests and 99 legitimate ones; new config 2,054/2,054 and 0/649 legitimate. |
| 2 Incident | The attacker **created a second key** and pulled the user export 4 times. Containment cuts both keys with an IP-scoped explicit deny before touching the production job; the job moves to a role. | `detection.sql` run (DuckDB) against the export: 22/22 attacker events, 0/18 job events, first hit 7 min after the push. |
| 3 Secrets | Per-service KMS key, secret with resource policy, IRSA bound to one ServiceAccount, GitHub OIDC bound to an environment, **alternating-user rotation** (the only zero-downtime option for an app that reads its password once). Argo CD project + RBAC, fixed CI, AI-draft review (9 blockers). | Policies are written as `aws_iam_policy_document` so they read line by line. |
| 4 Scan | 5 scanners, 19-row triage. Fixed **CI account takeover** and **unauthenticated YAML RCE**. | PoCs ran on the original code; the new tests fail on `main` (4/5) and pass on the fix (9/9). |
| 5 Design | Diagram, top 5 risks tied to Parts 1–4, 6-month plan with owners and evidence, budget. | – |

## What I cut, and why

- **Terraform was not validated locally.** HashiCorp downloads are blocked in my environment, so `terraform validate`/`fmt` run only in CI (`.github/workflows/checks.yml`). I checked syntax with an HCL parser and aligned the formatting by hand. **The CI run is the real test.**
- Part 3: the reusable module and the developers' write-only role are described (PLAN, DEV-GUIDE) but not built; ESO/Reloader install manifests are not included.
- Part 4: no Docker, so I did not build or scan the image (findings come from reading the Dockerfile); no dynamic testing.
- Action SHAs are not typed by hand (wrong SHAs look right); Renovate `pinDigests` is the proposal.

## Fictional secrets and the secret scan

The scan covers the full history on every push. Two narrow exceptions, nothing else:
1. **`.gitleaksignore`** – one fingerprint: AWS's public documentation key ID (`AKIA…7EXAMPLE`), quoted in an early commit of `part2-incident/INCIDENT.md` and shortened later.
2. **`.gitleaks.toml`** – all default rules, plus an allowlist for values that are **Terraform references** (`var.x`, `aws_kms_key.y.arn`) or two AWS API action names. They sit next to words like `secret` and can trip the generic rule, but they are code, not credentials. I tested the regex against real secret shapes: they do not match.

No real credentials, companies or customer data are in this repository. Provided logs, the leaked diff, `platform-gitops/`, `ai-draft/` and the bundle are not committed (`.gitignore`).

## Checks

`scripts/check.sh` runs what CI runs: `terraform fmt -check`, `init -backend=false` + `validate` in every Terraform directory, YAML parsing of manifests and workflows, and gitleaks over the full history.

## Assumptions

Listed where they apply (e.g. 6450x ASNs carry only attack traffic in the sample; the job VM is EC2; `/healthz` checks the DB; EKS secrets encryption unconfirmed).
