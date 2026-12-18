# learnapp – Security Engineer take-home

**Start here:** `part1-cloudflare/FINDINGS.md`, `part3-secrets/terraform/`, `part4-vulnscan/SCAN.md`. Each file opens with its conclusions.

## What I did

| Part | Result | Evidence |
|---|---|---|
| 1 | Found an **active WordPress webshell**, API SQLi through a WAF skip, credential stuffing (4 accounts), voucher enumeration (130 codes), and our own rules blocking real users. WAF 18 → 10 rules (removals explained), voucher rate limit, Full (strict), Tunnel + Access with a two-phase origin lock. | `scripts/simulate_waf.py` replays the log: old rules stopped 52/2,054 attacks and 99 legitimate requests; new rules 2,054/2,054 and 0/649. |
| 2 | The attacker **created a second key** and took the user export 4 times. An IP-scoped explicit deny cuts both keys without stopping the production job; the job moves to a role. | `detection.sql` run (DuckDB) on the export: 22/22 attacker events, 0/18 job events. |
| 3 | Per-service KMS key, secret policy, IRSA for one ServiceAccount, GitHub OIDC per environment, **alternating-user rotation**, Argo CD project + RBAC, fixed CI, AI-draft review (9 blockers). | Policies as `aws_iam_policy_document`, readable line by line. |
| 4 | 5 scanners, 19-row triage; fixed **CI account takeover** and **unauthenticated YAML RCE**. | PoCs on the original code; new tests fail on `main` (4/5), pass on the fix (9/9). |
| 5 | Diagram, top 5 risks from Parts 1–4, 6-month plan with owners and evidence. | – |

## What I cut, and why

- **No local `terraform validate`:** HashiCorp downloads are blocked in my environment. Syntax was checked with an HCL parser; `fmt` and `validate` run in CI (`.github/workflows/checks.yml`), which is the real test.
- Part 3: the reusable module and the developers' write-only role are planned, not built.
- Part 4: no Docker, so no image build or scan; no dynamic testing.
- Action SHAs are not typed from memory; Renovate `pinDigests` pins them.

## Fictional secrets and the secret scan

gitleaks scans the full history on every push, with two narrow exceptions:
1. **`.gitleaksignore`**: one fingerprint, AWS's public documentation key ID (`AKIA…7EXAMPLE`) in an early commit of `part2-incident/INCIDENT.md`.
2. **`.gitleaks.toml`**: default rules plus an allowlist for **Terraform references** (`var.x`, `aws_kms_key.y.arn`) and two AWS API action names, which sit next to the word "secret" but are code. Tested: real secret shapes do not match.

No real credentials or customer data are here. The provided logs, leaked diff, `platform-gitops/`, `ai-draft/` and the bundle are not committed.

## Checks

`scripts/check.sh` runs what CI runs: `terraform fmt -check`, `init -backend=false` + `validate` per Terraform directory, YAML parsing, and gitleaks over the full history.

Assumptions are stated where they apply.
