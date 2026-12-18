# Part 3, task 1 – Findings in the current setup

Paths are relative to `platform-gitops/` (provided, not committed).

## Critical

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| C1 | **Live PSP (payment provider) key in git** | `apps/payments/values.yaml` L8-9 `PSP_LIVE_KEY: psp_live_…` "temporary, for the hotfix" | Anyone with repo read (every engineer, every CI job, every laptop clone) can take payments or issue refunds as us. It stays in history after deletion; the repo exists since 2023, so the full history must be scanned. **Rotate with the PSP today.** |
| C2 | **Any pull request gets a key that can read every secret in AWS** | `.github/workflows/deploy.yml` L5 (`pull_request`), L12-16 (static key); `iam/gha-deploy-policy.json` L5 `secretsmanager:*` on `*` | A same-repo PR runs its own version of the workflow and `scripts/bump-and-push.sh` with the key. One malicious or compromised contributor can dump all secrets and keep the key. |

## High

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| H1 | CI key is long-lived and never rotated; policy far too wide | `deploy.yml` L14 "created 2023-02, never rotated"; policy L4 `ecr:*` on `*` | A leaked key works until someone notices (compare Part 2). `ecr:*` can overwrite or delete any image and change repository policies, so it can poison production images. |
| H2 | Secret values travel in chat and sit in a note **all engineers** can open | `docs/secrets-runbook.md` L6, L13 | No least privilege and no audit of who saw what. Chat history and the password manager become prod secret stores. |
| H3 | Secrets created by hand with **cluster-admin** from laptops | runbook L7-10 | Cluster-admin on laptops is the largest blast radius in the cluster. There is no record of what changed, and git no longer describes production. |
| H4 | No rotation, ever; and the app cannot survive one | runbook L16 "No request has been made so far"; CONTEXT (password read once, no retry) | Every password is as old as its service. A naive rotation causes an outage, which is why nobody rotates. |
| H5 | All apps in Argo CD `default` project with auto-sync and prune from `main` | `argocd/application-orders-api.yaml` L7, L15-16 | `default` allows any repo, any cluster or namespace, and cluster-scoped resources. A change to one app's folder can deploy anything anywhere, with no per-team RBAC. |

## Medium

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| M1 | Pods run as the namespace `default` ServiceAccount | `apps/orders-api/deployment.yaml` L14 | Any IAM role later bound to it is shared by every workload in the namespace. |
| M2 | Mutable image tags and no image gate | `deployment.yaml` L17 (`:2.41.0`), `ecr:*` in CI | The same tag can point to different code; there is no proof of what runs. |
| M3 | Deploy job runs on every PR | `deploy.yml` L5 | Unreviewed code builds and pushes images that share the production registry. |
| M4 | No inventory, owner or expiry for secrets | CONTEXT | You cannot rotate or revoke what you cannot list. This is also SOC 2 / ISO evidence that does not exist today. |
| M5 | Secret in an environment variable | `deployment.yaml` L23-27 | Visible to anyone with `pods/exec` and in crash dumps. Accepted for now because the app only supports env vars; the file-mount move is in PLAN phase 3. |

## Low

| # | Finding | Evidence | Why it matters |
|---|---|---|---|
| L1 | Actions pinned to tags, not SHAs; no `permissions:` block | `deploy.yml` L11-12, L19 | A moved tag on a third-party action runs new code with our credentials. The default `GITHUB_TOKEN` may have write scope. |
| L2 | Runbook last edited March 2024, 2-day turnaround | runbook L3, L15 | Slow paths get bypassed (C1 is the result: "temporary, for the hotfix"). |

Assumption: EKS envelope encryption of Kubernetes Secrets with KMS is **not** confirmed. I treat it as off until checked (PLAN phase 0).
