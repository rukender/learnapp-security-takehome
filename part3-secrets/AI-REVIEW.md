# Part 3, task 8 – Review of `ai-draft/` (PR review)

**Verdict: request changes.** It validates and reads well, but the two IAM trust/permission blocks give every pod in the cluster every prod secret, and the rotation plan causes an outage on the first rotation.

## Blocking

| # | File:line | Problem | Attacker / outage | Fix |
|---|---|---|---|---|
| B1 | `terraform/main.tf` L45-49 | IRSA trust checks only `aud`, **no `sub`** | **Any ServiceAccount in any namespace** of the cluster can assume `orders-api-irsa`. One compromised pod anywhere reads orders' secrets. | Add `StringEquals "${issuer}:sub" = "system:serviceaccount:orders:orders-api"` (my `terraform/irsa.tf`). |
| B2 | `terraform/main.tf` L65 | `Resource = …secret:prod/*` | Combined with B1: every prod secret (payments PSP key included) for every pod. Not "one secret per service". | `Resource = aws_secretsmanager_secret.orders_db.arn`. |
| B3 | `k8s/external-secrets.yaml` L3-15, L24-26 | One `ClusterSecretStore` authenticated as the ESO controller | Any team that can create an `ExternalSecret` in its namespace can pull **any** secret the controller can read. The draft's IRSA role is not even used by this store; the controller's role (not in the draft) would need access to everything. | Namespaced `SecretStore` with `auth.jwt.serviceAccountRef: orders-api` (my `k8s/secretstore.yaml`); block `ClusterSecretStore` for tenants. |
| B4 | `ROTATION.md` L3 | **Single-user** rotation | The app reads the password once and never retries. After rotation, every new pool connection fails until the pod restarts, and ESO only notices up to **1 h** later (L4). Outage of up to 1 h at every rotation. | Multi-user (alternating) rotation; old user valid until the next rotation (my `ROTATION.md`). |
| B5 | `ROTATION.md` L6 | "`maxUnavailable: 0` → zero downtime" | False: the old pods are the ones failing (they cannot open new connections), so keeping them up does not help. | Readiness probe that checks the DB + alternating users. |
| B6 | `ROTATION.md` L7 | Rollback by moving `AWSPREVIOUS` back | With single-user rotation the DB already has the *new* password; re-pointing the label makes the Secret wrong too, so the rollback deepens the outage. | Only valid with multi-user, where the previous user still works. |
| B7 | `terraform/main.tf` L97-99 | GitHub `sub` = `repo:learnapp/platform-gitops:*` | Any branch, any PR from a branch in the repo, any workflow file can assume the deploy role and push production images. | `StringEquals sub = repo:learnapp/platform-gitops:environment:production` + environment protection (main only, reviewer). |
| B8 | `terraform/main.tf` (absent) | No rotation resources at all; `ROTATION.md` describes something the code does not create | Merging gives the impression that rotation exists. | `terraform/rotation.tf`. |
| B9 | `k8s/external-secrets.yaml` L31-34 | Syncs only `password` | With alternating users the username changes too; the app would log in as the wrong user. | Sync `username` as well (my `k8s/externalsecret.yaml`). |

## Should fix (not blocking alone)

- `main.tf` L15-26: the key policy gives `kms:*` to the account root, so any IAM principal with a broad `kms:*` policy can decrypt. Better: admin actions only for root and admins, `Decrypt` only for named roles via `kms:ViaService` + `EncryptionContext` (my `terraform/main.tf`).
- `main.tf` L68-70: `kms:Decrypt` without `kms:ViaService`, so the pod role can decrypt anything encrypted with that key outside Secrets Manager.
- `k8s` L2, L17: `external-secrets.io/v1beta1` is deprecated; current ESO serves `v1`. Check the cluster's ESO version before merging.
- No secret resource policy, no `recovery_window_in_days`, no tags/owner, no KMS alias, no ECR immutability.

## Looks suspicious, but is fine

- **The hard-coded `thumbprint_list`** (L80): AWS validates GitHub's OIDC endpoint against its own trusted CAs, so the thumbprint is not what secures it.
- **`ecr:GetAuthorizationToken` on `Resource = "*"`** (L115-116): that API has no resource-level permissions. `*` is the only valid value.
- **`Principal … :root`** in a key policy is not "the root user". It delegates to the account's IAM. That is the AWS default and not a hole by itself; the problem is giving it `kms:*` (see above).
- **Creating `aws_iam_openid_connect_provider`** is fine, but only one can exist per URL per account. If CI already has one, import it rather than letting the apply fail.
- **`refreshInterval: 1h`** is acceptable *with* multi-user rotation (30 days of slack). I use 15 min only to shorten the window.
- **`enable_key_rotation = true`** rotates the KMS key material, not the DB password. It is correct, but it is not "rotation" in the sense of task 4.

## Using AI for security work

AI output for IAM, trust policies or rotation is treated as a draft and goes through the same review plus **negative tests**: show that a pod in another namespace and a PR from another branch are *denied*. "It validates" is never the acceptance test.
