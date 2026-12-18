# Part 3, task 5 – Rollout plan

Rule for every phase: **move the value first, rotate later**. Copying an existing value into Secrets Manager and pointing the pod at it changes nothing for the app. Rotation is a separate, per-service event spread over weeks, never a big bang.

## Phase 0 – this week (stop the bleeding)

| Do | Measure | Rollback |
|---|---|---|
| Rotate the **PSP live key** with the provider. Put the new one in Secrets Manager; payments reads it via ESO (same pattern as orders). Purge it from git history and enable GitHub **push protection**. | Old key revoked at the PSP; gitleaks over full history = 0 live keys | Keep the old PSP key active (provider allows two) until payments is healthy on the new one |
| CI: remove the `pull_request` trigger from the deploy job and cut `gha-deploy` to ECR push only (drop `secretsmanager:*`). | CloudTrail: `gha-deploy` calls outside ECR = 0 | Re-attach the old policy (kept as a version) |
| Ship the OIDC role + `ci/deploy.yml`; then **deactivate and delete** the `gha-deploy` user key. | 1 week of green deploys with `AssumedRole` | Re-activate the key during that week only |
| Inventory: list every K8s Secret (namespace, name, keys, age, owner; **no values**) and every Secrets Manager secret. | One table with an owner for 100 % of secrets | n/a (read-only) |
| Restrict the "prod secrets" note to 2 platform engineers; check EKS envelope encryption. | Note audit log | n/a |

## Phase 1 – weeks 2–3: `orders-api` pilot

Platform installs ESO and Reloader (Argo CD, platform project). Apply `terraform/` and migrate with `ROTATION.md` steps 1–8.
**Measure:** ExternalSecret sync errors, rotation Lambda success, orders-api 5xx and DB auth errors, `pg_stat_activity` per user.
**Rollback:** Deployment back to the hand-made Secret (kept until step 8).

## Phase 2 – weeks 4–8: the other ~24 services, in waves of 5

The Terraform becomes a module (`service`, `namespace`, `secret_names`, `rotation = none | rds-multiuser | manual-90d`), so each service is one PR.
- **Order:** by blast radius. payments and other money/PII services first, internal tools last.
- **Per service:** (a) copy the current value (no app change), (b) switch the Deployment to the ESO Secret, (c) delete the hand-made Secret, (d) **rotate on its own date**. DB credentials use multi-user rotation. Third-party API keys use the provider's two-key overlap, or a quarterly rotation with a ticket generated from the inventory. Rotation dates are spread across the 30-day cycle so no two big services rotate the same day.
- **Measure (weekly dashboard):** % of secrets in Secrets Manager, % with rotation, age of the oldest secret, K8s Secrets not owned by ESO, ESO sync errors.
- **Rollback:** per service, as in phase 1. One service never blocks the wave.

## Phase 3 – weeks 8–12: make the old way impossible

- An admission policy (Kyverno) first audits, then denies, `Secret` objects not owned by ESO, and `ClusterSecretStore` use by tenants.
- One Argo CD project per team; the `default` project allows nothing.
- Remove laptop cluster-admin: EKS access entries via SSO, with break-glass only.
- CloudTrail alert: `GetSecretValue` by any principal not in the secret's policy, and Part 2's detection extended to roles.
- App backlog: re-read credentials on auth failure, or read from a mounted file. That shrinks the rotation window from 30 days to minutes and moves secrets out of env vars (FINDINGS M5).
