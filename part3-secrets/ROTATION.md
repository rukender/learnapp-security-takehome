# Part 3, task 4 – Zero-downtime rotation of the orders-api DB password

## Approach in one paragraph

The app reads the password **once at start** and never retries. So the only safe rotation is one where **the old credential stays valid until every pod has restarted**. That rules out single-user rotation: it changes the one password in place, and the first new pool connection after that fails. I use **alternating users** (AWS multi-user rotation, `terraform/rotation.tf`). Each rotation creates or updates the *other* user (`orders_app` ↔ `orders_app_clone`, same privileges via role membership) and makes it `AWSCURRENT`. The previous user keeps working for 30 days, until the next rotation. Pods move to the new user through a rolling restart that **Reloader** triggers when **External Secrets** updates the Kubernetes Secret.

## When pods pick up the new value

| T + | What happens |
|---|---|
| 0 | Rotation Lambda: `createSecret` → `setSecret` (ALTER/CREATE the other user) → `testSecret` (logs in with it) → `finishSecret` (moves `AWSCURRENT`). If `testSecret` fails, `AWSCURRENT` does not move and nothing changes for the app. |
| ≤ 15 min | External Secrets refresh (`refreshInterval: 15m`) writes the new `DB_USER`/`DB_PASSWORD` to `orders-api-db`. |
| + ~3 min | Reloader starts a rolling restart: one new pod at a time (`maxSurge 1, maxUnavailable 0, minReadySeconds 30`). A new pod is ready only if `/healthz` can reach the DB. |
| ≈ 20 min | All 3 pods use the new user. The old user is still valid for **30 days** (until the next rotation). |

A pod that restarts for any other reason inside that window reads either value, and both work.

## Exact order – first migration (from the hand-made Secret)

1. **Prepare the DB** (one-off): tables are owned by a `NOLOGIN` role `orders_owner`, and `orders_app` gets its privileges by membership, so the clone inherits exactly the same rights. Check `max_connections` ≥ 80 for orders-api plus the other users.
2. **Apply `terraform/`.** Rotation is configured with `rotate_immediately = false`, so nothing rotates yet.
3. **Seed the secret** with today's values (`username: orders_app`, current password, host, port, dbname, `masterarn`). Use the break-glass role, write from stdin (not a file and not shell history), and use `put-secret-value`.
4. **Apply `k8s/serviceaccount.yaml`, `secretstore.yaml`, `externalsecret.yaml`.** They create a *new* Secret `orders-api-db` next to the old `orders-api-secrets`. *Check:* `kubectl -n orders get externalsecret orders-api-db` shows `Ready=True`. The SHA-256 of `DB_PASSWORD` in both Secrets is identical, compared without printing the values.
5. **Roll out `k8s/deployment.yaml` + `pdb.yaml`** (reads the new Secret, same values, so no credential change). *Check:* 3/3 ready, no change in 5xx or DB errors.
6. **First rotation, in business hours, watched:** `aws secretsmanager rotate-secret --secret-id prod/orders-api/db`. *Check:* Lambda logs show all 4 steps, and `describe-secret` shows `AWSCURRENT` on the new version with `username = orders_app_clone`. Force the sync instead of waiting: `kubectl -n orders annotate externalsecret orders-api-db force-sync=$(date +%s) --overwrite`.
7. **Second rotation the next day.** This changes the password of `orders_app`, the one that went through DMs and the shared note, so it must wait until the checks below pass. Pods move back to `orders_app` with a new password, and the handled password is dead.
8. Delete `orders-api-secrets` and the value in the password-manager note.

## What I check before the old credential stops working

The old credential dies at the **next** rotation. These checks gate step 7 and run as an alert 24 h after every scheduled rotation:
- **No connections from the previous user:** `SELECT usename, count(*), min(backend_start) FROM pg_stat_activity WHERE datname = 'orders' GROUP BY usename;` → 0 rows for the previous user.
- **Every pod started after the Secret changed:** pod `startTime` > `orders-api-db` `metadata.managedFields` time; the Deployment rollout is complete (`kubectl rollout status`).
- `ExternalSecret` `Ready=True`, `status.syncedResourceVersion` changed, and no `SecretSyncError` events.
- No rise in authentication failures in the RDS Postgres log (`log_connections` on) or in app 5xx.
- If any check fails, the next rotation waits. There are 30 days of slack, and the old user keeps working until then.

## Rollback

- Steps 4–5: point the Deployment back at `orders-api-secrets`.
- After a rotation: the previous user still works, so re-point `AWSCURRENT` to the previous version (`update-secret-version-stage`). External Secrets syncs it and Reloader restarts the pods onto the previous user.
- Unlike in single-user rotation, `AWSPREVIOUS` is still a *valid* credential here. That is why this rollback actually works.
