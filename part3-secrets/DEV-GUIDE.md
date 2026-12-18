# Add a new secret in 3 steps

You can ship a new secret the same day, without a ticket. You never need to see a production value, and you should never send one in chat, commit it or paste it into `values.yaml` (CI blocks the merge if you do).

## 1. Declare it (one PR)

In `platform-gitops/apps/<service>/secrets.tf`, add the name to your service's secret list:

```hcl
module "secrets" {
  source       = "../../modules/service-secrets"
  service      = "orders-api"
  namespace    = "orders"
  secret_names = ["db", "psp-webhook-key"] # <- new
}
```

In `apps/<service>/externalsecret.yaml`, add the key your app will read:

```yaml
    - secretKey: PSP_WEBHOOK_KEY
      remoteRef:
        key: prod/orders-api/psp-webhook-key
        property: value
```

Your team's CODEOWNERS approve it; platform does not need to. After merge, the pipeline creates an empty secret `prod/orders-api/psp-webhook-key` (and the staging one), encrypted with your service's key. Only your service's pods can read it.

## 2. Put the value in (you cannot read it back)

- **Generated values** (passwords, signing keys): nothing to do. The module generates and rotates them.
- **Values from a vendor:** log in through AWS SSO with the **`<team>-secret-writer`** role. It can *write* your team's secrets but not read them. Then either paste the value into the Secrets Manager console straight from the vendor's page, or run:
  ```bash
  aws secretsmanager put-secret-value \
    --secret-id prod/orders-api/psp-webhook-key \
    --secret-string file:///dev/stdin   # paste, then Ctrl-D; nothing lands in shell history
  ```
  Do staging first with the vendor's test key.

## 3. Use it

Reference it in your Deployment like any env variable:

```yaml
- name: PSP_WEBHOOK_KEY
  valueFrom:
    secretKeyRef: {name: orders-api-secrets, key: PSP_WEBHOOK_KEY}
```

Merge. Argo CD deploys, External Secrets creates the value in your namespace within 15 minutes, and Reloader restarts your pods. Check with `kubectl -n orders get externalsecret`: `Ready=True` means done.

**Changing a value** is step 2 again; pods restart by themselves. **Something wrong?** `#platform-help`. Platform can see who changed what and when, but nobody can see the value.
