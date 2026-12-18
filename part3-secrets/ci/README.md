# From pull request to production

1. **PR:** the `verify` job builds and tests with **no AWS credentials**. gitleaks blocks any secret, Trivy blocks fixable CRITICAL/HIGH image findings, and CODEOWNERS (orders + platform for `argocd/`, `iam/`) must approve. A leaked secret is stopped here, before merge.
2. **Merge to main:** the `deploy` job waits for the `production` environment (main only, one reviewer). It gets 1-hour OIDC credentials for `gha-deploy-orders-api`, which can only push to the `orders-api` ECR repository. PR runs never get them (trust `sub` = `…:environment:production`).
3. **Image:** pushed with an immutable tag and referenced by **digest**. ECR scan-on-push runs; a bad image cannot be replaced silently under the same tag.
4. **Deploy:** CI only commits the digest. Argo CD (`orders` project) syncs staging, then prod, into the `orders` namespace only; raw `Secret` objects are refused by the project, so secrets reach pods only through External Secrets.
5. **Rollback:** `git revert` of the digest commit (normal path), or an Argo CD sync to the previous revision by `orders-oncall` (emergency path); both are logged.
