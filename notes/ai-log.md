# Working log of AI mistakes caught (feeds AI-USAGE.md)

- Part 1: first draft of zone.tf contained a pointless `cloudflare_ratelimit` placeholder resource with count = 0; removed (rate limits belong in the http_ratelimit ruleset).
- Part 1: Access app draft set both `domain` and `self_hosted_domains`; unsure the v4 provider accepts both, so split into two apps instead.
- Part 2: draft verification step used `sts get-caller-identity` to prove the deny works; GetCallerIdentity cannot be denied by IAM, so the test would have "passed" wrongly. Replaced with an S3 call.
- Part 2: detection.sql comment claimed 21 legitimate job events; the DuckDB run showed 18. Fixed.
- Setup: `python3 -I` hid the user-installed duckdb module; reran without -I from my own directory.
- Part 3: first draft of ci/deploy.yml used gitleaks/gitleaks-action@v2, which requires a paid licence for GitHub organisations (learnapp is an org) — the gate would have failed. Replaced with the gitleaks CLI.
- Part 3: decided NOT to let the AI type action commit SHAs from memory (high risk of plausible-but-wrong SHAs); Renovate pinDigests pins them instead.
- Part 3: ESO API version — draft used v1beta1 (deprecated); used external-secrets.io/v1.
- Tooling: auto mode blocked downloading the OpenTofu binary to run `fmt` locally; formatting was aligned by hand and is verified by CI.
- Part 4: SCAN.md first quoted the full fictional key ID from quote-service history; it would have turned our own gitleaks gate red. Truncated before it reached any pushed commit (amended).
