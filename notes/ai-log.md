# Working log of AI mistakes caught (feeds AI-USAGE.md)

- Part 1: first draft of zone.tf contained a pointless `cloudflare_ratelimit` placeholder resource with count = 0; removed (rate limits belong in the http_ratelimit ruleset).
- Part 1: Access app draft set both `domain` and `self_hosted_domains`; unsure the v4 provider accepts both, so split into two apps instead.
- Part 2: draft verification step used `sts get-caller-identity` to prove the deny works; GetCallerIdentity cannot be denied by IAM, so the test would have "passed" wrongly. Replaced with an S3 call.
- Part 2: detection.sql comment claimed 21 legitimate job events; the DuckDB run showed 18. Fixed.
- Setup: `python3 -I` hid the user-installed duckdb module; reran without -I from my own directory.
