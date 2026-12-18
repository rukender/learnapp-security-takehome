# AI usage

**Tool:** Claude (Anthropic), as an agent with a shell on my machine, for **all parts**. I set the order of work, the priorities and the decisions. The AI ran queries, drafted files and ran scanners. Every claim was then checked by a command whose result is in the repo, or by reading the line it cites.

## How I used it

- **Part 1:** log analysis (`jq`/Python), drafting Terraform. I had it write `scripts/simulate_waf.py` so the new rules were **tested against the real log**, not just parsed.
- **Part 2:** timeline and detection draft. The SQL was **executed against the CloudTrail export** with DuckDB.
- **Part 3:** Terraform/manifests and the review of the AI draft (an AI reviewing AI output, so I checked every blocker myself).
- **Part 4:** installing and running scanners, triage drafts. Exploits and tests were **run before and after** the fix.
- **Part 5 / README:** drafting, then cutting to the word limits.

## Where the AI was wrong, and how it was caught

1. **Proving a deny with `sts get-caller-identity`** (Part 2, step 3). GetCallerIdentity cannot be denied by IAM, so the test would "pass" even if the deny were broken. Caught on review; replaced with an S3 call from another IP.
2. **`gitleaks/gitleaks-action` in the corrected CI** (Part 3). It needs a paid licence for GitHub organisations, so the gate would fail for `learnapp`. Caught on review; replaced by the gitleaks CLI.
3. **A full fictional key ID quoted in `SCAN.md`** (Part 4). It would have made our own secret scan fail. Caught by scanning the repo with an AWS-key regex before committing; truncated, and the commit was amended so it never entered history.
4. **Wrong count in a comment:** `detection.sql` claimed 21 legitimate job events; running the query showed 18. Fixed.
5. **Over-eager code:** a pointless placeholder `cloudflare_ratelimit` resource in `zone.tf`, and an Access app setting both `domain` and `self_hosted_domains` (I was not sure provider v4 accepts both). Removed / split into two apps.
6. **Severity by scanner label:** bandit rated MD5 *High* and SQLi *Medium, low confidence*. In context the MD5 is a false positive and the SQLi is proven. The triage uses context, not tool labels.

## What I did not let the AI do

- Type action commit SHAs or provider attributes from memory as fact. SHAs are left to Renovate; Terraform validity is proven by CI, and that limitation is stated in the README.
- Download and run unreviewed binaries: an attempt to fetch OpenTofu for local formatting was blocked by the agent's safety controls, and I left it blocked.
