# AI usage

**Tool:** Claude (Anthropic), used as an agent with a shell on my machine, for **all five parts and the setup**.

## How the work was split

| I did | The AI did |
|---|---|
| Read the brief and ground rules; set a **2-hour budget** (below the suggested 3 h) and worked part by part, Part 1 → 5 | Ran the log/CloudTrail queries, drafted Terraform, manifests and write-ups |
| After each part, **reviewed the conclusions** and decided whether to move on; asked for a final check against the deliverables checklist | Installed and ran the scanners, wrote the PoCs and tests |
| **Read the key deliverables in detail** before submitting (list below) | Proposed technical options (e.g. Tunnel vs IP allowlist, multi-user rotation), each with its reasoning in the files |
| Made the call on how AI use is disclosed here; created the repository, pushed, and own the CI result | Kept a running log of its own mistakes (section below) |

**Rule I applied:** nothing goes in unless it is backed by a command result in the repo or a cited file and line. That is why the submission contains a log replay (`scripts/simulate_waf.py`), an executed detection query, exploit PoCs, and tests that fail on the old code.

## What I reviewed myself before submitting

- **Part 1:** the WAF rule changes table and the replay numbers in `FINDINGS.md`; why the managed-ruleset skip was the root cause of the SQLi; the Tunnel-vs-allowlist trade-off in `NETWORK.md`.
- **Part 2:** the timeline (the attacker's second key is why "rotate the leaked key" alone fails) and the order of containment steps 3 → 9.
- **Part 3:** the IRSA and GitHub OIDC trust policies (`sub` conditions), and why single-user rotation causes an outage for this app.
- **Part 4:** the two fixes in `fixes.diff` and the before/after test results.

## Where the AI was wrong, and how it was caught

1. **Proving a deny with `sts get-caller-identity`** (Part 2). GetCallerIdentity cannot be denied by IAM, so that test would "pass" with a broken deny. Replaced with an S3 call from another IP.
2. **`gitleaks/gitleaks-action` in the corrected CI** (Part 3). It needs a paid licence for GitHub organisations, so the gate would fail for `learnapp`. Replaced with the gitleaks CLI.
3. **A full fictional key ID quoted in `SCAN.md`** (Part 4). It would have failed our own secret scan. Found with an AWS-key regex before committing; truncated, and the commit amended so it never entered history.
4. **Wrong count:** `detection.sql` claimed 21 legitimate job events; running it showed 18.
5. **Over-eager code:** a pointless placeholder resource in `zone.tf`, and an Access app with both `domain` and `self_hosted_domains`. Removed / split.
6. **Severity by tool label:** bandit rated MD5 *High* and the SQLi *Medium*. In context the MD5 is a false positive and the SQLi is proven; the triage uses context.

## Limits I accepted

- Terraform was not validated locally (HashiCorp downloads blocked); CI is the proof.
- Action SHAs and provider attributes were not taken from the AI's memory as fact. SHAs are left to Renovate.
- An attempt to download an unreviewed binary (OpenTofu) was blocked by the agent's safety controls and left blocked.
