# Part 1, task 6 – Safe rollout (tasks 2, 3, 5)

**Principle:** one change at a time, each with a one-line rollback (revert the commit or flip a variable), measured in Cloudflare Security Events and origin logs. Pro has no `log` action, so a rule that could hit real users starts **narrow**, and I widen it after 24 h of clean data. Rules that only matched attacks in the 7-day replay (`scripts/simulate_waf.py`: 0 of 649 legitimate requests stopped) go straight to `block`.

**Day 0 – incident.** Isolate and snapshot the blog VM. Rotate its DB password and the AWS key in its environment. Revoke sessions of the 4 stuffed accounts. Disable unredeemed vouchers among the 130.

**Day 0 – attack-only blocks:** new rules 3, 4, 5, 6, 7, 10. *Measure:* hits per rule; blog 4xx on public pages. *Rollback:* `enabled = false` on that rule. Marketing is told about xmlrpc.

**Day 0 – fixes that only allow more:** rule 8 (okhttp on media download) and login limit 30 → 100. *Measure:* 403s on `/api/v1/media/download` and school-hour login 429s drop to ~0.

**Day 1 – managed ruleset on the API (highest false-positive risk).** Remove the skip for `/api/v1/search` only. *Measure for 24 h:* managed events on `api` by rule ID, path and UA; app 4xx; mobile error dashboards. Then remove the skip for all of `/api/`. A rule ID that fires on real traffic gets a per-rule override, never a blanket skip. *Rollback:* re-add the phase to the skip.

**Day 1 – voucher limit 20/60 s, `block`.** *Measure:* events by ASN. If school networks appear, raise to 40. *Rollback:* `enabled = false`.

**Day 1 – Full (strict).** First check every origin certificate with `curl --resolve` (the blog gets a Cloudflare Origin CA certificate). *Measure:* 526 errors per hostname. *Rollback:* `ssl = "full"`.

**Week 1 – network phase A** (SGs to Cloudflare ranges, SSH removed). Before applying, read 7 days of ALB access logs for clients outside Cloudflare ranges, and move QA to `qa-api` first. *Measure:* ALB requests via Cloudflare unchanged; edge 5xx. *Rollback:* revert the commit. Rules change in place; SG name and description are unchanged, so the SG is not replaced.

**Weeks 2–3 – Access, then Tunnel, one hostname at a time.** Access on `admin` first (12 people, warned a day ahead), then blog admin. Then add hostnames to `tunnel_hostnames_live`: `admin` → `www` → `api`. Each flips its proxied DNS record in place; clients keep talking to Cloudflare IPs. *Measure:* tunnel connections per replica, 5xx and latency per hostname, 48 h before the next one. *Rollback:* remove the hostname from the set; phase A origins still accept Cloudflare.

**Week 4 – phase B.** After 7 clean days, set `tunnel_cutover_complete = true` (no inbound) and delete the public ALB. It is last because it is the only step without an instant rollback.
