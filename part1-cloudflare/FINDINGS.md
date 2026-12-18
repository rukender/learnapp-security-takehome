# Part 1 – Findings (tasks 1, 3, 4)

## Conclusions first

1. **The WordPress blog is compromised.** A webshell at `/blog/wp-content/uploads/2026/07/cache.php` ran commands as `www-data`, read `wp-config.php` (DB password) and the process environment (an `AWS_ACCESS_KEY_ID`), and received binary uploads. It was already in place before the log starts. This is an incident, not a WAF tuning job.
2. **The API has a confirmed SQL injection** in `/api/v1/search`: the WAF let it through because custom rule #2 skips the managed ruleset for `/api/`.
3. **Credential stuffing worked 4 times** and **voucher enumeration found 130 valid codes**. Nothing at the edge stopped either.
4. **The current config hurts our own users:** 85 Android media downloads and 14 school logins were blocked in 7 days. 3 rules (#6, #10–#12) can never match.

Severity uses this context: impact on customer data or money plus evidence of success = High.

## Task 1 – Patterns in `http-requests.jsonl` (2,703 rows, 7–13 Jul 2026)

Queries used are listed under each pattern (`jq` on the file; `F=http-requests.jsonl`). A full replay of old vs new rules: `python3 -I scripts/simulate_waf.py $F`.

| # | Pattern | Evidence | Stopped today? | Severity | Beyond the WAF |
|---|---|---|---|---|---|
| P0 | **WordPress webshell (RCE)** | 16 req, ASN 64504 (RU), 198.51.100.210/.211, `GET …/uploads/2026/07/cache.php?c=id` → `uid=33(www-data)`; `c=uname -a`, `c=env` → `AWS_ACCESS_KEY_ID=… DB_HOST=…`, `c=cat ../../../wp-config.php` → `DB_PASSWORD`; 3× `POST` "binary upload accepted". First 2026-07-07T01:28:30Z, last 07-13T18:50:02Z. All `200 allow`. | **No** (0/16) | **High** – code execution on a host holding DB and AWS credentials. | Incident response: isolate the VM (SG to no ingress), snapshot disk for forensics, rotate the WP DB password, WP salts and all WP users, **rotate the AWS key found in env and review its CloudTrail use**, rebuild from a clean image with updated plugins, find the upload vector. A WAF rule alone fails: the origin IP 198.51.100.40 is reachable directly (task 5). |
| P1 | **Credential stuffing, API login** | 900 `POST /api/v1/auth/login`, ASN 64501, 60 IPs 198.51.100.100–.159, 180 each from IN/BR/TR/ID/US, one UA `Chrome/109.0`, 2026-07-10 13:00:00–14:06:02. 896× 401, **4× 200**: 13:20:55 .102, 13:38:30 .140, 13:39:12 .138, 14:00:17 .139. | **No** (0/900). 15 req/IP/hour never reaches 30/60 s. | **High** – 4 accounts taken over. | Revoke sessions and force a reset for the 4 accounts; notify users. In the app: per-account throttling, breached-password check, offer MFA. ASN block is reactive; stuffing moves. |
| P2 | **SQL injection (+ Log4Shell, traversal) on search** | 203.0.113.200, ASN 64502 (DE). On `api`: 12× `UNION SELECT email,password_hash FROM users--` → **500 "column count mismatch"**, 6× `' OR '1'='1` → **500 syntax error near "OR"**, 7× `${jndi:ldap://…}` → 400, 11× `../../etc/passwd` → 200 empty. UA is a JNDI string. All `skip` by rule "Skip WAF for API". Same payloads on `www/blog/`: **10/10 blocked by the managed ruleset**. | **No** on API (0/36) | **High** – DB errors prove input reaches SQL; attacker is tuning the column count to read password hashes. | Fix the query (parameterised), stop returning DB errors, search DB/app logs for a 200 on UNION payloads (none in sample). Check egress/DNS logs for LDAP to 203.0.113.200:1389. |
| P3 | **Voucher enumeration** | 640 `POST /api/v2/vouchers/check`, one IP 198.51.100.77, ASN 64503 (SG), `python-httpx/0.27.0`, steady 24h/day 07-10 00:13 → 07-13 23:58. **130 `{"valid": true}`** (20 % hit rate). | **No** – no rate limit, UA not blocked | **High** – direct money loss; 20 % hit rate means codes are guessable. | Find which of the 130 codes were redeemed and by whom; disable the rest. App: require login, per-account attempt limit, long random codes. |
| P4 | **WordPress brute force** | 203.0.113.45/.46, ASN 64500 (NL): 260 `POST /blog/wp-login.php` → 200 "incorrect password" (allowed), 12 `GET` challenged; 150 `POST /blog/xmlrpc.php` with `system.multicall` × ~500 = ~75,000 guesses, all faultCode 403. | **No** (12/422). Rule #13 is `GET`-only; rule #3 (xmlrpc) disabled. | **Medium** – no success seen, but blog admins are the likely route to P0. | Disable XML-RPC in WordPress, 2FA for WP users, Access in front of admin (task 5). Close the xmlrpc "ticket pending" with marketing. |
| P5 | **Internet scanners** | 30 req, `zgrab/0.x`, cloud ASNs 14061/16509/396982: `/.env`, `/api/.env`, `/.git/config`, `/blog/wp-config.php.bak`, `/phpinfo.php`, `/api/v0/users`. | **Yes** (30/30) | **Low** – background noise, all blocked. | None. |
| F1 | *Own goal:* Android media downloader blocked | 85 `GET /api/v1/media/download`, UA `okhttp/4.12.0`, 85 different consumer IPs in DE/FR/PL/IT/ES → 403 by rule #4. | n/a | **Medium** – customer-facing breakage | Fixed in rule 8. App v6 sends the full UA. |
| F2 | *Own goal:* school NAT rate limited | 203.0.113.150 (ASN 3320, DE), 44 logins in 55 s at 07:00 UTC, mixed real app UAs, 30 successes, 14× 429. | n/a | **Low** | Threshold raised (below). |

Key queries:
```bash
jq -r 'select(.clientASN==64501) | .status' $F | sort | uniq -c                     # P1
jq -r 'select(.clientASN==64502) | [.host,.query,.status,.securityAction]|@tsv' $F | sort | uniq -c   # P2
jq -r 'select(.path=="/api/v2/vouchers/check") | [.clientIP,.userAgent,.responseNote]|@tsv' $F | sort | uniq -c  # P3
jq -r 'select(.path|test("uploads/.*\\.php")) | [.ts,.clientIP,.query,.responseNote]|@tsv' $F  # P0
jq -r 'select(.securityRule!="") | [.securityRule,.userAgent,.path]|@tsv' $F | sort | uniq -c | sort -rn  # rule hits
```

**Verification:** `scripts/simulate_waf.py` replays every row through the new rules. Old config: stopped 52 of 2,054 attack requests and 99 of 649 legitimate ones. New config: 2,054/2,054 attack and **0/649 legitimate**. Without the ASN rule, the path, UA and challenge rules still stop P0, P3, P4 and P5 completely, and the managed ruleset covers P2 (proved by the `/blog/` hits). P1 is the only pattern that needs the ASN rule at the edge; its lasting fix is in the app.

## Rule changes (18 → 10 custom rules, 1 → 2 rate limits)

| Old | Decision | Why |
|---|---|---|
| #1 office skip on wp-admin | **Removed** | Skipping all custom rules for an IP range is a bypass if that network is compromised. Marketing also works from home, so Access (identity) replaces the IP allowlist. |
| #2 skip managed + SBFM for `/api/` | **Rewritten** → new 1 | Kept the SBFM skip (the apps cannot solve challenges). Dropped the managed-ruleset skip that let P2 through. |
| #3 xmlrpc (disabled) | **Enabled, merged** → new 4 | P4: 75k password guesses. If the marketing plugin really needs XML-RPC, allow that plugin's IPs only. |
| #4 scripted clients | **Fixed** → new 8 | Blocked the Android downloader (F1). Now allows plain `okhttp/` on `/api/v1/media/download` only; adds `python-*` (P3). |
| #6 `cf.threat_score gt 30` | **Removed** | Cloudflare deprecated the threat score (it now returns 0); 0 hits in the log. A dead rule gives false comfort. |
| #7, #8, #18 dotfiles, wp-config, PHP outside blog | **Merged** → new 5 | Same purpose (probe paths), same action; one log label. |
| #10, #11, #12 old IOC IPs | **Removed** | Addresses are in 198.18.0.0/15 (RFC 2544 benchmarking, never routed on the internet): they cannot match. 0 hits. Replaced by new 3 with a review date. |
| #13 wp-login challenge (`GET` only) | **Fixed** → new 10 | Any method now; `admin-ajax.php` excluded for public pages. |
| #16 empty UA | **Merged** → new 8 | Same action as scripted clients. |
| #17 ASN 64999 (disabled, "temp" since April) | **Removed** | Disabled, 0 hits; a stale temporary rule. |
| #5, #9, #14, #15 | Kept | #9 (verified bots) moved after the blocks so bots skip only challenges. |
| New 3: ASNs 64500–64504 | **Added** | All 2,024 requests from these ASNs were attacks, 0 legitimate. Review 2026-10-01. |
| New: SSL Full → **Full (strict)** | **Added** | Full accepts any certificate, so a MITM between Cloudflare and the origin is undetected. |

## Task 3 – Rate limiting gap

**`POST /api/v2/vouchers/check` has no rate limit** (only `/api/v1/auth/*` is covered). It lets one script test codes non-stop: P3 tested 640 codes in the sample and found 130 valid ones. I added a second rate-limit rule: **20 requests / 60 s per IP (per colo), block for 600 s.** A real user checks a code 1–3 times. A class redeeming a school code behind one NAT is the worst legitimate case, and 20/min leaves room for it. The bot ran at ~1 request per 9 min in a *sampled* log, so the true rate is unknown. That is why the threshold is set from legitimate behaviour, not from the attack. **Rate limiting is a speed bump here, not the fix.** A slow or distributed attacker stays under any per-IP limit. The fix is in the app: long random codes (≥ 80 bits), check only for a logged-in user, a per-account limit, and an identical response for "invalid" and "already used".

Login limit raised **30 → 100 / 60 s**: the school NAT reached 44 in 55 s (F2). The stuffing (P1) used 15 per IP per hour, so this rule was never the control for it. It only caps a single-IP brute force.

## Task 4 – Secrets in URLs

`/api/v1/media/download?access_token=<JWT>` (207 requests). TLS protects the token on the wire, but URLs are written to CDN, ALB and nginx access logs, analytics, browser history and crash reports. They also leak through `Referer`, so anyone with log access can replay a valid token. This export contains 207 of them.
**App:** send the token in `Authorization: Bearer`, or use a short-lived (≤ 60 s), single-use, path-bound signed URL with no user identity in it; keep tokens out of log formats.
**Edge:** a Transform Rule (URL rewrite) cannot move a query parameter to a header on Pro. So until app v6: exclude/redact the query string in Cloudflare Logpush and origin access logs, and set `Referrer-Policy: no-referrer` on media responses.
