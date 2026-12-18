# Part 2 – Leaked AWS key (`svc-report-export`)

## Conclusions first

- **Personal data left the company.** An attacker used the leaked key 7 minutes after the push and downloaded the full user export (name, email, country, subscription status, ~48 MB gzip each) **four times**: the 6, 7, 8 and 9 Jul files.
- **The attacker made their own key and is still using it.** `CreateAccessKey` succeeded at 09:25:24 and created `AKIAI44QH8DHBEXAMPLE`. Since then it has pulled each new export about an hour after the nightly job writes it. **Rotating only the leaked key would not stop them.**
- Everything else they tried failed: admin policy, new IAM user, bucket policy, GPU instances (`p3.2xlarge` ×4 for crypto mining).
- EU and UK users are affected, so this is a **personal data breach under GDPR / UK GDPR**. The 72-hour clock runs from awareness, 9 Jul 06:00 UTC, so the deadline is **12 Jul 06:00 UTC**.

## Task 1 – Timeline (UTC)

How I told them apart: the job **always** calls from `192.0.2.200`, with UA `aws-sdk-go-v2 … app/report-exporter#2.3.1`, between 02:00 and 02:08, and only does `ListObjects` on `reports/` plus 2× `PutObject`. It never reads (`GetObject`) and never calls IAM, STS or EC2. All 18 job events from 4 to 9 Jul match this; every other event differs in IP, UA, API **and** time.

| Time | Who (IP, UA, key) | Action | Result |
|---|---|---|---|
| 04–07 Jul 02:00–02:07 | **Job** 192.0.2.200, Go SDK, `…7EXAMPLE` | ListObjects `reports/`, PutObject report + user export | OK (legitimate) |
| 07 Jul 09:12:03 | dev-intern | Pushes `report-exporter/config/local.env` with key + secret to a **public** repo | GitHub alert to unread mailbox |
| 09:19:44 | **Attacker A** 198.51.100.23, `aws-cli/2.15.30`, leaked key | `sts:GetCallerIdentity` | OK – key validated |
| 09:20:24–09:21:22 | A | `ListUsers`, `ListAttachedUserPolicies` denied; `GetUser`, `ListAccessKeys`, `ListBuckets` OK | Recon |
| 09:21:54–09:22:22 | A | `DescribeRegions`; `RunInstances p3.2xlarge ×4` in us-east-1 and eu-west-1 | **Denied** (mining attempt) |
| 09:23:34–09:24:44 | A | List `learnapp-user-exports/exports/`; **GetObject users-2026-07-06 and -07** (48.2 MB + 48.3 MB); list `reports/` | **OK – data stolen** |
| 09:25:24 | A | **CreateAccessKey → `AKIAI44QH8DHBEXAMPLE`** | **OK – persistence** |
| 09:25:56–09:26:25 | A | Attach `AdministratorAccess`, `CreateUser support-backup`, `PutBucketPolicy` on user exports | Denied |
| 09:35:02 | **Actor B** 203.0.113.99, Boto3, leaked key | `GetCallerIdentity` only | OK – a second party found the public key |
| 08 Jul 02:00–02:07 | Job | normal run | OK |
| 08 Jul 03:10:05–03:10:34 | **Attacker (new key)** 203.0.113.201, Boto3, `…BHBEXAMPLE` | GetCallerIdentity, list, **GetObject users-2026-07-08** (48.4 MB) | **OK – data stolen** |
| 09 Jul 02:00–02:07 | Job | normal run | OK |
| 09 Jul 03:12:41 | Attacker (new key) 203.0.113.201 | **GetObject users-2026-07-09** (48.5 MB) | **OK – data stolen** |
| 09 Jul 06:00 | We learn of the leak | | |

I treat 198.51.100.23 and 203.0.113.201 as one actor: the key created by the first is used from the second, and the timing is automated, just after each nightly export.

**What remains a risk (as of 09 Jul 06:00):**
1. Both keys are **active**. The baseline policy lets either key create, disable or **delete** the other, so the attacker can break the job or re-enable a key we disable.
2. The next export is written at ~02:07 on 10 Jul; the attacker's pattern says ~03:10 pickup.
3. Actor B (and anyone who cloned the repo or a fork) has the leaked key.
4. The export only shows **this user**. I have not yet seen the account-wide trail for the 3 attacker IPs, so other identities are unchecked.
5. The `SelfManageKeysCompanyBaseline` statement is a company baseline, so other users may also be able to mint their own keys.
6. The key is also on the intern's laptop and in git history.

## Task 2 – Containment and rotation (in order)

There are ~20 h before the next job run (10 Jul 02:00), which is enough to move the job off keys without missing a run.

1. **Preserve evidence** (before changing anything): export CloudTrail for the account for 4–9 Jul, S3 server access logs, the IAM user, policy and key metadata (`get-access-key-last-used` for both keys). Open an incident channel; bring in DPO/legal now because of the 72 h clock.
2. **Check before cutting:** run an Athena query over 90 days of CloudTrail. It must show that every call by `svc-report-export` from 192.0.2.200 is S3 only (no IAM, STS or `GetObject`). The 4–9 Jul data agrees (18/18).
3. **CUT ATTACKER ACCESS – without touching the job.** Attach an inline **explicit deny** to `svc-report-export`. It applies to **both** keys, and an explicit deny beats the allow:
   ```json
   {"Version":"2012-10-17","Statement":[
    {"Sid":"DenyOutsideJobNat","Effect":"Deny","Action":"*","Resource":"*",
     "Condition":{"NotIpAddress":{"aws:SourceIp":"192.0.2.200/32"}}},
    {"Sid":"DenyKeyAndPolicyChanges","Effect":"Deny","Action":["iam:*AccessKey*","iam:*Policy*","iam:CreateUser"],"Resource":"*"},
    {"Sid":"JobNeverReadsExports","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::learnapp-user-exports/*"}]}
   ```
   *Verify:* from any other IP, `aws s3 ls s3://learnapp-reports-prod` with the key → AccessDenied. (Not `sts get-caller-identity`: it succeeds even under an explicit deny, so it proves nothing.) Watch CloudTrail for `AccessDenied` from 192.0.2.200 (must be 0).
4. **Disable the attacker's key** `AKIAI44QH8DHBEXAMPLE` (`update-access-key --status Inactive`) from an admin role. *Check first:* last used only from 203.0.113.201, never from 192.0.2.200. Reversible, but there is no reason to reverse it.
5. **Build the replacement (no long-lived key):** an IAM **role** with an instance profile for the job VM (if the VM is not EC2: IAM Roles Anywhere with a certificate). Least privilege: `s3:ListBucket` on `learnapp-reports-prod` with prefix `reports/`, `s3:PutObject` on `reports/*` and `learnapp-user-exports/exports/*`. **No** `GetObject` on exports, no `ListAllMyBuckets`, no IAM. Remove the key from the VM config so the SDK uses the instance-profile chain.
6. **Prove it before the cut:** run the job by hand (~10:00 UTC) with the role, writing to a `test/` prefix. *Check:* CloudTrail shows `userIdentity.type = AssumedRole` for the new role, from 192.0.2.200, both objects written, no AccessDenied. Then switch the job's config for the 02:00 run.
7. **10 Jul 02:00 run:** watch it live. *Check:* reports and export written by the role; leaked key has **no** use after 02:00 (`get-access-key-last-used`). Tell Finance, CS and the two enterprise customers' CSMs it ran.
8. **Disable the leaked key** `AKIAIOSFODNN7EXAMPLE` (10 Jul, after step 7 passes). Rollback for 7 days: re-enable it (the IP deny from step 3 still protects it).
9. **DELETE CREDENTIALS** after 2 more clean nightly runs (12 Jul). *Check first:* evidence from step 1 is stored, neither key used since it was disabled. Then delete both access keys and the **IAM user** `svc-report-export`.
10. **Clean up:** make the repo private, remove the file and purge it from history, revoke forks/caches through GitHub support, wipe the intern's local copy. Route GitHub secret-scanning alerts to the security on-call and turn on push protection. Remove `SelfManageKeysCompanyBaseline` from every user (SCP: deny `iam:CreateAccessKey` except for the platform admin role).
11. **Hunt account-wide** for 198.51.100.23, 203.0.113.99, 203.0.113.201 and `AKIAI44QH8DHBEXAMPLE` in all regions and services. Hunt for `RunInstances` attempts by any principal.

## Task 3 – Detection

`detection.sql` (Athena/Trino over the CloudTrail table, scheduled every 5 minutes and sent to the pager). It alerts when a `svc-*` IAM user calls from an IP outside its baseline, uses a service outside its baseline, or changes credentials or permissions.

**Testing the detection** against the provided data (DuckDB 1.5, same SQL, a view named `cloudtrail_logs` over `cloudtrail.jsonl`):
```bash
python3 -c "import duckdb; c=duckdb.connect(); c.execute(\"create view cloudtrail_logs as select * from read_json_auto('cloudtrail.jsonl')\"); print(len(c.execute(open('detection.sql').read()).fetchall()))"
```
Result: **22 hits = all 22 attacker events, first at 09:19:44 (7 min after the push); 0 of the 18 job events.** It would have paged before any data left (09:24:06). A near-real-time EventBridge rule on `CreateAccessKey` by `svc-*` is the second rule I would add.

## Task 4 – Update to the manager

1. An AWS key for our nightly reporting job was pushed to a public GitHub repo on 7 Jul. Someone used it within 7 minutes; our alert went to an unread mailbox.
2. Impact: they downloaded 4 daily files with all users' name, email, country and subscription status (EU and UK users). Nothing else they tried worked.
3. Done: attacker access is blocked (both their key and the leaked one), and the job keeps running.
4. Pending: move the job to keyless access before tonight's run, delete the keys by 12 Jul, and search the rest of AWS for the same attacker.
5. Inform now: DPO/legal (GDPR notification deadline 12 Jul 06:00 UTC), the CS leads for the two enterprise customers, Finance (in case of a report delay), and the intern's manager (blameless review).
