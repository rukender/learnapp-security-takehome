-- Detection: service-account access key used outside its known pattern.
-- Engine: Amazon Athena (Trino) over the standard CloudTrail table (CREATE TABLE from
-- the CloudTrail console / "cloudtrail_logs"). Also runs unchanged in DuckDB over the
-- exported JSON (see INCIDENT.md, "Testing the detection").
-- Schedule: every 5 minutes over the last 15 minutes of events; route hits to the
-- on-call pager, not to a mailbox (the GitHub alert went to an unread mailbox).
--
-- Fires when a machine identity (IAM user named svc-*):
--   A. calls from any IP other than its expected egress IP(s), or
--   B. does anything outside its expected service (S3), or
--   C. manages credentials or permissions (any IP, even the expected one).
-- In this incident it fires on the attacker's FIRST call: 2026-07-07T09:19:44Z
-- (GetCallerIdentity from 198.51.100.23), 7 minutes after the push, and on every
-- later call from 198.51.100.23, 203.0.113.99 and 203.0.113.201. It does not fire on
-- any of the 18 nightly job events from 192.0.2.200.

WITH expected (user_name, egress_ip, service) AS (
  VALUES ('svc-report-export', '192.0.2.200', 's3.amazonaws.com')
)
SELECT
  ct.eventtime,
  ct.useridentity.username    AS user_name,
  ct.useridentity.accesskeyid AS access_key_id,
  ct.sourceipaddress,
  ct.useragent,
  ct.eventsource,
  ct.eventname,
  ct.errorcode,
  CASE
    WHEN ct.eventname IN ('CreateAccessKey', 'UpdateAccessKey', 'DeleteAccessKey', 'CreateUser',
                          'CreateLoginProfile', 'AttachUserPolicy', 'PutUserPolicy',
                          'PutBucketPolicy', 'PutBucketAcl')            THEN 'C: credential or permission change'
    WHEN e.user_name IS NULL                                            THEN 'svc-* user with no baseline'
    WHEN ct.sourceipaddress <> e.egress_ip                              THEN 'A: unexpected source IP'
    ELSE 'B: unexpected service'
  END AS reason
FROM cloudtrail_logs AS ct
LEFT JOIN expected AS e
  ON ct.useridentity.username = e.user_name
WHERE ct.useridentity.type = 'IAMUser'
  AND ct.useridentity.username LIKE 'svc-%'
  AND (
        ct.eventname IN ('CreateAccessKey', 'UpdateAccessKey', 'DeleteAccessKey', 'CreateUser',
                         'CreateLoginProfile', 'AttachUserPolicy', 'PutUserPolicy',
                         'PutBucketPolicy', 'PutBucketAcl')
     OR e.user_name IS NULL
     OR ct.sourceipaddress <> e.egress_ip
     OR ct.eventsource <> e.service
  )
ORDER BY ct.eventtime;
