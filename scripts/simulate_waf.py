#!/usr/bin/env python3
"""Replay part1 http-requests.jsonl against the NEW custom rules in part1-cloudflare/zone.tf.

Python mirror of the Terraform expressions (custom rules 2-10; rule 1 only skips SBFM).
Rate limits are not simulated here: the log is sampled, so per-minute counts are a
lower bound (FINDINGS.md explains thresholds). Usage:
  python3 -I scripts/simulate_waf.py path/to/http-requests.jsonl
"""
import collections
import json
import sys

OFFICE = "192.0.2."  # 192.0.2.0/28 -> .0-.15
ABUSIVE_ASNS = {64500, 64501, 64502, 64503, 64504}


def in_office(ip):
    return ip.startswith(OFFICE) and int(ip.split(".")[3]) < 16


def new_rules(r):
    p, lp, ua = r["path"], r["path"].lower(), r["userAgent"]
    if r["clientCountry"] in {"KP", "IR", "SY", "CU"}:
        return "block", "2 sanctioned countries"
    if r["clientASN"] in ABUSIVE_ASNS:
        return "block", "3 abusive ASNs"
    if (lp.startswith("/blog/wp-content/uploads/") and any(x in lp for x in (".php", ".phtml", ".phar"))) or "/xmlrpc.php" in lp:
        return "block", "4 WordPress uploads PHP / xmlrpc"
    if "/.env" in p or "/.git" in p or "wp-config" in lp or (".php" in lp and not p.startswith("/blog/")):
        return "block", "5 probe paths"
    if p.startswith("/api/v0/"):
        return "block", "6 legacy v0"
    if r["method"] in {"PROPFIND", "MKCOL", "COPY", "MOVE"}:
        return "block", "7 WebDAV"
    if (ua.startswith("okhttp/") and p != "/api/v1/media/download") or "curl/" in ua or "Go-http-client" in ua \
            or ua.lower().startswith("python-") or ua == "":
        return "block", "8 scripted UA"
    if (lp.startswith("/blog/wp-login.php") or (lp.startswith("/blog/wp-admin") and lp != "/blog/wp-admin/admin-ajax.php")) \
            and not in_office(r["clientIP"]):
        return "managed_challenge", "10 WP login/admin"
    return "allow", ""


def label(r):
    """Ground truth from FINDINGS.md: which pattern a request belongs to."""
    if r["clientASN"] == 64501: return "P1 credential stuffing"
    if r["clientASN"] == 64504: return "P0 webshell"
    if r["clientASN"] == 64502: return "P2 SQLi/JNDI actor"
    if r["clientASN"] == 64503: return "P3 voucher enumeration"
    if r["clientASN"] == 64500: return "P4 WordPress brute force"
    if "zgrab" in r["userAgent"]: return "P6 scanners"
    return "legitimate"


def main(path):
    rows = [json.loads(line) for line in open(path)]
    old = collections.Counter()
    new = collections.Counter()
    for r in rows:
        lab = label(r)
        old[(lab, r["securityAction"] if r["securityAction"] in ("block", "managed_challenge", "rate_limit") else "allow")] += 1
        new[(lab, new_rules(r)[0])] += 1
    print(f"{'pattern':28} {'OLD stopped/total':>18} {'NEW stopped/total':>18}")
    for lab in sorted({k[0] for k in new}):
        tot = sum(v for k, v in new.items() if k[0] == lab)
        o = sum(v for k, v in old.items() if k[0] == lab and k[1] != "allow")
        n = sum(v for k, v in new.items() if k[0] == lab and k[1] != "allow")
        print(f"{lab:28} {o:>8}/{tot:<9} {n:>8}/{tot:<9}")
    fp = [r for r in rows if label(r) == "legitimate" and new_rules(r)[0] != "allow"]
    print(f"\nlegitimate requests stopped by NEW rules: {len(fp)}")
    for r in fp[:10]:
        print("  ", r["ts"], r["clientIP"], r["path"], r["userAgent"], new_rules(r))
    sys.exit(1 if fp else 0)


if __name__ == "__main__":
    main(sys.argv[1])
