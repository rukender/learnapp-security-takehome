# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules, max 2 rate limiting rules (IP counting only).
# After this change: 10 custom rules (was 18), 2 rate limiting rules (was 1).
# Every removed or merged rule is explained in FINDINGS.md, section "Rule changes".

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

variable "office_cidrs" {
  type        = list(string)
  description = "Marketing office egress range (CONTEXT.md)"
  default     = ["192.0.2.0/28"]
}

locals {
  office_set = join(" ", var.office_cidrs)

  # ASNs whose every request in the 7-day sample was an attack (FINDINGS.md P1-P5):
  # 64500 WordPress brute force, 64501 credential stuffing, 64502 SQLi/JNDI actor,
  # 64503 voucher enumeration, 64504 webshell operator. Review on 2026-10-01.
  abusive_asns = "64500 64501 64502 64503 64504"
}

# Origin certificate must be validated: Full -> Full (strict). See ROLLOUT.md step 1.
resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id
  settings {
    ssl              = "strict"
    always_use_https = "on"
    min_tls_version  = "1.2"
  }
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # 1 (was #2) The mobile apps cannot solve challenges, so Super Bot Fight Mode stays
  # off for the API. The managed ruleset is NO LONGER skipped: it is what blocks the
  # SQLi seen on /api/v1/search (FINDINGS.md P2).
  rules {
    description = "Skip SBFM for API (mobile apps cannot solve challenges)"
    expression  = "(http.host eq \"api.learnapp.example\" and starts_with(http.request.uri.path, \"/api/\"))"
    action      = "skip"
    action_parameters {
      phases = ["http_request_sbfm"]
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 2 (was #5) Unchanged. Legal/compliance requirement; owner: legal.
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 3 (replaces #10, #11, #12, #17) Sources seen attacking us this week.
  rules {
    description = "Block abusive ASNs (P1-P5, review 2026-10-01)"
    expression  = "(ip.src.asnum in {${local.abusive_asns}})"
    action      = "block"
    enabled     = true
  }

  # 4 (new + was #3) Webshell in uploads (P1) and xmlrpc multicall brute force (P4).
  rules {
    description = "WordPress: block PHP under uploads and xmlrpc"
    expression  = "(starts_with(lower(http.request.uri.path), \"/blog/wp-content/uploads/\") and (lower(http.request.uri.path) contains \".php\" or lower(http.request.uri.path) contains \".phtml\" or lower(http.request.uri.path) contains \".phar\")) or (lower(http.request.uri.path) contains \"/xmlrpc.php\")"
    action      = "block"
    enabled     = true
  }

  # 5 (merges #7, #8, #18) Scanner probes for dotfiles, config backups and stray PHP.
  rules {
    description = "Block probe paths: dotfiles, wp-config, PHP outside blog"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (lower(http.request.uri.path) contains \"wp-config\") or (lower(http.request.uri.path) contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action      = "block"
    enabled     = true
  }

  # 6 (was #15) Unchanged.
  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  # 7 (was #14) Unchanged.
  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  # 8 (was #4 + #16) FIX: plain "okhttp/" is the Android media downloader (CONTEXT.md),
  # 85 legitimate downloads were blocked in 7 days. Allow it on that one path only.
  # Added python-httpx / python-requests (voucher enumeration, P3). Cheap, spoofable:
  # the real controls for P3 are the rate limit below and the application fix.
  rules {
    description = "Block scripted and empty user agents (okhttp allowed for media download)"
    expression  = "(starts_with(http.user_agent, \"okhttp/\") and http.request.uri.path ne \"/api/v1/media/download\") or (http.user_agent contains \"curl/\") or (http.user_agent contains \"Go-http-client\") or (starts_with(lower(http.user_agent), \"python-\")) or (http.user_agent eq \"\")"
    action      = "block"
    enabled     = true
  }

  # 9 (was #9) Verified bots skip only the rules below (challenges). They no longer
  # skip the blocks above, which they never need.
  rules {
    description = "Allow verified bots past challenges"
    expression  = "(cf.client.bot)"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 10 (was #13) FIX: matched GET only, so 260 password POSTs went through (P4).
  # Now any method. admin-ajax.php is excluded because public blog pages call it.
  # Cloudflare Access (network/cloudflare-zero-trust.tf) is the primary control.
  rules {
    description = "Challenge WordPress login and admin outside office"
    expression  = "(starts_with(lower(http.request.uri.path), \"/blog/wp-login.php\") or (starts_with(lower(http.request.uri.path), \"/blog/wp-admin\") and lower(http.request.uri.path) ne \"/blog/wp-admin/admin-ajax.php\")) and not ip.src in {${local.office_set}}"
    action      = "managed_challenge"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  # Login. Was 30/60s: blocked a school NAT (203.0.113.150, 44 logins in 55 s at
  # 07:00 UTC, 30 successes, real app UAs). The credential stuffing (P1) ran at
  # 15 requests per IP per hour, so no per-IP limit catches it; this rule only caps
  # single-IP brute force. 100/60s is ~2x the largest school burst in the sample.
  rules {
    description = "Login rate limit"
    expression  = "(http.host eq \"api.learnapp.example\" and starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 100
      mitigation_timeout  = 600
    }
    enabled = true
  }

  # Voucher check had no rate limit (task 3, FINDINGS.md P3). A real user checks a
  # code 1-3 times; a class redeeming a school code behind one NAT stays under 20/min.
  rules {
    description = "Voucher check rate limit"
    expression  = "(http.host eq \"api.learnapp.example\" and http.request.uri.path eq \"/api/v2/vouchers/check\")"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 20
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
