# Cloudflare Tunnel + Access (Zero Trust free tier, <= 50 users). Validate-only.
# Target design and trade-offs: NETWORK.md. Cutover order and rollback: ROLLOUT.md.

variable "cloudflare_account_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "zone_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "access_team_name" {
  type        = string
  description = "Zero Trust team name (<team>.cloudflareaccess.com)"
  default     = "learnapp"
}

variable "google_oauth_client_id" {
  type        = string
  description = "OAuth client for the Google Workspace IdP"
  default     = "placeholder.apps.googleusercontent.com"
}

variable "google_oauth_client_secret" {
  type        = string
  description = "Injected from the secrets manager at plan time; never committed"
  sensitive   = true
}

variable "agency_emails" {
  type        = list(string)
  description = "Named people at the marketing agency allowed to SSH to the blog VM"
  default     = ["dev1@agency.example"]
}

# Hostnames switched to the tunnel. Add one at a time; remove one to roll it back.
variable "tunnel_hostnames_live" {
  type    = set(string)
  default = []
}

# Today's DNS targets, used while a hostname is not yet on the tunnel.
variable "legacy_origins" {
  type = map(object({ type = string, content = string }))
  default = {
    "api"   = { type = "CNAME", content = "k8s-public-ingress-0123456789.eu-central-1.elb.amazonaws.com" }
    "admin" = { type = "CNAME", content = "k8s-public-ingress-0123456789.eu-central-1.elb.amazonaws.com" }
    "www"   = { type = "A", content = "198.51.100.40" }
  }
}

# --- Identity --------------------------------------------------------------------
resource "cloudflare_zero_trust_access_identity_provider" "google" {
  account_id = var.cloudflare_account_id
  name       = "Google Workspace"
  type       = "google-apps"
  config {
    client_id     = var.google_oauth_client_id
    client_secret = var.google_oauth_client_secret
    apps_domain   = "learnapp.example"
  }
}

# For the external agency only (no Google account).
resource "cloudflare_zero_trust_access_identity_provider" "otp" {
  account_id = var.cloudflare_account_id
  name       = "One-time PIN"
  type       = "onetimepin"
}

# --- Tunnels (outbound-only connectors; origins need no inbound port) -------------
resource "random_id" "eks_tunnel_secret" {
  byte_length = 32
}

resource "random_id" "blog_tunnel_secret" {
  byte_length = 32
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "eks" {
  account_id = var.cloudflare_account_id
  name       = "eks-prod-ingress"
  secret     = random_id.eks_tunnel_secret.b64_std
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "blog" {
  account_id = var.cloudflare_account_id
  name       = "wp-blog"
  secret     = random_id.blog_tunnel_secret.b64_std
  config_src = "cloudflare"
}

# cloudflared runs as a 3-replica Deployment in EKS and sends traffic straight to
# ingress-nginx; the public ALB is no longer in the path.
resource "cloudflare_zero_trust_tunnel_cloudflared_config" "eks" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.eks.id

  config {
    ingress_rule {
      hostname = "api.learnapp.example"
      service  = "http://ingress-nginx-controller.ingress-nginx.svc.cluster.local:80"
    }
    # cloudflared itself rejects any request without a valid Access token for this app.
    ingress_rule {
      hostname = "admin.learnapp.example"
      service  = "http://ingress-nginx-controller.ingress-nginx.svc.cluster.local:80"
      origin_request {
        access {
          required  = true
          team_name = var.access_team_name
          aud_tag   = [cloudflare_zero_trust_access_application.admin.aud]
        }
      }
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

# cloudflared runs on the (rebuilt) blog VM.
resource "cloudflare_zero_trust_tunnel_cloudflared_config" "blog" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.blog.id

  config {
    ingress_rule {
      hostname = "www.learnapp.example"
      service  = "http://localhost:80"
    }
    ingress_rule {
      hostname = "blog-ssh.learnapp.example"
      service  = "ssh://localhost:22"
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

# --- DNS: one record per hostname, flipped in place between legacy and tunnel ------
locals {
  tunnel_cname = {
    "api"   = "${cloudflare_zero_trust_tunnel_cloudflared.eks.id}.cfargotunnel.com"
    "admin" = "${cloudflare_zero_trust_tunnel_cloudflared.eks.id}.cfargotunnel.com"
    "www"   = "${cloudflare_zero_trust_tunnel_cloudflared.blog.id}.cfargotunnel.com"
  }
}

resource "cloudflare_record" "origin" {
  for_each = var.legacy_origins

  zone_id = var.zone_id
  name    = each.key
  type    = contains(var.tunnel_hostnames_live, each.key) ? "CNAME" : each.value.type
  content = contains(var.tunnel_hostnames_live, each.key) ? local.tunnel_cname[each.key] : each.value.content
  proxied = true
  comment = "Managed by Terraform (part1-cloudflare/network)"
}

resource "cloudflare_record" "blog_ssh" {
  zone_id = var.zone_id
  name    = "blog-ssh"
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.blog.id}.cfargotunnel.com"
  proxied = true
  comment = "Browser SSH for the agency, behind Access"
}

# --- Access applications -----------------------------------------------------------
# Staff path: admin-tool. Google Workspace login (2-Step Verification enforced in
# Workspace for the support OU) replaces direct access to local accounts without MFA.
resource "cloudflare_zero_trust_access_application" "admin" {
  account_id                = var.cloudflare_account_id
  name                      = "admin-tool"
  domain                    = "admin.learnapp.example"
  type                      = "self_hosted"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "admin_support" {
  account_id     = var.cloudflare_account_id
  application_id = cloudflare_zero_trust_access_application.admin.id
  name           = "Support team"
  precedence     = 1
  decision       = "allow"

  include {
    gsuite {
      email                = ["support-team@learnapp.example"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
    }
  }
}

# Blog admin path: works from the office and from home, no IP allowlist needed.
resource "cloudflare_zero_trust_access_application" "blog_admin" {
  account_id                = var.cloudflare_account_id
  name                      = "WordPress admin"
  domain                    = "www.learnapp.example/blog/wp-admin"
  type                      = "self_hosted"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "blog_admin_marketing" {
  account_id     = var.cloudflare_account_id
  application_id = cloudflare_zero_trust_access_application.blog_admin.id
  name           = "Marketing team"
  precedence     = 1
  decision       = "allow"

  include {
    gsuite {
      email                = ["marketing@learnapp.example"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
    }
  }
}

resource "cloudflare_zero_trust_access_application" "blog_login" {
  account_id                = var.cloudflare_account_id
  name                      = "WordPress login"
  domain                    = "www.learnapp.example/blog/wp-login.php"
  type                      = "self_hosted"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "blog_login_marketing" {
  account_id     = var.cloudflare_account_id
  application_id = cloudflare_zero_trust_access_application.blog_login.id
  name           = "Marketing team"
  precedence     = 1
  decision       = "allow"

  include {
    gsuite {
      email                = ["marketing@learnapp.example"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
    }
  }
}

# Public blog pages call admin-ajax.php; the more specific path wins in Access.
resource "cloudflare_zero_trust_access_application" "blog_ajax" {
  account_id = var.cloudflare_account_id
  name       = "WordPress admin-ajax (public)"
  domain     = "www.learnapp.example/blog/wp-admin/admin-ajax.php"
  type       = "self_hosted"
}

resource "cloudflare_zero_trust_access_policy" "blog_ajax_bypass" {
  account_id     = var.cloudflare_account_id
  application_id = cloudflare_zero_trust_access_application.blog_ajax.id
  name           = "Public"
  precedence     = 1
  decision       = "bypass"

  include {
    everyone = true
  }
}

# Agency SSH: named people, one-time PIN to their email, browser-rendered SSH, 2h sessions.
resource "cloudflare_zero_trust_access_application" "blog_ssh" {
  account_id       = var.cloudflare_account_id
  name             = "wp-blog SSH (agency)"
  domain           = "blog-ssh.learnapp.example"
  type             = "ssh"
  session_duration = "2h"
  allowed_idps = [
    cloudflare_zero_trust_access_identity_provider.otp.id,
    cloudflare_zero_trust_access_identity_provider.google.id,
  ]
}

resource "cloudflare_zero_trust_access_policy" "blog_ssh_agency" {
  account_id     = var.cloudflare_account_id
  application_id = cloudflare_zero_trust_access_application.blog_ssh.id
  name           = "Agency and platform team"
  precedence     = 1
  decision       = "allow"

  include {
    email = var.agency_emails
  }
  include {
    gsuite {
      email                = ["platform@learnapp.example"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
    }
  }
}
