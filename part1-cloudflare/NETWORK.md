# Part 1, task 5 – Network path through the WAF

## Ways to reach the origins without Cloudflare (today)

| # | Path | Why it matters |
|---|---|---|
| B1 | `https://<ALB AWS hostname>` – SG `alb-public` allows 443 from `0.0.0.0/0` (`alb-sg.tf` L22-28 original) | Whole API with no WAF, no rate limit. QA builds already do this, so it is a known, working route. |
| B2 | Same ALB with `Host: admin.learnapp.example` | admin-tool (local accounts, **no MFA**) is open to the whole internet, not just to Cloudflare. |
| B3 | ALB IPs are findable: the ALB serves the `*.learnapp.example` ACM cert to any client, so certificate scanners (Censys, Shodan) map IP → domain | Hiding behind Cloudflare DNS does not hide the origin. |
| B4 | Blog EC2 public IP `198.51.100.40`, 80/443 from `0.0.0.0/0` (`alb-sg.tf` L43-57) | The webshell (FINDINGS P0) is reachable directly; any WAF rule for the blog can be skipped. |
| B5 | SSH 22 from `0.0.0.0/0` on the blog VM (L59-65) | Internet-wide SSH brute force on a host that is already compromised. |
| B6 | If we only allowlist Cloudflare IPs: **any Cloudflare account** can add a hostname pointing at our origin IP and send traffic through *their* zone, with *their* (no) WAF | Why an IP allowlist alone is not enough (see "choice"). |

## Other things I would not accept

- SSL mode **Full** (not strict): Cloudflare accepts any origin certificate, so a man-in-the-middle on the origin leg is invisible. → Full (strict) in `zone.tf`.
- Staff admin tool on the **same public ALB** as the customer API, with **local accounts and no MFA** for ~12 people who work from home.
- QA builds of the mobile app talk to **production** without Cloudflare. Production protection must not depend on QA behaviour.
- The blog VM has an **AWS access key in its environment** (seen through the webshell) and sits in the **same VPC** as EKS (`vpc_id` is shared). A compromised marketing site must not be one hop from production data.
- Unrestricted egress on both SGs (the webshell pulled binaries).
- WordPress plugins updated "now and then", and no owner for the xmlrpc "ticket pending".

## Target design

```mermaid
flowchart LR
  subgraph Internet
    C[Customers: apps + web]
    S[Support staff, home/office]
    M[Marketing + agency]
  end
  subgraph CF[Cloudflare - trust boundary 1]
    WAF[WAF custom + managed rules, rate limits, Full strict]
    ACC[Access: Google Workspace SSO + 2SV, OTP for agency]
  end
  subgraph AWS_prod[AWS prod VPC - no inbound from internet]
    CFD1[cloudflared x3 in EKS]
    NGX[ingress-nginx]
    API[api pods]
    ADM[admin-tool]
  end
  subgraph AWS_blog[Separate VPC / account - no inbound]
    CFD2[cloudflared on blog VM]
    WP[WordPress, rebuilt]
  end
  C -->|api.learnapp.example| WAF --> CFD1
  S -->|admin.learnapp.example| ACC --> WAF
  M -->|www.../blog/wp-admin, wp-login| ACC
  C -->|www.../blog/*| WAF --> CFD2
  M -->|blog-ssh.learnapp.example browser SSH| ACC --> CFD2
  CFD1 -->|outbound-only tunnel| NGX --> API
  NGX --> ADM
  CFD2 -->|outbound-only tunnel| WP
```

- **Public path:** client → Cloudflare WAF → Tunnel → cloudflared (3 replicas, PodDisruptionBudget) → ingress-nginx → api. No public ALB, no inbound SG rule.
- **Staff/admin path:** Access (Google login, Workspace 2SV enforced, group `support-team@`) → WAF → Tunnel. cloudflared also **checks the Access token itself** (`origin_request.access.required`), so a request that somehow reaches the tunnel without Access is refused. The local accounts stay as a second factor until admin-tool trusts the Access identity.
- **Blog path:** public pages → WAF → its **own** tunnel to a rebuilt VM in a separate VPC. `wp-admin`/`wp-login` behind Access (works from home, no IP list); agency SSH through Access with one-time PIN to named emails, 2 h sessions, logged.
- QA builds get `qa-api.learnapp.example` through Cloudflare (staging origin, Access service token), not the production ALB.

Code: `network/alb-sg.tf` (SGs, both phases), `network/cloudflare-zero-trust.tf` (tunnels, DNS flip, Access apps/policies, IdPs), `zone.tf` (WAF, Full strict).

## Choice: Cloudflare Tunnel (with an IP-allowlist phase on the way)

**Chosen: Cloudflare Tunnel.** The origin opens no inbound port. Only our account's tunnel credentials can serve our hostnames, which closes B1–B6 together. No IP list to maintain, the origin address is no longer discoverable, and the same mechanism gives Access for admin and SSH on the free tier. Costs: cloudflared becomes a component in the request path that we must run well (3 replicas, PDB, alerts on tunnel health, capacity tests before cutover). The tunnel token is a new secret to store and rotate (Part 3 pattern). We depend more on Cloudflare (accepted: it is already in the path).

**Rejected as the end state: SG allowlist of Cloudflare IP ranges + Authenticated Origin Pulls.** Simpler, and no new runtime component. But the allowlist alone only proves "came from *some* Cloudflare customer" (B6). AOP fixes that only with a per-hostname client certificate, and that needs mTLS on the ALB (trust store) and on the EC2, plus certificate rotation. The origins also stay internet-addressable. **I still use the allowlist as phase A** (`tunnel_cutover_complete = false`), because it can be applied today in minutes and closes B1, B2, B4 and B5 while the tunnel is being built.
