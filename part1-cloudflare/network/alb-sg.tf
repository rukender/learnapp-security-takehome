# Security groups for the origins (fictional). AWS provider ~> 5.0. Validate-only.
# Target design: NETWORK.md. Two phases, one switch (ROLLOUT.md):
#   phase A (tunnel_cutover_complete = false): origins accept 443 only from Cloudflare
#            edge ranges. Closes "anyone -> ALB / EC2" and SSH from the internet now.
#   phase B (tunnel_cutover_complete = true): every hostname is served through
#            Cloudflare Tunnel (cloudflare-zero-trust.tf); origins accept no inbound
#            traffic from the internet at all. Set back to false to roll back.
# Names and descriptions are unchanged on purpose: both force replacement of the SG.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "eks_node_security_group_id" {
  type        = string
  description = "SG of the EKS worker nodes that run ingress-nginx (ALB targets)"
  default     = "sg-0eks0node0000000a"
}

variable "tunnel_cutover_complete" {
  type        = bool
  description = "true once all hostnames are served through Cloudflare Tunnel (phase B)"
  default     = false
}

# Cloudflare's published edge ranges (https://www.cloudflare.com/ips/), read at plan time
# so the list never goes stale in code.
data "cloudflare_ip_ranges" "cloudflare" {}

locals {
  edge_ingress = var.tunnel_cutover_complete ? [] : ["cloudflare-edge"]
}

resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "Public ALB for k8s ingress"
  vpc_id      = var.vpc_id

  # Was 443 from 0.0.0.0/0: anyone could reach the API and admin-tool without the WAF.
  # Removed entirely in phase B; the ALB is then deleted (NETWORK.md, step B3).
  dynamic "ingress" {
    for_each = local.edge_ingress
    content {
      description      = "HTTPS from Cloudflare edge only"
      from_port        = 443
      to_port          = 443
      protocol         = "tcp"
      cidr_blocks      = data.cloudflare_ip_ranges.cloudflare.ipv4_cidr_blocks
      ipv6_cidr_blocks = data.cloudflare_ip_ranges.cloudflare.ipv6_cidr_blocks
    }
  }

  # Was all traffic to anywhere. An ALB only needs to reach its targets.
  egress {
    description     = "To ingress-nginx targets on EKS nodes"
    from_port       = 0
    to_port         = 65535
    protocol        = "tcp"
    security_groups = [var.eks_node_security_group_id]
  }
}

resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress marketing blog"
  vpc_id      = var.vpc_id

  # Was 80 and 443 from 0.0.0.0/0. Port 80 is dropped: Cloudflare connects on 443
  # (SSL mode Full (strict), Origin CA certificate on the VM).
  dynamic "ingress" {
    for_each = local.edge_ingress
    content {
      description      = "HTTPS from Cloudflare edge only"
      from_port        = 443
      to_port          = 443
      protocol         = "tcp"
      cidr_blocks      = data.cloudflare_ip_ranges.cloudflare.ipv4_cidr_blocks
      ipv6_cidr_blocks = data.cloudflare_ip_ranges.cloudflare.ipv6_cidr_blocks
    }
  }

  # SSH from 0.0.0.0/0 is removed in both phases. The agency uses browser SSH through
  # Cloudflare Access + Tunnel (blog-ssh.learnapp.example), identity-checked and logged.

  # Was all traffic to anywhere; the webshell operator uploaded binaries (FINDINGS P0).
  # Amazon DNS, NTP and IMDS are not filtered by security groups.
  egress {
    description = "HTTPS: cloudflared control plane, WordPress and OS updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared tunnel to Cloudflare edge (TCP)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared tunnel to Cloudflare edge (QUIC)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
