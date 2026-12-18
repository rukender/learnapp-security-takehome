# --- GitHub Actions deploy without a long-lived key ------------------------------------
# One OIDC provider per account. If it already exists, `terraform import` it.
# AWS validates GitHub's token against its own trusted CA list, so the thumbprints are
# not what secures this; they are kept because the API still accepts/expects them.
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"]
}

# Only a job that runs in the GitHub *environment* "production" of this repository can
# assume the role. The environment allows the main branch only and needs a reviewer, so
# pull requests, other branches and forks get no AWS credentials at all.
data "aws_iam_policy_document" "gha_deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "gha_deploy" {
  name                 = "gha-deploy-orders-api"
  assume_role_policy   = data.aws_iam_policy_document.gha_deploy_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

# Push images to one repository. No Secrets Manager, no EKS, no delete, no policy changes:
# Argo CD deploys from git, so CI never talks to the cluster.
data "aws_iam_policy_document" "gha_deploy" {
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # this API has no resource-level permissions
  }

  statement {
    sid     = "PushOrdersApiImage"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage", "ecr:DescribeImages",
    ]
    resources = [aws_ecr_repository.orders_api.arn]
  }
}

resource "aws_iam_role_policy" "gha_deploy" {
  name   = "push-orders-api-image"
  role   = aws_iam_role.gha_deploy.id
  policy = data.aws_iam_policy_document.gha_deploy.json
}

# Existing repository (import it). Immutable tags: a pushed 2.41.0 can never be replaced.
resource "aws_ecr_repository" "orders_api" {
  name                 = "orders-api"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
  tags = local.tags
}
