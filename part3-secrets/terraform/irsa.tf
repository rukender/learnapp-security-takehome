# --- Role for the orders-api pods (IRSA) ---------------------------------------------
# Only the ServiceAccount orders/orders-api in this cluster can assume it. External
# Secrets reads the secret with THIS identity (namespaced SecretStore, ../k8s/), so a
# compromise of another namespace or of the ESO controller does not expose it.
data "aws_iam_policy_document" "orders_api_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:sub"
      values   = ["system:serviceaccount:${local.namespace}:${local.service_account}"]
    }
  }
}

resource "aws_iam_role" "orders_api" {
  name                 = "prod-orders-api"
  assume_role_policy   = data.aws_iam_policy_document.orders_api_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

data "aws_iam_policy_document" "orders_api_read" {
  statement {
    sid       = "ReadOwnSecretOnly"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.orders_db.arn]
  }

  statement {
    sid       = "DecryptOnlyThroughSecretsManager"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.orders_secrets.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.sm_via_service]
    }
  }
}

resource "aws_iam_role_policy" "orders_api_read" {
  name   = "read-own-secret"
  role   = aws_iam_role.orders_api.id
  policy = data.aws_iam_policy_document.orders_api_read.json
}
