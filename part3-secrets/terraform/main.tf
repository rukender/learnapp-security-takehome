# Part 3, task 3 – secrets for orders-api (template for the other ~25 services).
# Files: main.tf (key + secret), irsa.tf (pod role), github-oidc.tf (CI role),
# rotation.tf (multi-user rotation). Design: ../DESIGN.md. Validate-only.

locals {
  service            = "orders-api"
  namespace          = "orders"
  service_account    = "orders-api"
  secret_name        = "prod/orders-api/db"
  secret_arn_pattern = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:prod/orders-api/*"
  sm_via_service     = "secretsmanager.${var.region}.amazonaws.com"

  tags = {
    service    = "orders-api"
    owner      = "team-orders"
    env        = "prod"
    managed_by = "terraform"
  }
}

# --- KMS key: one per service, so a key policy is also a per-service access list ---
data "aws_iam_policy_document" "orders_secrets_key" {
  # Administration only. Neither the account root nor the platform admins get
  # Decrypt/GenerateDataKey here; root stays so the key can never become unmanageable.
  statement {
    sid = "KeyAdministrationNoDataAccess"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root", var.platform_admin_role_arn]
    }
    actions = [
      "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
      "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
      "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    ]
    resources = ["*"]
  }

  # The pods' role may decrypt, but only when Secrets Manager asks on its behalf and
  # only for secrets under prod/orders-api/ (encryption context is set by Secrets Manager).
  statement {
    sid = "OrdersApiDecryptViaSecretsManager"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.orders_api.arn]
    }
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.sm_via_service]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.secret_arn_pattern]
    }
  }

  # The rotation function and the break-glass role also write new versions.
  statement {
    sid = "RotationAndBreakGlassViaSecretsManager"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.rotation.arn, var.break_glass_role_arn]
    }
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.sm_via_service]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.secret_arn_pattern]
    }
  }
}

resource "aws_kms_key" "orders_secrets" {
  description             = "prod orders-api secrets (Secrets Manager)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.orders_secrets_key.json
  tags                    = local.tags
}

resource "aws_kms_alias" "orders_secrets" {
  name          = "alias/prod/orders-api/secrets"
  target_key_id = aws_kms_key.orders_secrets.key_id
}

# --- The secret. Value is NOT in Terraform (no secret in state); see ../ROTATION.md ---
# JSON shape required by the multi-user rotation function:
# {"engine":"postgres","host":"orders-db...","port":5432,"dbname":"orders",
#  "username":"orders_app","password":"...","masterarn":"<rds_master_secret_arn>"}
resource "aws_secretsmanager_secret" "orders_db" {
  name                    = local.secret_name
  description             = "orders-api Postgres app credentials (alternating users)"
  kms_key_id              = aws_kms_key.orders_secrets.arn
  recovery_window_in_days = 30
  tags                    = merge(local.tags, { rotation = "30d" })
}

# Second gate besides IAM: even an admin with secretsmanager:* cannot read the value.
data "aws_iam_policy_document" "orders_db_secret" {
  statement {
    sid    = "OnlyNamedRolesReadTheValue"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.orders_api.arn, aws_iam_role.rotation.arn, var.break_glass_role_arn]
    }
  }

  statement {
    sid    = "OnlyRotationAndBreakGlassWriteTheValue"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.rotation.arn, var.break_glass_role_arn]
    }
  }
}

resource "aws_secretsmanager_secret_policy" "orders_db" {
  secret_arn          = aws_secretsmanager_secret.orders_db.arn
  policy              = data.aws_iam_policy_document.orders_db_secret.json
  block_public_policy = true
}
