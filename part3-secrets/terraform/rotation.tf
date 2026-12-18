# --- Rotation: AWS multi-user (alternating users) PostgreSQL function -------------------
# Each run creates/updates the *other* user (orders_app <-> orders_app_clone) and makes it
# AWSCURRENT. The previous user keeps working until the NEXT rotation (30 days), which is
# what lets pods that read the password once at start keep running. ../ROTATION.md.

data "aws_iam_policy_document" "rotation_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "rotation" {
  name               = "prod-orders-db-rotation"
  assume_role_policy = data.aws_iam_policy_document.rotation_trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "rotation" {
  statement {
    sid     = "RotateOrdersDbSecret"
    actions = [
      "secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage",
    ]
    resources = [aws_secretsmanager_secret.orders_db.arn]
  }

  # Master credentials are only used to CREATE/ALTER the two app users.
  statement {
    sid       = "ReadRdsMasterSecret"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [var.rds_master_secret_arn]
  }

  statement {
    sid       = "GeneratePassword"
    actions   = ["secretsmanager:GetRandomPassword"]
    resources = ["*"] # no resource-level permissions for this API
  }

  statement {
    sid       = "UseKeyOnlyThroughSecretsManager"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.orders_secrets.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.sm_via_service]
    }
  }
}

resource "aws_iam_role_policy" "rotation" {
  name   = "rotate-orders-db"
  role   = aws_iam_role.rotation.id
  policy = data.aws_iam_policy_document.rotation.json
}

# ENI management in the VPC + CloudWatch Logs.
resource "aws_iam_role_policy_attachment" "rotation_vpc" {
  role       = aws_iam_role.rotation.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_security_group" "rotation" {
  name        = "prod-orders-db-rotation"
  description = "orders-db rotation Lambda"
  vpc_id      = var.vpc_id
  tags        = local.tags
}

resource "aws_vpc_security_group_egress_rule" "rotation_to_db" {
  security_group_id            = aws_security_group.rotation.id
  description                  = "Postgres on orders-db"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = var.db_security_group_id
}

resource "aws_vpc_security_group_egress_rule" "rotation_to_secretsmanager" {
  security_group_id = aws_security_group.rotation.id
  description       = "Secrets Manager API (VPC endpoint or NAT)"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "db_from_rotation" {
  security_group_id            = var.db_security_group_id
  description                  = "orders-db rotation Lambda"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.rotation.id
}

resource "aws_lambda_function" "rotation" {
  function_name = "prod-orders-db-rotation"
  description   = "SecretsManagerRDSPostgreSQLRotationMultiUser for prod/orders-api/db"
  role          = aws_iam_role.rotation.arn
  runtime       = "python3.12"
  handler       = "lambda_function.lambda_handler"
  s3_bucket     = var.rotation_lambda_s3_bucket
  s3_key        = var.rotation_lambda_s3_key
  timeout       = 60

  vpc_config {
    subnet_ids         = var.db_subnet_ids
    security_group_ids = [aws_security_group.rotation.id]
  }

  environment {
    variables = {
      SECRETS_MANAGER_ENDPOINT = "https://secretsmanager.${var.region}.amazonaws.com"
      EXCLUDE_CHARACTERS       = "/@\"'\\"
    }
  }

  tags = local.tags
}

# Only Secrets Manager, and only for this secret, may invoke the function.
resource "aws_lambda_permission" "secretsmanager" {
  statement_id  = "AllowSecretsManagerRotation"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rotation.function_name
  principal     = "secretsmanager.amazonaws.com"
  source_arn    = aws_secretsmanager_secret.orders_db.arn
}

resource "aws_secretsmanager_secret_rotation" "orders_db" {
  # rotate_immediately = false: the first rotation is a planned, watched event (../ROTATION.md).
  secret_id           = aws_secretsmanager_secret.orders_db.id
  rotation_lambda_arn = aws_lambda_function.rotation.arn
  rotate_immediately  = false

  rotation_rules {
    automatically_after_days = 30
  }

  depends_on = [aws_lambda_permission.secretsmanager]
}
