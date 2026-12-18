variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

variable "rds_instance_identifier" {
  type    = string
  default = "orders-db"
}

variable "github_environment" {
  description = "GitHub environment that gates production deploys (required reviewers, main only)"
  type        = string
  default     = "production"
}

variable "rds_master_secret_arn" {
  description = "RDS-managed master user secret (manage_master_user_password). Used only by the rotation Lambda to create/alter the alternating app users."
  type        = string
  default     = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:rds!db-0example-AbCdEf"
}

variable "rotation_lambda_s3_bucket" {
  description = "Artifacts bucket holding the packaged AWS PostgreSQL multi-user rotation function"
  type        = string
  default     = "learnapp-platform-artifacts"
}

variable "rotation_lambda_s3_key" {
  description = "Object key of the packaged rotation function (aws-samples SecretsManagerRDSPostgreSQLRotationMultiUser)"
  type        = string
  default     = "lambdas/secretsmanager-rds-postgres-multiuser-2026.06.zip"
}

variable "db_subnet_ids" {
  description = "Private subnets that can reach orders-db (rotation Lambda runs here)"
  type        = list(string)
  default     = ["subnet-0aaa1111bbbb22220", "subnet-0ccc3333dddd44440"]
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "db_security_group_id" {
  description = "Security group of orders-db; the rotation Lambda is allowed in on 5432"
  type        = string
  default     = "sg-0ordersdb00000000"
}

variable "platform_admin_role_arn" {
  description = "IAM Identity Center role of the platform team: administers the key and secret, cannot read values"
  type        = string
  default     = "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_PlatformAdmin_0123456789abcdef"
}

variable "break_glass_role_arn" {
  description = "Emergency role (two-person approval, alerts on use) allowed to read the secret value"
  type        = string
  default     = "arn:aws:iam::111122223333:role/break-glass-secrets"
}
