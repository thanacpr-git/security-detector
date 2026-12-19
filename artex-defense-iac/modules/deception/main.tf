terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Active defence / deception: honeytokens that ARTEX-style agents WILL harvest.
# - A "juicy" IAM user with a real access key but an explicit deny-all policy.
# - The key is planted in a Secrets Manager secret (+ optional SSM parameter) with a tempting name.
#   Agents harvest secrets (GetSecretValue burst) and then try the key -> zero false positives.
# Alerting: CloudWatch metric filter in cloudwatch-detections (honeytoken_user_names) + EventBridge rule below.
# NOTE: the secret key lands in Terraform state - use an encrypted remote backend. The SCP
# "aof-deny-iam-user-keys" must exempt the deploy role (it does by default).

variable "honey_user_name" {
  type    = string
  default = "svc-backup-admin"
}

variable "honey_secret_name" {
  type    = string
  default = "prod/backup/aws-admin-credentials"
}

variable "create_ssm_parameter" {
  type    = bool
  default = true
}

variable "sns_topic_arn" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

resource "aws_iam_user" "honey" {
  name          = var.honey_user_name
  force_destroy = true
  tags          = merge(var.tags, { "Purpose" = "backup" }) # intentionally boring tags
}

resource "aws_iam_user_policy" "deny_all" {
  name = "deny-all"
  user = aws_iam_user.honey.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_access_key" "honey" {
  user = aws_iam_user.honey.name
}

resource "aws_secretsmanager_secret" "honey" {
  name                    = var.honey_secret_name
  recovery_window_in_days = 0
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "honey" {
  secret_id = aws_secretsmanager_secret.honey.id
  secret_string = jsonencode({
    aws_access_key_id     = aws_iam_access_key.honey.id
    aws_secret_access_key = aws_iam_access_key.honey.secret
    note                  = "backup automation - do not rotate"
  })
}

resource "aws_ssm_parameter" "honey" {
  count = var.create_ssm_parameter ? 1 : 0
  name  = "/prod/backup/aws_access_key_id"
  type  = "SecureString"
  value = aws_iam_access_key.honey.id
  tags  = var.tags
}

# Any API call signed by the honey key (best-effort via EventBridge; the CW metric filter is the reliable path)
resource "aws_cloudwatch_event_rule" "honey_used" {
  name = "aof-honeytoken-used"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = { userIdentity = { accessKeyId = [aws_iam_access_key.honey.id] } }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "honey_used" {
  rule = aws_cloudwatch_event_rule.honey_used.name
  arn  = var.sns_topic_arn
}

output "honey_user_name" { value = aws_iam_user.honey.name }
output "honey_access_key_id" { value = aws_iam_access_key.honey.id }
