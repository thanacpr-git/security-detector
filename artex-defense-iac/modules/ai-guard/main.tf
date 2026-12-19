terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

# Blog: LLMjacking defence - Bedrock model invocation logging, Budgets + Cost Anomaly Detection.
# (Deny Bedrock / long-lived Bedrock API keys is in org-guardrails.)

variable "enable_invocation_logging" {
  type    = bool
  default = true
}

variable "monthly_bedrock_budget_usd" {
  type    = number
  default = 100
}

variable "alert_emails" {
  type = list(string)
}

variable "create_anomaly_monitor" {
  description = "Only one SERVICE dimensional monitor is allowed per account - set false if one exists"
  type        = bool
  default     = true
}

variable "is_primary_region" {
  description = "Budgets / Cost Anomaly are global; create once"
  type        = bool
  default     = false
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_caller_identity" "me" {}
data "aws_region" "me" {}
data "aws_partition" "me" {}

resource "aws_s3_bucket" "bedrock_logs" {
  count         = var.enable_invocation_logging ? 1 : 0
  bucket_prefix = "bedrock-invocation-logs-${data.aws_caller_identity.me.account_id}-"
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "bedrock_logs" {
  count                   = var.enable_invocation_logging ? 1 : 0
  bucket                  = aws_s3_bucket.bedrock_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "bedrock_logs" {
  count  = var.enable_invocation_logging ? 1 : 0
  bucket = aws_s3_bucket.bedrock_logs[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowBedrockLogDelivery"
      Effect    = "Allow"
      Principal = { Service = "bedrock.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.bedrock_logs[0].arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/BedrockModelInvocationLogs/*"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.me.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${data.aws_partition.me.partition}:bedrock:${data.aws_region.me.region}:${data.aws_caller_identity.me.account_id}:*" }
      }
    }]
  })
}

resource "aws_bedrock_model_invocation_logging_configuration" "this" {
  count = var.enable_invocation_logging ? 1 : 0
  logging_config {
    text_data_delivery_enabled      = true
    image_data_delivery_enabled     = false
    embedding_data_delivery_enabled = false
    s3_config {
      bucket_name = aws_s3_bucket.bedrock_logs[0].id
    }
  }
  depends_on = [aws_s3_bucket_policy.bedrock_logs]
}

resource "aws_budgets_budget" "bedrock" {
  count        = var.is_primary_region ? 1 : 0
  name         = "bedrock-spend-guard"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_bedrock_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  cost_filter {
    name   = "Service"
    values = ["Amazon Bedrock"]
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.alert_emails
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.alert_emails
  }
}

resource "aws_ce_anomaly_monitor" "service" {
  count             = var.is_primary_region && var.create_anomaly_monitor ? 1 : 0
  name              = "service-anomaly-monitor"
  monitor_type      = "DIMENSIONAL"
  monitor_dimension = "SERVICE"
}

resource "aws_ce_anomaly_subscription" "service" {
  count            = var.is_primary_region && var.create_anomaly_monitor ? 1 : 0
  name             = "service-anomaly-alerts"
  frequency        = "DAILY"
  monitor_arn_list = [aws_ce_anomaly_monitor.service[0].arn]
  dynamic "subscriber" {
    for_each = var.alert_emails
    content {
      type    = "EMAIL"
      address = subscriber.value
    }
  }
  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      match_options = ["GREATER_THAN_OR_EQUAL"]
      values        = ["50"]
    }
  }
}
