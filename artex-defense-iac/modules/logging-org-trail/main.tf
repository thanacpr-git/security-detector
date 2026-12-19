terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

# Blog: CloudTrail organization trail, management events in every Region,
# S3 data events on sensitive buckets. Run in the management (or delegated admin) account.

variable "name" {
  type    = string
  default = "org-trail"
}

variable "is_organization_trail" {
  type    = bool
  default = true
}

variable "sensitive_bucket_arns" {
  description = "S3 bucket ARNs that hold sensitive data -> S3 data events"
  type        = list(string)
  default     = []
}

variable "retention_days" {
  type    = number
  default = 400
}

variable "cloudwatch_logs_enabled" {
  description = "Also deliver the trail to CloudWatch Logs (needed by cloudwatch-detections / deception)"
  type        = bool
  default     = true
}

variable "cloudwatch_retention_days" {
  type    = number
  default = 90
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_caller_identity" "me" {}
data "aws_region" "me" {}
data "aws_partition" "me" {}
data "aws_organizations_organization" "org" {
  count = var.is_organization_trail ? 1 : 0
}

locals {
  trail_arn = "arn:${data.aws_partition.me.partition}:cloudtrail:${data.aws_region.me.region}:${data.aws_caller_identity.me.account_id}:trail/${var.name}"
  write_paths = concat(
    ["${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*"],
    var.is_organization_trail ? ["${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_organizations_organization.org[0].id}/*"] : []
  )
}

resource "aws_s3_bucket" "trail" {
  bucket_prefix = "${var.name}-${data.aws_caller_identity.me.account_id}-"
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    id     = "retention"
    status = "Enabled"
    filter {}
    expiration { days = var.retention_days }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = local.write_paths
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control", "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "trail" {
  count             = var.cloudwatch_logs_enabled ? 1 : 0
  name              = "aws-cloudtrail-logs-${var.name}"
  retention_in_days = var.cloudwatch_retention_days
  tags              = var.tags
}

resource "aws_iam_role" "trail_cwl" {
  count = var.cloudwatch_logs_enabled ? 1 : 0
  name  = "${var.name}-to-cloudwatch"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "trail_cwl" {
  count = var.cloudwatch_logs_enabled ? 1 : 0
  role  = aws_iam_role.trail_cwl[0].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.trail[0].arn}:*" }]
  })
}

resource "aws_cloudtrail" "this" {
  name                          = var.name
  cloud_watch_logs_group_arn    = var.cloudwatch_logs_enabled ? "${aws_cloudwatch_log_group.trail[0].arn}:*" : null
  cloud_watch_logs_role_arn     = var.cloudwatch_logs_enabled ? aws_iam_role.trail_cwl[0].arn : null
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true
  is_organization_trail         = var.is_organization_trail
  include_global_service_events = true
  enable_log_file_validation    = true
  tags                          = var.tags

  advanced_event_selector {
    name = "All management events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  dynamic "advanced_event_selector" {
    for_each = length(var.sensitive_bucket_arns) > 0 ? [1] : []
    content {
      name = "S3 data events on sensitive buckets"
      field_selector {
        field  = "eventCategory"
        equals = ["Data"]
      }
      field_selector {
        field  = "resources.type"
        equals = ["AWS::S3::Object"]
      }
      field_selector {
        field       = "resources.ARN"
        starts_with = [for b in var.sensitive_bucket_arns : "${b}/"]
      }
    }
  }

  depends_on = [aws_s3_bucket_policy.trail]
}

output "trail_bucket" { value = aws_s3_bucket.trail.id }

output "cloudwatch_log_group_name" { value = var.cloudwatch_logs_enabled ? aws_cloudwatch_log_group.trail[0].name : null }
