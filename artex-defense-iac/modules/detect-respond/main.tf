terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Near-real-time alerting ("decide at machine speed"):
#  1) GuardDuty findings >= severity threshold (incl. Extended Threat Detection attack sequences)
#  2) ARTEX naming IoCs in CloudTrail (artex*/artx* resources, role session names, user agents)
#  3) High-risk APIs that mirror the blog's GuardDuty Custom Detection Rules
# NOTE: IAM/STS global events land in us-east-1 -> deploy this module in us-east-1 as well.

variable "alert_emails" {
  type = list(string)
}

variable "guardduty_min_severity" {
  type    = number
  default = 7
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  artex_prefix = [{ prefix = { "equals-ignore-case" = "artex" } }, { prefix = { "equals-ignore-case" = "artx" } }]
  name_fields  = ["userName", "roleName", "roleSessionName", "keyName", "groupName", "functionName", "queueName", "bucketName", "instanceProfileName"]
}

resource "aws_sns_topic" "alerts" {
  name = "aof-security-alerts"
  tags = var.tags
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
    }]
  })
}

resource "aws_sns_topic_subscription" "email" {
  for_each  = toset(var.alert_emails)
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name = "aof-guardduty-high"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", var.guardduty_min_severity] }] }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "artex_ioc" {
  name = "aof-artex-naming-ioc"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    "$or" = concat(
      [for f in local.name_fields : { detail = { requestParameters = { (f) = local.artex_prefix } } }],
      [{ detail = { userAgent = [{ wildcard = "*artex*" }, { wildcard = "*artx*" }, { wildcard = "*ARTeX*" }, { wildcard = "*ARTEX*" }] } }]
    )
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "high_risk_api" {
  name = "aof-high-risk-api"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "UpdateAssumeRolePolicy",
        "CreateTrustAnchor", "CreateServiceSpecificCredential",
        "ModifySnapshotAttribute", "ModifyImageAttribute", "ModifyDBSnapshotAttribute",
        "StopLogging", "DeleteTrail", "DeleteFlowLogs", "DeleteResolverQueryLogConfig",
        "DeleteModelInvocationLoggingConfiguration", "LeaveOrganization",
        "CreateFunctionUrlConfig", "SendSSHPublicKey"
      ]
    }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "admin_policy_attach" {
  name = "aof-admin-policy-attached"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName         = ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"]
      requestParameters = { policyArn = [{ suffix = ":policy/AdministratorAccess" }] }
    }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "sns" {
  for_each = {
    guardduty  = aws_cloudwatch_event_rule.guardduty.name
    artex      = aws_cloudwatch_event_rule.artex_ioc.name
    high_risk  = aws_cloudwatch_event_rule.high_risk_api.name
    admin_pol  = aws_cloudwatch_event_rule.admin_policy_attach.name
  }
  rule = each.value
  arn  = aws_sns_topic.alerts.arn
}

output "sns_topic_arn" { value = aws_sns_topic.alerts.arn }
