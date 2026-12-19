terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
  }
}

# Machine-speed "first minutes" containment (blog: "automate the first minutes of containment").
# Triggers: GuardDuty credential / instance findings + ARTEX naming IoCs from CloudTrail.
# Actions: deactivate IAM user access key | revoke all active role sessions | isolate EC2 into a no-rules quarantine SG.
# DRY_RUN = true by default -> only notifies what it WOULD do. Deploy per account/Region (also us-east-1 for IAM events).

variable "sns_topic_arn" {
  type = string
}

variable "dry_run" {
  type    = bool
  default = true
}

variable "quarantine_vpc_ids" {
  description = "VPCs to create a quarantine security group in (no ingress, no egress)"
  type        = list(string)
  default     = []
}

variable "protected_principals" {
  description = "IAM user / role names never touched (break-glass, pipelines)"
  type        = list(string)
  default     = ["OrganizationAccountAccessRole", "AWSControlTowerExecution", "security-breakglass"]
}

variable "guardduty_finding_prefixes" {
  type = list(string)
  default = [
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
    "UnauthorizedAccess:IAMUser/ResourceCredentialExfiltration",
    "CredentialAccess:IAMUser/CompromisedCredentials",
    "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
    "UnauthorizedAccess:IAMUser/TorIPCaller",
    "AttackSequence:",
    "Execution:Runtime/ReverseShell",
    "Backdoor:EC2/",
    "UnauthorizedAccess:EC2/TorClient"
  ]
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "archive_file" "fn" {
  type        = "zip"
  source_file = "${path.module}/lambda/containment.py"
  output_path = "${path.module}/.build/containment.zip"
}

resource "aws_security_group" "quarantine" {
  for_each    = toset(var.quarantine_vpc_ids)
  name        = "aof-quarantine"
  description = "No ingress / no egress - used by auto-containment"
  vpc_id      = each.value
  tags        = merge(var.tags, { "aof-quarantine" = "true" })
  # no ingress/egress blocks + revoke_rules_on_delete; Terraform removes the default allow-all egress
  # when egress = [] is set explicitly:
  egress  = []
  ingress = []
}

resource "aws_iam_role" "fn" {
  name = "aof-auto-containment"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "fn" {
  role = aws_iam_role.fn.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" },
      { Effect = "Allow", Action = ["iam:UpdateAccessKey", "iam:ListAccessKeys", "iam:PutRolePolicy", "iam:TagUser", "iam:TagRole"], Resource = "*" },
      { Effect = "Allow", Action = ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:ModifyInstanceAttribute", "ec2:CreateTags", "ec2:CreateSnapshots"], Resource = "*" },
      { Effect = "Allow", Action = "sns:Publish", Resource = var.sns_topic_arn }
    ]
  })
}

resource "aws_lambda_function" "fn" {
  function_name    = "aof-auto-containment"
  role             = aws_iam_role.fn.arn
  runtime          = "python3.12"
  handler          = "containment.handler"
  filename         = data.archive_file.fn.output_path
  source_code_hash = data.archive_file.fn.output_base64sha256
  timeout          = 60
  environment {
    variables = {
      DRY_RUN              = tostring(var.dry_run)
      SNS_TOPIC_ARN        = var.sns_topic_arn
      PROTECTED_PRINCIPALS = jsonencode(var.protected_principals)
    }
  }
  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name = "aof-contain-guardduty"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { type = [for p in var.guardduty_finding_prefixes : { prefix = p }] }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "artex_ioc" {
  name = "aof-contain-artex-ioc"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    "$or" = [
      { detail = { userAgent = [{ wildcard = "*artex*" }, { wildcard = "*artx*" }, { wildcard = "*ARTeX*" }, { wildcard = "*ARTEX*" }] } },
      { detail = { userIdentity = { arn = [{ wildcard = "*:assumed-role/*/artx*" }, { wildcard = "*:assumed-role/*/artex*" }] } } }
    ]
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "fn" {
  for_each = { gd = aws_cloudwatch_event_rule.guardduty.name, ioc = aws_cloudwatch_event_rule.artex_ioc.name }
  rule     = each.value
  arn      = aws_lambda_function.fn.arn
}

resource "aws_lambda_permission" "events" {
  for_each      = { gd = aws_cloudwatch_event_rule.guardduty.arn, ioc = aws_cloudwatch_event_rule.artex_ioc.arn }
  statement_id  = "events-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}
