terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Blog: "Turn on GuardDuty in every account and Region + all protection plans,
# use delegated admin + auto-enable so new accounts are covered from day one."

variable "mode" {
  description = "standalone = this account only; org_admin = run in the delegated GuardDuty admin account (auto-enables ALL org members)"
  type        = string
  default     = "standalone"
  validation {
    condition     = contains(["standalone", "org_admin"], var.mode)
    error_message = "mode must be standalone or org_admin."
  }
}

variable "protection_plans" {
  description = "GuardDuty protection plans (feature names). Add AI Protection here once your provider version exposes its feature name."
  type        = list(string)
  default     = ["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS"]
}

variable "enable_runtime_monitoring" {
  type    = bool
  default = true
}

variable "custom_threat_ip_list_s3_url" {
  description = "Optional s3 URL (https://bucket.s3.amazonaws.com/key) of a TXT IP list -> MaliciousIPCaller.Custom findings"
  type        = string
  default     = ""
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  runtime_addons = ["EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT"]
}

resource "aws_guardduty_detector" "this" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = var.tags
}

resource "aws_guardduty_detector_feature" "plans" {
  for_each    = toset(var.protection_plans)
  detector_id = aws_guardduty_detector.this.id
  name        = each.value
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "runtime" {
  count       = var.enable_runtime_monitoring ? 1 : 0
  detector_id = aws_guardduty_detector.this.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"
  dynamic "additional_configuration" {
    for_each = local.runtime_addons
    content {
      name   = additional_configuration.value
      status = "ENABLED"
    }
  }
}

# ---- Organization-wide auto-enable (delegated admin only) ----
resource "aws_guardduty_organization_configuration" "this" {
  count                            = var.mode == "org_admin" ? 1 : 0
  detector_id                      = aws_guardduty_detector.this.id
  auto_enable_organization_members = "ALL"
}

resource "aws_guardduty_organization_configuration_feature" "plans" {
  for_each    = var.mode == "org_admin" ? toset(var.protection_plans) : toset([])
  detector_id = aws_guardduty_detector.this.id
  name        = each.value
  auto_enable = "ALL"
}

resource "aws_guardduty_organization_configuration_feature" "runtime" {
  count       = var.mode == "org_admin" && var.enable_runtime_monitoring ? 1 : 0
  detector_id = aws_guardduty_detector.this.id
  name        = "RUNTIME_MONITORING"
  auto_enable = "ALL"
  dynamic "additional_configuration" {
    for_each = local.runtime_addons
    content {
      name        = additional_configuration.value
      auto_enable = "ALL"
    }
  }
}

resource "aws_guardduty_threatintelset" "custom" {
  count       = var.custom_threat_ip_list_s3_url == "" ? 0 : 1
  detector_id = aws_guardduty_detector.this.id
  name        = "custom-aof-ip-list"
  format      = "TXT"
  location    = var.custom_threat_ip_list_s3_url
  activate    = true
}

output "detector_id" { value = aws_guardduty_detector.this.id }
