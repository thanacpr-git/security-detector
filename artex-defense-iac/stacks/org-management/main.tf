terraform {
  backend "s3" {}
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

variable "account_id" { type = string }
variable "region" { type = string }
variable "deploy_role_name" {
  type    = string
  default = "OrganizationAccountAccessRole"
}
variable "tags" {
  type    = map(string)
  default = { "managed-by" = "terraform", "baseline" = "aof-defense" }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
  assume_role {
    role_arn     = "arn:aws:iam::${var.account_id}:role/${var.deploy_role_name}"
    session_name = "aof-baseline"
  }
  default_tags { tags = var.tags }
}

# Run ONCE per customer in the Organizations management account (home region).

variable "security_admin_account_id" { type = string }
variable "scp_target_ids" { type = list(string) }
variable "scp_exempt_principal_arns" {
  type    = list(string)
  default = ["arn:aws:iam::*:role/OrganizationAccountAccessRole", "arn:aws:iam::*:role/AWSControlTowerExecution"]
}
variable "bedrock_mode" {
  type    = string
  default = "restrict_api_keys"
}
variable "enable_instance_credential_perimeter" {
  type    = bool
  default = false
}
variable "create_org_trail" {
  type    = bool
  default = true
}
variable "sensitive_bucket_arns" {
  type    = list(string)
  default = []
}

module "guardrails" {
  source                               = "../../modules/org-guardrails"
  target_ids                           = var.scp_target_ids
  exempt_principal_arns                = var.scp_exempt_principal_arns
  bedrock_mode                         = var.bedrock_mode
  enable_instance_credential_perimeter = var.enable_instance_credential_perimeter
  tags                                 = var.tags
}

# Delegate GuardDuty / Security Hub / Inspector admin to the security account (repeat per Region for GuardDuty).
resource "aws_guardduty_organization_admin_account" "this" {
  admin_account_id = var.security_admin_account_id
}

resource "aws_securityhub_organization_admin_account" "this" {
  admin_account_id = var.security_admin_account_id
}

resource "aws_inspector2_delegated_admin_account" "this" {
  account_id = var.security_admin_account_id
}

module "org_trail" {
  count                 = var.create_org_trail ? 1 : 0
  source                = "../../modules/logging-org-trail"
  sensitive_bucket_arns = var.sensitive_bucket_arns
  tags                  = var.tags
}

# Org-wide CloudWatch detections on the org trail log group (sees every member account)
variable "alert_emails" {
  type    = list(string)
  default = []
}

module "alerts" {
  count        = var.create_org_trail ? 1 : 0
  source       = "../../modules/detect-respond"
  alert_emails = var.alert_emails
  tags         = var.tags
}

module "cw_detections" {
  count                     = var.create_org_trail ? 1 : 0
  source                    = "../../modules/cloudwatch-detections"
  cloudtrail_log_group_name = module.org_trail[0].cloudwatch_log_group_name
  sns_topic_arn             = module.alerts[0].sns_topic_arn
  tags                      = var.tags
}
