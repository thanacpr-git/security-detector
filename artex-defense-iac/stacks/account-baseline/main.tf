terraform {
  backend "s3" {}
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

# Run in EVERY workload account, once PER REGION. Toggle modules per customer via tfvars.

variable "is_primary_region" {
  type    = bool
  default = false
}
variable "in_organization" {
  description = "true = GuardDuty is auto-enabled by the delegated admin, skip local detector"
  type        = bool
  default     = true
}
variable "alert_emails" { type = list(string) }
variable "imds_hop_limit" {
  type    = number
  default = 1
}
variable "vpc_block_public_access_mode" {
  type    = string
  default = "off"
}

variable "enable_posture" {
  type    = bool
  default = true
}
variable "enable_ai_guard" {
  type    = bool
  default = true
}
variable "monthly_bedrock_budget_usd" {
  type    = number
  default = 100
}

variable "enable_network_logging" {
  type    = bool
  default = false
}
variable "vpc_ids" {
  type    = list(string)
  default = []
}
variable "central_log_bucket_arn" {
  type    = string
  default = ""
}

variable "enable_dns_firewall" {
  type    = bool
  default = false
}
variable "dns_managed_domain_list_ids" {
  type    = list(string)
  default = []
}
variable "dns_firewall_action" {
  type    = string
  default = "ALERT"
}

variable "enable_waf" {
  type    = bool
  default = false
}
variable "waf_resource_arns" {
  type    = list(string)
  default = []
}
variable "waf_count_only" {
  type    = bool
  default = true
}

module "ec2_baseline" {
  source                       = "../../modules/ec2-baseline"
  imds_hop_limit               = var.imds_hop_limit
  vpc_block_public_access_mode = var.vpc_block_public_access_mode
  is_primary_region            = var.is_primary_region
}

module "guardduty" {
  count  = var.in_organization ? 0 : 1
  source = "../../modules/guardduty"
  mode   = "standalone"
  tags   = var.tags
}

module "posture" {
  count             = var.enable_posture ? 1 : 0
  source            = "../../modules/posture"
  is_primary_region = var.is_primary_region
  tags              = var.tags
}

module "ai_guard" {
  count                      = var.enable_ai_guard ? 1 : 0
  source                     = "../../modules/ai-guard"
  alert_emails               = var.alert_emails
  monthly_bedrock_budget_usd = var.monthly_bedrock_budget_usd
  is_primary_region          = var.is_primary_region
  tags                       = var.tags
}

module "alerts" {
  source       = "../../modules/detect-respond"
  alert_emails = var.alert_emails
  tags         = var.tags
}

module "network_logging" {
  count          = var.enable_network_logging ? 1 : 0
  source         = "../../modules/logging-network"
  vpc_ids        = var.vpc_ids
  log_bucket_arn = var.central_log_bucket_arn
  tags           = var.tags
}

module "dns_firewall" {
  count                   = var.enable_dns_firewall ? 1 : 0
  source                  = "../../modules/dns-firewall"
  vpc_ids                 = var.vpc_ids
  managed_domain_list_ids = var.dns_managed_domain_list_ids
  action                  = var.dns_firewall_action
  tags                    = var.tags
}

module "waf" {
  count         = var.enable_waf ? 1 : 0
  source        = "../../modules/edge-waf"
  resource_arns = var.waf_resource_arns
  count_only    = var.waf_count_only
  tags          = var.tags
}

# ---------------- Active defence ----------------
variable "enable_auto_containment" {
  type    = bool
  default = true
}
variable "containment_dry_run" {
  type    = bool
  default = true
}
variable "enable_deception" {
  type    = bool
  default = false
}
variable "cloudtrail_log_group_name" {
  description = "Optional local CloudTrail->CWL log group; enables account-level CloudWatch detections"
  type        = string
  default     = ""
}

module "auto_containment" {
  count              = var.enable_auto_containment ? 1 : 0
  source             = "../../modules/auto-containment"
  sns_topic_arn      = module.alerts.sns_topic_arn
  dry_run            = var.containment_dry_run
  quarantine_vpc_ids = var.vpc_ids
  tags               = var.tags
}

module "deception" {
  count         = var.enable_deception && var.is_primary_region ? 1 : 0
  source        = "../../modules/deception"
  sns_topic_arn = module.alerts.sns_topic_arn
  tags          = var.tags
}

module "cw_detections" {
  count                     = var.cloudtrail_log_group_name == "" ? 0 : 1
  source                    = "../../modules/cloudwatch-detections"
  cloudtrail_log_group_name = var.cloudtrail_log_group_name
  sns_topic_arn             = module.alerts.sns_topic_arn
  honeytoken_user_names     = var.enable_deception && var.is_primary_region ? [module.deception[0].honey_user_name] : []
  tags                      = var.tags
}
