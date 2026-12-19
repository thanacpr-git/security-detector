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

# Run in the delegated security admin account, once PER REGION.

variable "alert_emails" { type = list(string) }

module "guardduty" {
  source = "../../modules/guardduty"
  mode   = "org_admin"
  tags   = var.tags
}

module "alerts" {
  source       = "../../modules/detect-respond"
  alert_emails = var.alert_emails
  tags         = var.tags
}
