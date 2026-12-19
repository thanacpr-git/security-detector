terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Blog: account-level IMDSv2 default + hop limit, reduce public exposure, block snapshot/AMI sharing.

variable "imds_hop_limit" {
  type    = number
  default = 1
}

variable "vpc_block_public_access_mode" {
  description = "off | block-ingress | block-bidirectional. Add exclusions for approved public entry points BEFORE enabling."
  type        = string
  default     = "off"
}

variable "is_primary_region" {
  description = "true in exactly one region per account (account-wide S3 BPA)"
  type        = bool
  default     = false
}

resource "aws_ec2_instance_metadata_defaults" "this" {
  http_tokens                 = "required"
  http_put_response_hop_limit = var.imds_hop_limit
  http_endpoint               = "enabled"
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ebs_snapshot_block_public_access" "this" {
  state = "block-all-sharing"
}

resource "aws_ec2_image_block_public_access" "this" {
  state = "block-new-sharing"
}

resource "aws_vpc_block_public_access_options" "this" {
  count                       = var.vpc_block_public_access_mode == "off" ? 0 : 1
  internet_gateway_block_mode = var.vpc_block_public_access_mode
}

resource "aws_s3_account_public_access_block" "this" {
  count                   = var.is_primary_region ? 1 : 0
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
