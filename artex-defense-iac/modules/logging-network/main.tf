terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Blog: VPC Flow Logs + Route 53 Resolver query logs (detect C2 / LLM callbacks, evidence for IR).

variable "vpc_ids" {
  type    = list(string)
  default = []
}

variable "log_bucket_arn" {
  description = "Central S3 log bucket ARN (log-archive account). Bucket policy must allow delivery.logs.amazonaws.com and route53resolver."
  type        = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

resource "aws_flow_log" "vpc" {
  for_each                 = toset(var.vpc_ids)
  vpc_id                   = each.value
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${var.log_bucket_arn}/vpc-flow-logs/"
  max_aggregation_interval = 60
  destination_options {
    file_format                = "parquet"
    per_hour_partition         = true
    hive_compatible_partitions = true
  }
  tags = var.tags
}

resource "aws_route53_resolver_query_log_config" "this" {
  count           = length(var.vpc_ids) > 0 ? 1 : 0
  name            = "resolver-query-logs"
  destination_arn = var.log_bucket_arn
  tags            = var.tags
}

resource "aws_route53_resolver_query_log_config_association" "vpc" {
  for_each                     = toset(var.vpc_ids)
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.this[0].id
  resource_id                  = each.value
}
