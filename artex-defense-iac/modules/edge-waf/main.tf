terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Blog: AWS WAF with Amazon IP reputation (now includes AOF infrastructure), Bot Control (targeted),
# rate-based rules on login / high-impact APIs, plus a custom rule for ARTEX user agents.
# scope = REGIONAL (ALB, API Gateway, AppSync, Cognito) or CLOUDFRONT (must be deployed in us-east-1).

variable "name" {
  type    = string
  default = "aof-protect"
}

variable "scope" {
  type    = string
  default = "REGIONAL"
}

variable "resource_arns" {
  description = "REGIONAL resources to associate (ALB / API GW stage ARNs). For CloudFront, set web_acl_id on the distribution."
  type        = list(string)
  default     = []
}

variable "rate_limit_per_5min" {
  type    = number
  default = 1000
}

variable "enable_bot_control_targeted" {
  description = "Extra cost per request - enable on login / high-value paths"
  type        = bool
  default     = false
}

variable "count_only" {
  description = "true = deploy all managed groups in COUNT mode first, review logs, then flip to false"
  type        = bool
  default     = true
}

variable "extra_managed_rule_groups" {
  description = "Add e.g. the API Security / AI Security / ATP managed groups by name when available in your Region"
  type        = list(string)
  default     = []
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  base_groups = concat(
    ["AWSManagedRulesAmazonIpReputationList", "AWSManagedRulesAnonymousIpList", "AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet"],
    var.extra_managed_rule_groups
  )
}

resource "aws_wafv2_regex_pattern_set" "artex_ua" {
  name  = "${var.name}-artex-user-agents"
  scope = var.scope
  regular_expression { regex_string = "(^|[ /(])art(e)?x" }
  tags = var.tags
}

resource "aws_wafv2_web_acl" "this" {
  name  = var.name
  scope = var.scope
  tags  = var.tags

  default_action {
    allow {}
  }

  rule {
    name     = "BlockArtexUserAgents"
    priority = 0
    action {
      block {}
    }
    statement {
      regex_pattern_set_reference_statement {
        arn = aws_wafv2_regex_pattern_set.artex_ua.arn
        field_to_match {
          single_header { name = "user-agent" }
        }
        text_transformation {
          priority = 0
          type     = "LOWERCASE"
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockArtexUserAgents"
      sampled_requests_enabled   = true
    }
  }

  dynamic "rule" {
    for_each = { for i, g in local.base_groups : g => i }
    content {
      name     = rule.key
      priority = 10 + rule.value
      override_action {
        dynamic "none" {
          for_each = var.count_only ? [] : [1]
          content {}
        }
        dynamic "count" {
          for_each = var.count_only ? [1] : []
          content {}
        }
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.key
        sampled_requests_enabled   = true
      }
    }
  }

  dynamic "rule" {
    for_each = var.enable_bot_control_targeted ? [1] : []
    content {
      name     = "AWSManagedRulesBotControlRuleSet"
      priority = 50
      override_action {
        dynamic "none" {
          for_each = var.count_only ? [] : [1]
          content {}
        }
        dynamic "count" {
          for_each = var.count_only ? [1] : []
          content {}
        }
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = "AWSManagedRulesBotControlRuleSet"
          managed_rule_group_configs {
            aws_managed_rules_bot_control_rule_set {
              inspection_level = "TARGETED"
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "BotControlTargeted"
        sampled_requests_enabled   = true
      }
    }
  }

  rule {
    name     = "RateLimitPerIp"
    priority = 60
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = var.rate_limit_per_5min
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitPerIp"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = true
  }
}

resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = 90
  tags              = var.tags
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
}

resource "aws_wafv2_web_acl_association" "this" {
  for_each     = var.scope == "REGIONAL" ? toset(var.resource_arns) : toset([])
  resource_arn = each.value
  web_acl_arn  = aws_wafv2_web_acl.this.arn
}

output "web_acl_arn" { value = aws_wafv2_web_acl.this.arn }
