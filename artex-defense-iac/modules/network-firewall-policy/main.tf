terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

# Blog: Network Firewall deny-by-default egress + AWS managed threat signatures +
# active threat defense (now has IoCs for ARTEX and 10 other AOFs).
# Creates the POLICY only; attach it to your existing inspection-VPC firewall.
# Verify managed group names in your Region:
#   aws network-firewall list-rule-groups --scope MANAGED --managed-type ACTIVE_THREAT_DEFENSE
#   aws network-firewall list-rule-groups --scope MANAGED

variable "name" {
  type    = string
  default = "aof-egress-policy"
}

variable "managed_rule_group_names" {
  type = list(string)
  default = [
    "AttackInfrastructureStrictOrder",
    "ThreatSignaturesBotnetStrictOrder",
    "ThreatSignaturesMalwareStrictOrder",
    "ThreatSignaturesEmergingEventsStrictOrder",
    "MalwareDomainsStrictOrder",
    "BotNetCommandAndControlDomainsStrictOrder"
  ]
}

variable "allowed_egress_domains" {
  description = "Deny-by-default allowlist, e.g. [\".amazonaws.com\", \".github.com\"]"
  type        = list(string)
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_region" "me" {}
data "aws_partition" "me" {}

resource "aws_networkfirewall_rule_group" "allow_domains" {
  name     = "${var.name}-allow-domains"
  type     = "STATEFUL"
  capacity = 200
  tags     = var.tags
  rule_group {
    stateful_rule_options { rule_order = "STRICT_ORDER" }
    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["TLS_SNI", "HTTP_HOST"]
        targets              = var.allowed_egress_domains
      }
    }
  }
}

resource "aws_networkfirewall_firewall_policy" "this" {
  name = var.name
  tags = var.tags
  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:forward_to_sfe"]
    stateful_default_actions           = ["aws:drop_established", "aws:alert_established"]
    stateful_engine_options { rule_order = "STRICT_ORDER" }

    dynamic "stateful_rule_group_reference" {
      for_each = { for i, n in var.managed_rule_group_names : n => i }
      content {
        priority     = 10 + stateful_rule_group_reference.value
        resource_arn = "arn:${data.aws_partition.me.partition}:network-firewall:${data.aws_region.me.region}:aws-managed:stateful-rulegroup/${stateful_rule_group_reference.key}"
      }
    }

    stateful_rule_group_reference {
      priority     = 100
      resource_arn = aws_networkfirewall_rule_group.allow_domains.arn
    }
  }
}

output "firewall_policy_arn" { value = aws_networkfirewall_firewall_policy.this.arn }
