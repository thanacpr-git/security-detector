terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Blog: Route 53 Resolver DNS Firewall with AWS Managed Domain Lists + DNS Firewall Advanced (DGA / tunneling).
# Get managed list IDs per Region:
#   aws route53resolver list-firewall-domain-lists --query "FirewallDomainLists[?ManagedOwnerName=='Route 53 Resolver DNS Firewall'].[Name,Id]"

variable "vpc_ids" {
  type = list(string)
}

variable "managed_domain_list_ids" {
  description = "IDs of AWSManagedDomainsMalwareDomainList, AWSManagedDomainsBotnetCommandandControl, AWSManagedDomainsAggregateThreatList, AWSManagedDomainsAmazonGuardDutyThreatList"
  type        = list(string)
}

variable "custom_block_domains" {
  type    = list(string)
  default = []
}

variable "enable_advanced_protection" {
  description = "DNS Firewall Advanced DGA + DNS tunneling detection (needs recent AWS provider)"
  type        = bool
  default     = true
}

variable "action" {
  description = "ALERT first, then BLOCK"
  type        = string
  default     = "ALERT"
}

variable "tags" {
  type    = map(string)
  default = {}
}

resource "aws_route53_resolver_firewall_rule_group" "this" {
  name = "aof-dns-firewall"
  tags = var.tags
}

resource "aws_route53_resolver_firewall_rule" "managed" {
  for_each                = { for i, id in var.managed_domain_list_ids : id => i }
  name                    = "managed-${each.value}"
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this.id
  firewall_domain_list_id = each.key
  priority                = 100 + each.value
  action                  = var.action
  block_response          = var.action == "BLOCK" ? "NODATA" : null
}

resource "aws_route53_resolver_firewall_domain_list" "custom" {
  count   = length(var.custom_block_domains) > 0 ? 1 : 0
  name    = "aof-custom-block"
  domains = var.custom_block_domains
  tags    = var.tags
}

resource "aws_route53_resolver_firewall_rule" "custom" {
  count                   = length(var.custom_block_domains) > 0 ? 1 : 0
  name                    = "custom-block"
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this.id
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.custom[0].id
  priority                = 50
  action                  = "BLOCK"
  block_response          = "NODATA"
}

resource "aws_route53_resolver_firewall_rule" "advanced" {
  for_each               = var.enable_advanced_protection ? { DGA = 300, DNS_TUNNELING = 301 } : {}
  name                   = "advanced-${lower(each.key)}"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.this.id
  dns_threat_protection  = each.key
  confidence_threshold   = "HIGH"
  priority               = each.value
  action                 = var.action
  block_response         = var.action == "BLOCK" ? "NODATA" : null
}

resource "aws_route53_resolver_firewall_rule_group_association" "vpc" {
  for_each               = toset(var.vpc_ids)
  name                   = "aof-dns-fw-${each.value}"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.this.id
  vpc_id                 = each.value
  priority               = 200
}
