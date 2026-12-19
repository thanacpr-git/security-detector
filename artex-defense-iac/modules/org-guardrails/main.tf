terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# Run in the AWS Organizations MANAGEMENT account.
# Split into small SCPs (5,120-char limit) so each can be toggled / rolled out per OU.
# ALWAYS attach to a test OU first.

variable "target_ids" {
  description = "OU IDs or account IDs to attach the SCPs to (start with a sandbox/test OU)"
  type        = list(string)
}

variable "exempt_principal_arns" {
  description = "Break-glass / pipeline roles exempt from the guardrails (wildcards allowed)"
  type        = list(string)
  default     = ["arn:aws:iam::*:role/OrganizationAccountAccessRole", "arn:aws:iam::*:role/AWSControlTowerExecution", "arn:aws:iam::*:role/security-breakglass"]
}

variable "enable_deny_iam_user_keys" {
  type    = bool
  default = true
}

variable "enable_require_imdsv2" {
  type    = bool
  default = true
}

variable "imds_max_hop_limit" {
  description = "1 for plain EC2; 2 if containers on EC2 need IMDS"
  type        = number
  default     = 2
}

variable "enable_protect_security_logging" {
  type    = bool
  default = true
}

variable "bedrock_mode" {
  description = "deny_all = account does not use Bedrock; restrict_api_keys = allow Bedrock but block long-lived Bedrock API keys; off"
  type        = string
  default     = "restrict_api_keys"
}

variable "enable_instance_credential_perimeter" {
  description = "Deny EC2 role credentials used outside their VPC/IP. Needs VPC endpoints for every AWS API the instances call. Test first!"
  type        = bool
  default     = false
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  exempt = {
    ArnNotLike = { "aws:PrincipalArn" = var.exempt_principal_arns }
  }

  policies = {
    "aof-deny-iam-user-keys" = {
      enabled = var.enable_deny_iam_user_keys
      doc = {
        Version = "2012-10-17"
        Statement = [{
          Sid       = "DenyLongLivedCredsAndBackdoors"
          Effect    = "Deny"
          Action    = ["iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "rolesanywhere:CreateTrustAnchor"]
          Resource  = "*"
          Condition = local.exempt
        }]
      }
    }

    "aof-require-imdsv2" = {
      enabled = var.enable_require_imdsv2
      doc = {
        Version = "2012-10-17"
        Statement = [
          {
            Sid       = "RequireImdsV2OnLaunch"
            Effect    = "Deny"
            Action    = "ec2:RunInstances"
            Resource  = "arn:aws:ec2:*:*:instance/*"
            Condition = { StringNotEquals = { "ec2:MetadataHttpTokens" = "required" } }
          },
          {
            Sid       = "LimitImdsHopLimit"
            Effect    = "Deny"
            Action    = "ec2:RunInstances"
            Resource  = "arn:aws:ec2:*:*:instance/*"
            Condition = { NumericGreaterThan = { "ec2:MetadataHttpPutResponseHopLimit" = tostring(var.imds_max_hop_limit) } }
          },
          {
            Sid       = "OnlyAdminsChangeImds"
            Effect    = "Deny"
            Action    = "ec2:ModifyInstanceMetadataOptions"
            Resource  = "*"
            Condition = local.exempt
          }
        ]
      }
    }

    "aof-protect-security-logging" = {
      enabled = var.enable_protect_security_logging
      doc = {
        Version = "2012-10-17"
        Statement = [{
          Sid    = "DenyDefenseEvasion"
          Effect = "Deny"
          Action = [
            "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
            "ec2:DeleteFlowLogs",
            "route53resolver:DeleteResolverQueryLogConfig", "route53resolver:DisassociateResolverQueryLogConfig",
            "guardduty:DeleteDetector", "guardduty:DisassociateFromAdministratorAccount", "guardduty:DisassociateFromMasterAccount",
            "securityhub:DisableSecurityHub", "access-analyzer:DeleteAnalyzer",
            "bedrock:DeleteModelInvocationLoggingConfiguration",
            "organizations:LeaveOrganization"
          ]
          Resource  = "*"
          Condition = local.exempt
        }]
      }
    }

    "aof-bedrock-deny-all" = {
      enabled = var.bedrock_mode == "deny_all"
      doc = {
        Version   = "2012-10-17"
        Statement = [{ Sid = "DenyBedrock", Effect = "Deny", Action = "bedrock:*", Resource = "*", Condition = local.exempt }]
      }
    }

    "aof-bedrock-no-api-keys" = {
      enabled = var.bedrock_mode == "restrict_api_keys"
      doc = {
        Version = "2012-10-17"
        Statement = [{
          Sid       = "DenyLongLivedBedrockApiKeys"
          Effect    = "Deny"
          Action    = "iam:CreateServiceSpecificCredential"
          Resource  = "*"
          Condition = { StringEquals = { "iam:ServiceSpecificCredentialServiceName" = "bedrock.amazonaws.com" } }
        }]
      }
    }

    "aof-instance-cred-perimeter" = {
      enabled = var.enable_instance_credential_perimeter
      doc = {
        Version = "2012-10-17"
        Statement = [
          {
            Sid      = "DenyInstanceCredsOutsideSourceVpc"
            Effect   = "Deny"
            Action   = "*"
            Resource = "*"
            Condition = {
              StringNotEquals = { "aws:ec2InstanceSourceVPC" = "$${aws:SourceVpc}" }
              Null            = { "ec2:SourceInstanceARN" = "false" }
              BoolIfExists    = { "aws:ViaAWSService" = "false" }
            }
          },
          {
            Sid      = "DenyInstanceCredsOutsideSourceIp"
            Effect   = "Deny"
            Action   = "*"
            Resource = "*"
            Condition = {
              NotIpAddress = { "aws:ec2InstanceSourcePrivateIPv4" = "$${aws:VpcSourceIp}" }
              Null         = { "ec2:SourceInstanceARN" = "false" }
              BoolIfExists = { "aws:ViaAWSService" = "false" }
            }
          }
        ]
      }
    }
  }

  enabled_policies = { for k, v in local.policies : k => v if v.enabled }
  attachments = merge([
    for p in keys(local.enabled_policies) : { for t in var.target_ids : "${p}|${t}" => { policy = p, target = t } }
  ]...)
}

resource "aws_organizations_policy" "scp" {
  for_each    = local.enabled_policies
  name        = each.key
  description = "Agentic Offensive Framework (ARTEX) guardrail"
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(each.value.doc)
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "scp" {
  for_each  = local.attachments
  policy_id = aws_organizations_policy.scp[each.value.policy].id
  target_id = each.value.target
}

output "policy_ids" { value = { for k, v in aws_organizations_policy.scp : k => v.id } }
