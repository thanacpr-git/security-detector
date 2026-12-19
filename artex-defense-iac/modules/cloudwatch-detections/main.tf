terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80"
    }
  }
}

# CloudTrail -> CloudWatch Logs detections for ARTEX / agentic-offensive behaviour.
# Needs a CloudTrail trail that delivers to a CloudWatch Logs group
# (see logging-org-trail: cloudwatch_logs_enabled = true).
# Metric filters are CASE-SENSITIVE; the Logs Insights queries (saved below) are case-insensitive.

variable "cloudtrail_log_group_name" {
  type = string
}

variable "sns_topic_arn" {
  description = "Alarm target (e.g. output of detect-respond)"
  type        = string
}

variable "namespace" {
  type    = string
  default = "AOF/ARTEX"
}

variable "access_denied_threshold" {
  description = "AccessDenied errors per 5 min across the trail (discovery burst)"
  type        = number
  default     = 100
}

variable "secret_read_threshold" {
  description = "GetSecretValue calls per 5 min (credential harvesting)"
  type        = number
  default     = 50
}

variable "honeytoken_user_names" {
  description = "IAM user names of honeytokens (from deception module) - any use alarms"
  type        = list(string)
  default     = []
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  filters = merge({
    ArtexUserAgent = {
      pattern   = "{ ($.userAgent = \"*artex*\") || ($.userAgent = \"*artx*\") || ($.userAgent = \"*ARTEX*\") || ($.userAgent = \"*ARTeX*\") || ($.userAgent = \"*Artex*\") }"
      threshold = 1
    }
    ArtexResourceName = {
      pattern   = "{ ($.requestParameters.userName = \"art*x*\") || ($.requestParameters.roleName = \"art*x*\") || ($.requestParameters.keyName = \"art*x*\") || ($.requestParameters.groupName = \"art*x*\") || ($.requestParameters.functionName = \"art*x*\") || ($.requestParameters.queueName = \"art*x*\") || ($.requestParameters.bucketName = \"art*x*\") || ($.requestParameters.instanceProfileName = \"art*x*\") || ($.requestParameters.policyName = \"art*x*\") }"
      threshold = 1
    }
    ArtexSessionName = {
      pattern   = "{ ($.userIdentity.arn = \"*:assumed-role/*/artex*\") || ($.userIdentity.arn = \"*:assumed-role/*/artx*\") || ($.requestParameters.roleSessionName = \"artex*\") || ($.requestParameters.roleSessionName = \"artx*\") }"
      threshold = 1
    }
    DiscoveryAccessDeniedBurst = {
      pattern   = "{ ($.errorCode = \"AccessDenied*\") || ($.errorCode = \"*UnauthorizedOperation\") }"
      threshold = var.access_denied_threshold
    }
    SecretHarvesting = {
      pattern   = "{ ($.eventName = \"GetSecretValue\") || ($.eventName = \"BatchGetSecretValue\") || ($.eventName = \"GetPasswordData\") }"
      threshold = var.secret_read_threshold
    }
    PersistenceIAM = {
      pattern   = "{ ($.eventName = \"CreateUser\") || ($.eventName = \"CreateAccessKey\") || ($.eventName = \"CreateLoginProfile\") || ($.eventName = \"UpdateLoginProfile\") || ($.eventName = \"UpdateAssumeRolePolicy\") || ($.eventName = \"CreateTrustAnchor\") || ($.eventName = \"CreateServiceSpecificCredential\") }"
      threshold = 1
    }
    AdminPolicyAttached = {
      pattern   = "{ (($.eventName = \"AttachUserPolicy\") || ($.eventName = \"AttachRolePolicy\") || ($.eventName = \"AttachGroupPolicy\")) && ($.requestParameters.policyArn = \"*AdministratorAccess\") }"
      threshold = 1
    }
    SnapshotOrAmiShared = {
      pattern   = "{ (($.eventName = \"ModifySnapshotAttribute\") || ($.eventName = \"ModifyImageAttribute\") || ($.eventName = \"ModifyDBSnapshotAttribute\") || ($.eventName = \"ModifyDBClusterSnapshotAttribute\")) && ($.errorCode NOT EXISTS) }"
      threshold = 1
    }
    LoggingTampered = {
      pattern   = "{ ($.eventName = \"StopLogging\") || ($.eventName = \"DeleteTrail\") || ($.eventName = \"DeleteFlowLogs\") || ($.eventName = \"DeleteResolverQueryLogConfig\") || ($.eventName = \"DeleteDetector\") || ($.eventName = \"DeleteModelInvocationLoggingConfiguration\") || ($.eventName = \"LeaveOrganization\") }"
      threshold = 1
    }
    RemoteCodeExecution = {
      pattern   = "{ ($.eventName = \"UpdateFunctionCode*\") || ($.eventName = \"SendCommand\") || ($.eventName = \"CreateFunctionUrlConfig\") || ($.eventName = \"SendSSHPublicKey\") || (($.eventName = \"ModifyInstanceAttribute\") && ($.requestParameters.userData EXISTS)) }"
      threshold = 5
    }
    BedrockFirstUseSignals = {
      pattern   = "{ ($.eventSource = \"bedrock.amazonaws.com\") && (($.eventName = \"ListFoundationModels\") || ($.eventName = \"PutUseCaseForModelAccess\") || ($.eventName = \"CreateFoundationModelAgreement\")) }"
      threshold = 1
    }
    RootOrNoMfaConsoleLogin = {
      pattern   = "{ ($.eventName = \"ConsoleLogin\") && (($.userIdentity.type = \"Root\") || ($.additionalEventData.MFAUsed != \"Yes\")) }"
      threshold = 1
    }
    }, length(var.honeytoken_user_names) == 0 ? {} : {
    HoneytokenUsed = {
      pattern   = "{ ${join(" || ", [for u in var.honeytoken_user_names : "($.userIdentity.userName = \"${u}\")"])} }"
      threshold = 1
    }
  })
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each       = local.filters
  name           = "aof-${each.key}"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = each.value.pattern
  metric_transformation {
    name          = each.key
    namespace     = var.namespace
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each            = local.filters
  alarm_name          = "aof-${each.key}"
  alarm_description   = "Agentic offensive framework (ARTEX) signal: ${each.key}. Run the matching Logs Insights query in CloudWatch > Logs Insights > Saved queries > AOF-ARTEX."
  namespace           = var.namespace
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.sns_topic_arn]
  tags                = var.tags
  depends_on          = [aws_cloudwatch_log_metric_filter.this]
}

# ---- Saved Logs Insights hunting queries (CloudWatch > Logs Insights > Saved queries) ----
locals {
  queries = {
    "01-artex-user-agent"       = file("${path.module}/queries/01-artex-user-agent.logsinsights")
    "02-artex-resource-names"   = file("${path.module}/queries/02-artex-resource-names.logsinsights")
    "03-artex-session-names"    = file("${path.module}/queries/03-artex-session-names.logsinsights")
    "04-discovery-burst"        = file("${path.module}/queries/04-discovery-burst.logsinsights")
    "05-secret-harvesting"      = file("${path.module}/queries/05-secret-harvesting.logsinsights")
    "06-persistence-privesc"    = file("${path.module}/queries/06-persistence-privesc.logsinsights")
    "07-exfil-sharing"          = file("${path.module}/queries/07-exfil-sharing.logsinsights")
    "08-llmjacking-bedrock"     = file("${path.module}/queries/08-llmjacking-bedrock.logsinsights")
    "09-defense-evasion"        = file("${path.module}/queries/09-defense-evasion.logsinsights")
    "10-new-ip-for-principal"   = file("${path.module}/queries/10-new-ip-for-principal.logsinsights")
    "11-instance-creds-outside" = file("${path.module}/queries/11-instance-creds-outside.logsinsights")
  }
}

resource "aws_cloudwatch_query_definition" "this" {
  for_each        = local.queries
  name            = "AOF-ARTEX/${each.key}"
  log_group_names = [var.cloudtrail_log_group_name]
  query_string    = each.value
}

output "alarm_names" { value = [for a in aws_cloudwatch_metric_alarm.this : a.alarm_name] }
