# ARTEX - CloudWatch quick search patterns

Log group = the CloudWatch Logs group your CloudTrail trail delivers to (e.g. `aws-cloudtrail-logs-<acct>`).
Logs Insights regex is case-insensitive with `(?i)`; **metric filters are case-sensitive**.

## A. Logs Insights (paste into CloudWatch > Logs Insights)

### 01-artex-user-agent
```
fields @timestamp, recipientAccountId, awsRegion, eventSource, eventName, userIdentity.arn, sourceIPAddress, userAgent
| filter userAgent like /(?i)(^|[ \/(])art(e)?x/
| sort @timestamp desc
| limit 500
```

### 02-artex-resource-names
```
fields @timestamp, recipientAccountId, awsRegion, eventSource, eventName, userIdentity.arn, sourceIPAddress, userAgent, @message
| filter @message like /"readOnly":false/
| filter @message like /(?i)"requestParameters":\{.*":"\/?art(e)?x/
| sort @timestamp desc
| limit 500
```

### 03-artex-session-names
```
fields @timestamp, recipientAccountId, eventName, userIdentity.arn, requestParameters.roleArn, requestParameters.roleSessionName, sourceIPAddress, userAgent
| filter userIdentity.arn like /(?i):assumed-role\/[^\/]+\/art(e)?x/
     or (eventName = "AssumeRole" and requestParameters.roleSessionName like /(?i)^art(e)?x/)
| sort @timestamp desc
| limit 500
```

### 04-discovery-burst
```
filter errorCode like /AccessDenied|UnauthorizedOperation/
| stats count(*) as denied, count_distinct(eventSource) as services, count_distinct(eventName) as apis
    by userIdentity.arn, sourceIPAddress, bin(10m) as window
| filter denied > 30 and services > 3
| sort denied desc
```

### 05-secret-harvesting
```
filter eventName in ["GetSecretValue", "BatchGetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath", "GetPasswordData"]
| stats count(*) as calls, count_distinct(requestParameters.secretId) as secrets, count_distinct(requestParameters.name) as params
    by userIdentity.arn, sourceIPAddress, bin(15m) as window
| filter secrets > 10 or params > 20 or calls > 50
| sort calls desc
```

### 06-persistence-privesc
```
fields @timestamp, recipientAccountId, eventName, userIdentity.arn, sourceIPAddress, requestParameters.userName, requestParameters.roleName, requestParameters.policyArn, userAgent
| filter eventName in ["CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
    "UpdateAssumeRolePolicy", "CreateRole", "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy",
    "CreateTrustAnchor", "CreateServiceSpecificCredential", "SendSSHPublicKey", "ImportKeyPair", "CreateKeyPair"]
| filter isempty(errorCode)
| sort @timestamp desc
| limit 500
```

### 07-exfil-sharing
```
fields @timestamp, recipientAccountId, eventName, userIdentity.arn, sourceIPAddress, @message
| filter eventName in ["ModifySnapshotAttribute", "ModifyImageAttribute", "ModifyDBSnapshotAttribute",
    "ModifyDBClusterSnapshotAttribute", "PutBucketPolicy", "PutBucketAcl", "CreateSnapshot", "CopySnapshot",
    "RestoreDBInstanceFromDBSnapshot", "ModifyDBInstance"]
| filter isempty(errorCode)
| filter @message like /createVolumePermission|launchPermission|"restore"|"Principal"|masterUserPassword|publiclyAccessible/
| sort @timestamp desc
| limit 500
```

### 08-llmjacking-bedrock
```
filter eventSource = "bedrock.amazonaws.com" or eventName = "CreateServiceSpecificCredential"
| stats count(*) as calls, count_distinct(eventName) as apis, earliest(@timestamp) as first_seen
    by userIdentity.arn, sourceIPAddress, awsRegion
| sort first_seen desc
```

### 09-defense-evasion
```
fields @timestamp, recipientAccountId, awsRegion, eventSource, eventName, userIdentity.arn, sourceIPAddress, userAgent
| filter eventName in ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs",
    "DeleteResolverQueryLogConfig", "DisassociateResolverQueryLogConfig", "DeleteDetector", "UpdateDetector",
    "DisableSecurityHub", "DeleteModelInvocationLoggingConfiguration", "LeaveOrganization", "DeleteLogGroup"]
| sort @timestamp desc
| limit 500
```

### 10-new-ip-for-principal
```
# Principals using long-lived keys (AKIA) - review IPs/ASNs you don't recognise (VPS / proxy / Tor)
filter userIdentity.accessKeyId like /^AKIA/
| stats count(*) as calls, earliest(@timestamp) as first_seen, latest(@timestamp) as last_seen
    by userIdentity.arn, userIdentity.accessKeyId, sourceIPAddress, userAgent
| sort first_seen desc
| limit 500
```

### 11-instance-creds-outside
```
# EC2 role credentials (session ARN ends with i-xxxx) used from a public IP that isn't an AWS service
filter userIdentity.type = "AssumedRole" and userIdentity.arn like /\/i-[0-9a-f]+$/
| filter ispresent(sourceIPAddress) and sourceIPAddress not like /amazonaws\.com$/
| filter sourceIPAddress not like /^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/
| stats count(*) as calls, count_distinct(eventName) as apis by userIdentity.arn, sourceIPAddress, vpcEndpointId
| sort calls desc
```

### WAF / ALB / CloudFront logs - ARTEX user agents hitting your apps
WAF log group (`aws-waf-logs-*`):
```
fields @timestamp, httpRequest.clientIp, httpRequest.country, httpRequest.uri, action, terminatingRuleId
| filter @message like /(?i)"name":"user-agent","value":"[^"]*art(e)?x/
| stats count(*) as hits by httpRequest.clientIp, action
| sort hits desc
```

### VPC Flow Logs - instance calling out to many new destinations (C2 / LLM callbacks)
```
filter action = "ACCEPT" and flowDirection = "egress"
| stats count_distinct(dstAddr) as dests, sum(bytes) as bytes by srcAddr, bin(15m)
| filter dests > 200
| sort dests desc
```

## B. Metric filter patterns (CloudTrail JSON - create alarm on Sum >= 1 / 5 min)

| Signal | Filter pattern |
|---|---|
| ARTEX user agent | `{ ($.userAgent = "*artex*") \|\| ($.userAgent = "*artx*") \|\| ($.userAgent = "*ARTEX*") \|\| ($.userAgent = "*ARTeX*") }` |
| ARTEX resource name | `{ ($.requestParameters.userName = "art*x*") \|\| ($.requestParameters.roleName = "art*x*") \|\| ($.requestParameters.keyName = "art*x*") \|\| ($.requestParameters.functionName = "art*x*") \|\| ($.requestParameters.queueName = "art*x*") }` |
| ARTEX session name | `{ ($.userIdentity.arn = "*:assumed-role/*/artx*") \|\| ($.userIdentity.arn = "*:assumed-role/*/artex*") \|\| ($.requestParameters.roleSessionName = "artx*") \|\| ($.requestParameters.roleSessionName = "artex*") }` |
| Discovery burst | `{ ($.errorCode = "AccessDenied*") \|\| ($.errorCode = "*UnauthorizedOperation") }` (threshold ~100 / 5 min) |
| Secret harvesting | `{ ($.eventName = "GetSecretValue") \|\| ($.eventName = "BatchGetSecretValue") }` (threshold ~50 / 5 min) |
| Persistence | `{ ($.eventName = "CreateUser") \|\| ($.eventName = "CreateAccessKey") \|\| ($.eventName = "CreateLoginProfile") \|\| ($.eventName = "UpdateAssumeRolePolicy") }` |
| Admin policy attach | `{ ($.eventName = "Attach*Policy") && ($.requestParameters.policyArn = "*AdministratorAccess") }` |
| Snapshot / AMI shared | `{ ($.eventName = "ModifySnapshotAttribute") \|\| ($.eventName = "ModifyImageAttribute") \|\| ($.eventName = "ModifyDBSnapshotAttribute") }` |
| Logging tampered | `{ ($.eventName = "StopLogging") \|\| ($.eventName = "DeleteTrail") \|\| ($.eventName = "DeleteFlowLogs") \|\| ($.eventName = "LeaveOrganization") }` |

> `art*x*` intentionally matches both `artex-…` and `artx…`; it can also match names like `artifax` - review hits.

## C. EventBridge (real-time, no CloudWatch Logs needed)
```json
{
  "detail-type": ["AWS API Call via CloudTrail"],
  "$or": [
    { "detail": { "userAgent": [{ "wildcard": "*artex*" }, { "wildcard": "*artx*" }, { "wildcard": "*ARTeX*" }] } },
    { "detail": { "userIdentity": { "arn": [{ "wildcard": "*:assumed-role/*/artx*" }, { "wildcard": "*:assumed-role/*/artex*" }] } } },
    { "detail": { "requestParameters": { "userName": [{ "prefix": { "equals-ignore-case": "artex" } }, { "prefix": { "equals-ignore-case": "artx" } }] } } }
  ]
}
```
IAM / STS events arrive on the **us-east-1** event bus.

## D. CLI one-liner (last 24 h, current account)
```bash
LG=aws-cloudtrail-logs-123456789012
QID=$(aws logs start-query --log-group-name "$LG" --start-time $(date -d '-24 hours' +%s) --end-time $(date +%s) \
  --query-string 'fields @timestamp, eventName, userIdentity.arn, sourceIPAddress, userAgent | filter userAgent like /(?i)(^|[ \/(])art(e)?x/ or userIdentity.arn like /(?i)\/art(e)?x/ or @message like /(?i)":"\/?art(e)?x/ | sort @timestamp desc | limit 200' \
  --query queryId --output text)
sleep 10; aws logs get-query-results --query-id "$QID"
```
(macOS: use `date -v-24H +%s`.)
