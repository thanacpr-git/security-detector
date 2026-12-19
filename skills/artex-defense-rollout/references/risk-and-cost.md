# Risk & cost warnings — read before turning anything on

Legend: **⛔ BREAKS** = can stop deployments, pipelines or live traffic · **💲 COST** = adds recurring AWS charges · **⚠ CONFLICT** = clashes with something the customer may already have.
Cost lines name the *drivers*, not prices: check the service pricing page / AWS Pricing Calculator for the customer's Region and volume. Every per-account/per-Region charge is multiplied by **accounts × Regions** in `targets.csv`.

## Summary matrix
| Module / switch | Break risk | Cost impact | Main reason |
|---|---|---|---|
| org-guardrails `aof-require-imdsv2` | ⛔ High | none | Old launch templates / ASGs / AMIs / vendor tools launching with IMDSv1 fail `RunInstances` |
| org-guardrails `aof-deny-iam-user-keys` | ⛔ High | none | Pipelines, vendors, SES SMTP, on-prem jobs that create IAM users or keys fail |
| org-guardrails `aof-protect-security-logging` | ⛔ Medium | none | Blocks legit trail / flow log / GuardDuty changes (incl. Control Tower, other IaC) unless the role is exempt |
| org-guardrails `bedrock_mode = deny_all` | ⛔ High if Bedrock is used | none | Every Bedrock app in the target OU stops |
| org-guardrails `enable_instance_credential_perimeter` | ⛔ **Very high** | indirect (VPC endpoints) | Instance-role calls not coming through a VPC endpoint are denied — calls via NAT/internet break |
| ec2-baseline `vpc_block_public_access_mode` | ⛔ **Very high** | none | Cuts internet-gateway traffic: public ALBs/NLBs/EC2 go dark; `block-bidirectional` also kills NAT egress |
| ec2-baseline IMDSv2 default, `imds_hop_limit = 1` | ⛔ Medium | none | New instances: old SDKs using IMDSv1 fail; containers on EC2 (ECS bridge, EKS pods) need hop limit 2 |
| ec2-baseline S3 account Block Public Access | ⛔ Medium | none | Buckets served publicly by bucket policy/ACL (static sites, public assets) return 403 |
| ec2-baseline snapshot / AMI public-sharing block | ⛔ Low | none | Only breaks if the customer publishes public AMIs/snapshots (cross-account sharing still works) |
| ec2-baseline EBS encryption by default | ⛔ Low | small (KMS calls) | Launches from shared unencrypted snapshots / cross-account AMIs need KMS key grants |
| edge-waf `waf_count_only = false` | ⛔ Medium | 💲 Medium | False positives on login/API paths; rate limit (1,000 / 5 min / IP) hits users behind one NAT/corporate IP |
| edge-waf `enable_bot_control_targeted` | ⛔ Medium | 💲 **High** | Blocks monitoring / partner bots; charged per request on top of WAF |
| dns-firewall `action = BLOCK` (+ Advanced DGA/tunneling) | ⛔ Medium | 💲 Medium | Legit domains or CDN-style random names blocked; charged per query and per listed domain |
| network-firewall-policy (deny-by-default egress) | ⛔ **Very high** | 💲 **High** | Everything not allowlisted is dropped (OS patches, package repos, SaaS APIs); hourly charge per endpoint per AZ even when idle + per GB processed |
| auto-containment `containment_dry_run = false` | ⛔ **High** | low | A false positive deactivates a prod key or revokes a shared role's sessions (every instance using that role) or isolates an instance = outage |
| deception | ⚠ Low | low | Shows up as an IAM-user/unused-credential finding in Security Hub; needs the SCP exemption to create its key; secret in state |
| guardduty (all plans + Runtime Monitoring) | ⚠ apply fails if a detector exists | 💲 **High / variable** | Charged on analysed volume: CloudTrail/VPC/DNS events, S3 data events, EKS audit logs, Runtime Monitoring per vCPU, malware scans per GB |
| logging-org-trail | ⚠ duplicate of Control Tower / existing org trail | 💲 Medium–High | A *second* copy of management events is charged; S3 data events charged per event (busy buckets = large bills); CloudWatch Logs ingestion per GB |
| logging-network (Flow Logs ALL, 60 s, + Resolver query logs) | none | 💲 Medium–High | Charged per GB delivered; high-traffic VPCs generate a lot |
| cloudwatch-detections | none (alert noise) | 💲 Low | Per alarm and per custom metric — × accounts × Regions |
| posture (Security Hub + FSBP, Inspector, Access Analyzer unused) | ⚠ apply fails if already enabled | 💲 Medium | Security Hub per check + needs **AWS Config** recording (extra cost, not created by this kit); Inspector per instance / image / function; unused-access analyzer per role/user analysed |
| ai-guard | none | 💲 Low | Invocation-log storage in S3 (text can grow fast on busy Bedrock apps) |
| detect-respond | none | negligible | EventBridge rules + SNS |

## Rules the skill must follow
1. Before changing any switch marked ⛔ or 💲 High, show the matching rows above to the user and get an explicit "yes".
2. For 💲 items, ask for (or estimate with the customer) the volume that drives the price: events/month, GB of flow logs, WAF requests/month, firewall AZ count. Point to the AWS Pricing Calculator — don't quote prices from memory.
3. For ⛔ items, always roll out to a sandbox OU/account first and give a rollback line (below).
4. Check for ⚠ CONFLICT first: existing GuardDuty detector, Security Hub, org trail (Control Tower), Cost Anomaly SERVICE monitor, WAF on the same resource.

## Pre-checks (run before the phase)
```bash
# instances / launch templates still on IMDSv1
aws ec2 describe-instances --filters Name=metadata-options.http-tokens,Values=optional --query 'Reservations[].Instances[].InstanceId'
aws ec2 describe-launch-template-versions --versions '$Latest' --query "LaunchTemplateVersions[?LaunchTemplateData.MetadataOptions.HttpTokens!='required'].[LaunchTemplateName]"
# IAM users with active keys (who would break under the key SCP)
aws iam generate-credential-report >/dev/null; aws iam get-credential-report --query Content --output text | base64 -d | cut -d, -f1,9,14 | grep true
# Bedrock actually used? (any invocations in 30 days)
aws cloudwatch get-metric-statistics --namespace AWS/Bedrock --metric-name Invocations --start-time $(date -u -v-30d +%FT%TZ) --end-time $(date -u +%FT%TZ) --period 2592000 --statistics Sum
# existing org trail / Control Tower trail
aws cloudtrail describe-trails --query 'trailList[].[Name,IsOrganizationTrail,IsMultiRegionTrail]'
# public buckets that S3 BPA would close
aws s3api list-buckets --query 'Buckets[].Name' --output text | tr '\t' '\n' | while read b; do aws s3api get-bucket-policy-status --bucket "$b" --query "PolicyStatus.IsPublic" --output text 2>/dev/null | grep -q True && echo "PUBLIC: $b"; done
# internet-facing load balancers that VPC BPA would cut
aws elbv2 describe-load-balancers --query "LoadBalancers[?Scheme=='internet-facing'].[LoadBalancerName,VpcId]"
```
(Linux: `date -u -d '-30 days' +%FT%TZ`.)

## Rollback lines
| Change | Rollback |
|---|---|
| SCP breaks a pipeline | Add the role to `scp_exempt_principal_arns` and apply, or detach: `aws organizations detach-policy --policy-id <id> --target-id <ou>` |
| VPC BPA outage | `aws ec2 modify-vpc-block-public-access-options --internet-gateway-block-mode off` |
| WAF false positives | `waf_count_only = true` and apply (or set the single rule to count) |
| DNS Firewall blocks legit domain | `dns_firewall_action = "ALERT"` or add the domain to an ALLOW rule at a lower priority |
| Network Firewall drops needed egress | Add the domain to `allowed_egress_domains`; emergency: set `stateful_default_actions = ["aws:alert_established"]` |
| Containment hit prod | Re-activate key: `aws iam update-access-key --status Active ...`; delete inline policy `AWSRevokeOlderSessions` from the role; restore the instance's original security groups (listed in the SNS message) |
| Cost spike | Disable the plan/feature (`protection_plans`, `sensitive_bucket_arns`, `enable_network_logging`, `enable_bot_control_targeted`) and apply; check Cost Explorer by service next day |
