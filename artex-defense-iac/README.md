# AOF / ARTEX Defense Baseline (Terraform)

Turns the recommendations in the AWS Security Blog post *"How to detect and defend against ARTEX AI agent
activity in your AWS environment"* (18 Dec 2026) into reusable modules that can be deployed to many customers and accounts.

## Layout
```
modules/
  guardduty/               Detection: GuardDuty + every protection plan, org auto-enable, custom IP list
  org-guardrails/          Prevention: SCPs (no IAM user keys, IMDSv2 only, protect logging, Bedrock, instance-cred perimeter)
  ec2-baseline/            Prevention: IMDSv2 account default, EBS encryption, snapshot/AMI sharing block, VPC BPA, S3 BPA
  logging-org-trail/       Evidence: org CloudTrail, all Regions, S3 data events on sensitive buckets
  logging-network/         Evidence: VPC Flow Logs + Resolver query logs
  edge-waf/                Edge: WAF IP reputation (AOF IPs), Bot Control targeted, rate limit, ARTEX UA block
  dns-firewall/            Egress: DNS Firewall managed lists + DGA / tunneling detection
  network-firewall-policy/ Egress: deny-by-default + active threat defense + threat signatures
  posture/                 Exposure: Security Hub, Inspector, Access Analyzer (external + unused access)
  ai-guard/                LLMjacking: Bedrock invocation logging, Budget, Cost Anomaly Detection
  detect-respond/          Response: EventBridge -> SNS for GuardDuty High, ARTEX IoCs, high-risk APIs
  cloudwatch-detections/   NEW: 12 metric filters + alarms + 11 saved Logs Insights hunting queries (ARTEX patterns)
  auto-containment/        NEW: Lambda kill switch - deactivate key / revoke role sessions / quarantine EC2 (DRY_RUN default)
  deception/               NEW: honeytoken IAM user + planted secret/SSM param - any use = high-fidelity alert
stacks/
  org-management/          once per customer (management account)
  security-admin/          delegated security account, per Region
  account-baseline/        every workload account, per Region
customers/<name>/          targets.csv + tfvars + backend.hcl  (one folder per customer)
hunting/                   Athena queries + read-only CLI sweep
validate/artex-selftest.sh NEW: safe attack simulation that emits ARTEX indicators to prove detections fire
cloudwatch/                NEW: ARTEX CloudWatch search patterns cheat-sheet (Logs Insights, metric filters, EventBridge, CLI)
deploy.sh                  loops targets.csv -> one state file per customer/stack/account/region
```

## Quick start for a new customer
```bash
cp -r customers/example-customer customers/acme
# edit targets.csv, *.tfvars, backend.hcl (state bucket in the customer's security/tooling account)
./deploy.sh acme plan org-management
./deploy.sh acme apply org-management
./deploy.sh acme apply security-admin
./deploy.sh acme plan account-baseline      # review, then apply
```
The provider assumes `arn:aws:iam::<account>:role/<deploy_role_name>` (default `OrganizationAccountAccessRole`)
from wherever you run it (CI runner or a security tooling account).

## Safe rollout order
1. **Detect first (no blast radius):** guardduty, posture, logging, detect-respond, ai-guard.
2. **Hunt:** run `hunting/artex-sweep.sh` and the Athena queries.
3. **Edge in COUNT/ALERT mode:** WAF `count_only=true`, DNS Firewall `ALERT`; review for 1-2 weeks, then block.
4. **Prevent:** ec2-baseline IMDSv2 default, then SCPs on a test OU, then wider OUs.
5. **Last:** instance credential perimeter SCP and VPC Block Public Access (need VPC endpoints / exclusions).

## Blog recommendation -> module
| Blog recommendation | Module |
|---|---|
| GuardDuty in every account/Region + all plans, auto-enable | guardduty |
| Remove long-lived access keys (SCP) | org-guardrails |
| Require IMDSv2, hop limit 1, block RunInstances without IMDSv2 | ec2-baseline + org-guardrails |
| Keep instance creds inside VPC (aws:EC2InstanceSourceVPC / PrivateIPv4) | org-guardrails (`enable_instance_credential_perimeter`) |
| Deny Bedrock if unused / block long-lived Bedrock API keys | org-guardrails (`bedrock_mode`) |
| Bedrock invocation logging + Budgets + Cost Anomaly | ai-guard |
| Org trail all Regions, S3 data events, VPC Flow Logs | logging-org-trail, logging-network |
| Stop log tampering / leaving the org | org-guardrails (protect-security-logging) + detect-respond |
| WAF IP reputation, Bot Control, rate-based rules, logging | edge-waf |
| Network Firewall deny-by-default + active threat defense | network-firewall-policy |
| DNS Firewall managed lists + DGA/tunneling, query logs | dns-firewall, logging-network |
| VPC Block Public Access | ec2-baseline (`vpc_block_public_access_mode`) |
| Security Hub / Inspector / Access Analyzer unused access | posture |
| Hunt artex/artx names, session names, user agents | hunting/ + detect-respond |

## Not in code (do in console/API)
- GuardDuty **AI Protection** plan and **Custom Detection Rules** (start in dry-run, then live): add when your provider version supports them.
- **Continuum for threats** (gated preview) for automated containment; **Continuum for code / pen-testing**.
- AWS WAF **API Security / AI Security / ATP** managed groups: add names via `extra_managed_rule_groups` where available.
- Patching CI/CD, dev tools, CMS; moving admin UIs behind Verified Access/VPN; SSM Session Manager instead of SSH/RDP; IR plan.

## Caveats
- Validate on a sandbox account: `terraform init && terraform validate && terraform plan`.
- Managed rule group names (Network Firewall, DNS Firewall list IDs) differ per Region. Look them up with the CLI commands in each module.
- SCPs can break pipelines. Always set `exempt_principal_arns` and attach to a test OU first.
- Global IAM/STS events reach EventBridge in **us-east-1**, so deploy `account-baseline` there as well.

## Active defence add-ons (v2)
| Module | What it does | Safe default |
|---|---|---|
| cloudwatch-detections | Metric filters + alarms on the org/account trail, saved queries `AOF-ARTEX/*` | alarms only |
| auto-containment | GuardDuty credential/instance findings + ARTEX IoCs -> deactivate AKIA key, revoke role sessions (`AWSRevokeOlderSessions`), snapshot + quarantine EC2 | `dry_run = true` |
| deception | Deny-all honey IAM user, key planted in `prod/backup/aws-admin-credentials` and SSM | off (`enable_deception`) |
| validate/artex-selftest.sh | Creates/deletes `artex-selftest-*` SQS queue, ARTEX user agent, optional `artx-*` session | run in sandbox |

Proactive offensive testing that is not Terraform-able today: **AWS Continuum for penetration testing** (formerly AWS Security Agent)
and **Continuum for code vulnerabilities** - enable from the console and point them at the same apps you put behind `edge-waf`.
