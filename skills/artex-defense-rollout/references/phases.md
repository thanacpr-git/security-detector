# ARTEX rollout phases — config, commands, warnings, gates

> Before any phase: read `references/risk-and-cost.md`. For the fastest low-risk path, follow `references/recommended-order.md` (Tier 1 → 2 → 3). ⛔ = can break deployments/traffic · 💲 = adds recurring cost.

Kit: `{{kit_path}}` · customer = `{{customer_name}}` · profile = `{{aws_profile}}` · regions = `{{regions}}`

## Phase 1 — DETECT (no blast radius)
**Switches:** `org.tfvars`: `security_admin_account_id`, `create_org_trail = true`, `alert_emails`, `sensitive_bucket_arns`; `scp_target_ids = []` (no SCPs yet).
`*-primary.tfvars`: `enable_posture = true`, `enable_ai_guard = true`, `enable_auto_containment = true`, `containment_dry_run = true`, `enable_waf = false`, `enable_dns_firewall = false`.
**Modules active:** guardduty, logging-org-trail (+CWL), cloudwatch-detections, detect-respond, posture, ai-guard, auto-containment (dry-run).
```bash
cd "{{kit_path}}"
export AWS_PROFILE={{aws_profile}}
./deploy.sh {{customer_name}} plan org-management   && ./deploy.sh {{customer_name}} apply org-management
./deploy.sh {{customer_name}} plan security-admin   && ./deploy.sh {{customer_name}} apply security-admin
./deploy.sh {{customer_name}} plan account-baseline   # review, then apply
```
**⚠ Warnings (see references/risk-and-cost.md):**
- 💲 **Biggest cost of the whole rollout.** GuardDuty (all plans, Runtime Monitoring per vCPU, malware scans), org trail (2nd copy of management events if Control Tower already has a trail, S3 data events, CloudWatch Logs ingestion), Security Hub (+ AWS Config needed), Inspector, Access Analyzer unused access — all × accounts × Regions. Agree a cost estimate with the customer first; start `sensitive_bucket_arns` with only the truly sensitive buckets.
- ⚠ Apply fails if GuardDuty / Security Hub / Inspector are already enabled → import them or skip the module. Don't create a second org trail if Control Tower has one — set `create_org_trail = false` and point detections at the existing log group.
- ⛔ No break risk to workloads in this phase.

**Gate:**
- [ ] `aws guardduty list-detectors` returns an ID in every Region in scope; org config `autoEnableOrganizationMembers = ALL`
- [ ] Protection plans enabled: `aws guardduty get-detector --detector-id <id> --query 'Features[].[Name,Status]'`
- [ ] Org trail `IsLogging = true`, multi-Region, delivering to CloudWatch Logs
- [ ] 12 alarms `aof-*` exist; saved queries under `AOF-ARTEX/` exist
- [ ] SNS subscription confirmed by the customer's SOC
- [ ] `validate/artex-selftest.sh <region>` (sandbox) → alarm `aof-ArtexUserAgent` + `aof-ArtexResourceName` fire within 15 min, dry-run containment email received

## Phase 2 — HUNT (look for existing compromise)
**Switches:** none.
```bash
AWS_PROFILE=<each account> ./hunting/artex-sweep.sh "{{regions}}" > customers/{{customer_name}}/hunt-$(date +%F)-<acct>.txt
```
Run Athena `hunting/athena-artex-hunt.sql` (from 2026-08-01) and Logs Insights `AOF-ARTEX/01..11`.
**⚠ Warnings:** read-only — no break risk, no new cost (Athena charges per TB scanned: always add partition filters).

**Gate:**
- [ ] Sweep run in every account; output saved in the customer folder
- [ ] No artex/artx resources, sessions or user agents (except self-test)
- [ ] Every IAM user with an active access key listed with an owner and a plan (remove / scope / rotate)
- [ ] Every instance with `HttpTokens = optional` (IMDSv1) listed with an owner
- [ ] GuardDuty High/Critical findings triaged
**If a real hit:** STOP. Contain the credential (deactivate key / revoke role sessions) → find everything the principal created → check access that outlasts the credential (users, roles, trust, Lambda code, SSH keys, EKS/ECS) → rotate every secret it could read → scope data reached → close the door. Offer AWS CIRT via Support / SHIP.

## Phase 3 — COUNT / ALERT (observe the edge)
**Switches:** `enable_waf = true`, `waf_resource_arns = [...]`, `waf_count_only = true`; `enable_dns_firewall = true`, `dns_managed_domain_list_ids = [...]`, `dns_firewall_action = "ALERT"`; `enable_network_logging = true`, `vpc_ids`, `central_log_bucket_arn`.
DNS list IDs: `aws route53resolver list-firewall-domain-lists --query "FirewallDomainLists[?ManagedOwnerName=='Route 53 Resolver DNS Firewall'].[Name,Id]"`
Network Firewall (optional): `network-firewall-policy` module with `allowed_egress_domains`, attach to the inspection firewall.
**⚠ Warnings:**
- 💲 WAF (per web ACL, per rule, per million requests), Bot Control targeted (**high** — extra per request), DNS Firewall (per query + per domain), Flow Logs ALL at 60 s + Resolver query logs (per GB), Network Firewall (**high** — hourly per endpoint per AZ even idle + per GB). Size the traffic first.
- ⛔ COUNT/ALERT mode itself breaks nothing. The **switch to BLOCK** can: WAF false positives, the rate limit hitting users behind one NAT, DNS FW blocking legit domains, Network Firewall deny-by-default dropping patches/package repos/SaaS. Get explicit customer sign-off and keep the rollback line ready.

**Gate (after 7–14 days):**
- [ ] WAF logs reviewed: count matches per rule; no legitimate traffic would be blocked (or exclusions added)
- [ ] DNS Firewall ALERT hits reviewed; allowlist built for legitimate domains
- [ ] VPC Flow Logs + Resolver query logs arriving
- [ ] Customer approves switching to BLOCK → set `waf_count_only = false`, `dns_firewall_action = "BLOCK"`, apply

## Phase 4 — PREVENT (close the doors)
**Switches:** `ec2-baseline` already applies IMDSv2 default for NEW instances — first fix existing IMDSv1 instances:
`aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-put-response-hop-limit 1` (2 for containers).
`org.tfvars`: `scp_target_ids = ["ou-<sandbox>"]`, `scp_exempt_principal_arns` incl. pipeline roles, `bedrock_mode` (`deny_all` if unused).
```bash
./deploy.sh {{customer_name}} plan org-management && ./deploy.sh {{customer_name}} apply org-management
```
**⚠ Warnings — highest break risk to deployments:**
- ⛔ `aof-require-imdsv2`: any `RunInstances` without `HttpTokens=required` fails — old launch templates, ASGs, Beanstalk, EMR/Batch configs, vendor tools. Run the IMDSv1 pre-checks first.
- ⛔ `aof-deny-iam-user-keys`: pipelines/vendors/SES SMTP/on-prem jobs that create IAM users or keys fail. Use the credential report pre-check and exempt or migrate first.
- ⛔ `aof-protect-security-logging`: Control Tower or other IaC that updates trails/flow logs/GuardDuty fails unless its role is in `scp_exempt_principal_arns`.
- ⛔ `bedrock_mode = deny_all`: only for OUs where Bedrock has zero invocations.
- ⛔ IMDSv2 account default + `imds_hop_limit = 1`: new containers-on-EC2 lose IMDS → use 2 there. S3 account BPA: public buckets return 403.
- 💲 none (SCPs and account defaults are free).

**Gate:**
- [ ] No running instances with IMDSv1 (`describe-instances --filters Name=metadata-options.http-tokens,Values=optional` empty)
- [ ] SCPs on sandbox OU for 1 week: pipelines deploy, no unexpected AccessDenied (Logs Insights `AOF-ARTEX/04`)
- [ ] Long-lived IAM user keys removed or justified (from Hunt list)
- [ ] Access Analyzer unused-access findings reviewed; top over-privileged roles trimmed
- [ ] Then widen `scp_target_ids` OU by OU (non-prod → prod)

## Phase 5 — PERIMETER (highest risk, last)
**Prereqs:** VPC endpoints for every AWS API instances call; approved public entry points known.
**Switches:** `enable_instance_credential_perimeter = true` (sandbox OU first); `vpc_block_public_access_mode = "block-ingress"` with exclusions.
**⚠ Warnings — can cause outages:**
- ⛔ **Instance-credential perimeter SCP**: every instance-role API call that doesn't arrive through a VPC endpoint is denied (calls via NAT/internet break). 💲 Needs interface VPC endpoints for each AWS API used — hourly per endpoint per AZ + per GB.
- ⛔ **VPC Block Public Access**: cuts internet-gateway traffic — public ALBs/NLBs/EC2 go dark; `block-bidirectional` also cuts NAT egress. Add exclusions for every approved entry point before enabling; keep the rollback command open.

**Gate:**
- [ ] Sandbox workloads run 1 week with no AccessDenied from instance roles
- [ ] GuardDuty `InstanceCredentialExfiltration` now results in AccessDenied for the attacker path
- [ ] VPC BPA exclusions cover CloudFront/ALB entry points; no outage

## Phase 6 — ACTIVE DEFENSE (machine-speed response)
**Switches:** `containment_dry_run = false` (after reviewing ≥1 week of "would …" messages); `enable_deception = true` (encrypted remote state required).
**⚠ Warnings:**
- ⛔ **Live containment** can cause an outage on a false positive: deactivating a prod key, revoking sessions on a **shared** role (hits every instance using it), or isolating a prod instance. Keep `protected_principals` complete and dry-run ≥ 1 week.
- 💲 Low: Lambda, EBS forensic snapshots on each isolation (storage), Secrets Manager secret for the honeytoken.
- ⚠ Honeytoken needs the key-creation SCP exemption for the deploy role and shows as an IAM-user finding in Security Hub — suppress it with a note.

**Gate:**
- [ ] Protected principals list reviewed with the customer
- [ ] Self-test in sandbox: containment deactivates a test key / revokes test role sessions; quarantine SG isolates a test instance
- [ ] Honeytoken test: using the planted key triggers `aof-HoneytokenUsed`
- [ ] IR runbook updated with the containment Lambda behavior; GuardDuty Custom Detection Rules moved from dry-run to live where volume is OK
- [ ] Optional: enable Continuum for threats / penetration testing in the console

## ROLLOUT-STATUS.md template
```markdown
# ARTEX defense rollout — <customer>
| # | Phase | Status | Date | Approved by | Evidence |
|---|---|---|---|---|---|
| 1 | Detect | not started | | | |
| 2 | Hunt | not started | | | |
| 3 | Count/Alert | not started | | | |
| 4 | Prevent | not started | | | |
| 5 | Perimeter | not started | | | |
| 6 | Active defense | not started | | | |

## Notes / open items
```
