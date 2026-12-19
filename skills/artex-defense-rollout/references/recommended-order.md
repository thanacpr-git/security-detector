# Recommended order — high impact, low break risk first

Use this when the customer wants protection fast but can't risk outages. Items are ordered by **(security impact ÷ break risk)**, using what the blog says agents actually used: exposed long-lived IAM keys (~½ of events), IMDSv1 instance credentials (~⅓), unpatched internet-facing apps, then persistence, exfiltration, LLMjacking and log tampering.

Scale: Impact **H/M/L** · Break ⛔ **None / Low / Med** · Cost 💲 **Free / Low / Med** · Effort = TAM + customer work.

## Tier 1 — do this week (no or very low break risk)
| # | Control (kit switch) | Closes / detects | Impact | Break | Cost | Why it's safe |
|---|---|---|---|---|---|---|
| 1 | **GuardDuty in every account + Region, org auto-enable** (`guardduty`, start with foundational + S3 + Runtime Monitoring on internet-facing workloads only) | All 3 doors + Extended Threat Detection attack sequences | H | None | Med | Read-only analysis of logs; add plans later as budget allows |
| 2 | **Alerts on ARTEX IoCs + high-risk APIs** (`detect-respond`) | artex/artx names, session names, user agents, key creation, snapshot sharing, StopLogging | H | None | Free | EventBridge → SNS only |
| 3 | **Hunt now** (`hunting/artex-sweep.sh`, Athena, Logs Insights) | Existing compromise | H | None | Low | Read-only |
| 4 | **Remove *unused* IAM user keys** (credential report: `access_key_last_used` > 90 days or never) | Door 1 (~½ of intrusions) | H | Low | Free | Unused keys can't break anything; deactivate first, delete after 2 weeks |
| 5 | **IMDSv2 account default for NEW instances, hop limit 2** (`ec2-baseline`, `imds_hop_limit = 2`) | Door 2 (~⅓) for everything launched from now on | H | Low | Free | Doesn't touch running instances; hop 2 keeps containers working |
| 6 | **Block public snapshot / AMI sharing** (`ec2-baseline`) | Exfiltration via public sharing | M | Low | Free | Cross-account (non-public) sharing still works |
| 7 | **Bedrock invocation logging + Bedrock budget + Cost Anomaly** (`ai-guard`) | LLMjacking visibility | M | None | Low | Logging/alerting only |
| 8 | **Block long-lived Bedrock API keys** (SCP `bedrock_mode = restrict_api_keys`) | LLMjacking persistence | M | Low | Free | Bedrock itself keeps working; only key creation is denied |

## Tier 2 — next 2–4 weeks (low risk after a quick check)
| # | Control | Closes / detects | Impact | Break | Cost | Pre-check |
|---|---|---|---|---|---|---|
| 9 | **Fix running IMDSv1 instances one by one** (`modify-instance-metadata-options --http-tokens required`) | Door 2 on existing fleet | H | Low* | Free | CloudWatch `MetadataNoToken` = 0 for 14 days on that instance → safe |
| 10 | **Protect-security-logging SCP** (`aof-protect-security-logging`, Control Tower/IaC roles exempt) | Defense evasion (StopLogging, DeleteFlowLogs, LeaveOrganization) | H | Low* | Free | List roles that manage trails/GuardDuty; add to `scp_exempt_principal_arns` |
| 11 | **CloudWatch detections + saved queries** (`cloudwatch-detections`) | Discovery bursts, secret harvesting, persistence | M | None | Low | Needs trail → CloudWatch Logs |
| 12 | **WAF: block only `AmazonIpReputationList`, rest in COUNT** (`edge-waf`) | Known AOF/ARTEX infrastructure at the edge | M | Low | Low–Med | Reputation list has very few false positives; review 7 days of count logs before blocking others |
| 13 | **DNS Firewall: BLOCK managed Malware + Botnet C2 lists; Advanced DGA/tunneling in ALERT** (`dns-firewall`) | C2 callbacks from compromised hosts | M | Low | Low–Med | Managed threat lists rarely hit legit domains |
| 14 | **IAM Access Analyzer external + unused access** (`posture`) | Over-privileged roles (single role → whole account) | M | None | Low–Med | Findings only; trimming permissions is a separate change |
| 15 | **Auto-containment in DRY_RUN** (`auto-containment`, `containment_dry_run = true`) | Machine-speed response readiness | M | None | Low | Notifies only |

\* Low after the pre-check passes.

## Tier 3 — hold back (high impact but real break risk) — only with sandbox + sign-off
| Control | Why wait |
|---|---|
| SCP `aof-require-imdsv2` | Old launch templates / ASGs / vendor AMIs fail — do after #9 shows zero IMDSv1 launches |
| SCP `aof-deny-iam-user-keys` | Pipelines / vendors / SES SMTP that create keys break — do after #4 and migrating active keys to roles |
| Live auto-containment | False positive = outage on a shared role |
| WAF full managed groups + Bot Control in BLOCK, rate limit | False positives; Bot Control is high cost |
| Network Firewall deny-by-default | Drops anything not allowlisted; high cost |
| Instance-credential perimeter SCP | Needs VPC endpoints for every API |
| VPC Block Public Access | Can cut public entry points |
| `bedrock_mode = deny_all` | Only where Bedrock has zero use |

## How the skill uses this
- When `phase = status` or a customer is new, show Tier 1 as the **recommended first sprint**, then Tier 2.
- Each item maps to the phase where it's switched on: #1–2, 7, 11, 15 → Detect · #3–4 → Hunt · #12–13 → Count (with the noted exceptions blocking early) · #5–6, 8–10 → Prevent (safe subset) · Tier 3 → Prevent (full) / Perimeter / Active defense.
- Tier 3 items still need the ⛔ warning table from `risk-and-cost.md` and an explicit yes.
