---
name: artex-defense-rollout
display_name: ARTEX Defense Rollout
description: "Walk a customer's AWS organization through the ARTEX / agentic-attack defense rollout one gated phase at a time (Detect, Hunt, Count, Prevent, Perimeter, Active defense) using the artex-defense-iac Terraform kit, and track progress in a per-customer status file. Use when the user says 'artex defense rollout', 'next ARTEX phase for <customer>', 'roll out the ARTEX kit', 'move <customer> to prevent / count mode', 'where is <customer> in the ARTEX rollout', or asks how to deploy the agentic-attack defenses safely."
icon: "🛡️"
trigger: artex defense rollout
inputs:
  - name: kit_path
    description: "Path to the artex-defense-iac Terraform kit root (the folder with deploy.sh, modules/, stacks/, customers/). Ask the user if not given."
    type: path
    required: true
  - name: customer_name
    description: "Customer folder name under artex-defense-iac/customers/ (e.g. acme). Created from example-customer if missing."
    type: string
    required: true
  - name: phase
    description: "Phase to work on: status | detect | hunt | count | prevent | perimeter | active-defense. 'status' (default) reads the tracker and recommends the next phase."
    type: string
    default: status
  - name: aws_profile
    description: "AWS CLI profile the user runs commands with (management or security tooling account)."
    type: string
    default: default
  - name: regions
    description: "Space-separated Regions in scope for this customer. us-east-1 is always added for IAM/STS events."
    type: string
    required: true
tools: [file_read, folder_list, folder_create, file_copy, run_python, run_python_with_write, run_python_on_device_with_write, open_in_session_tab, url_fetch]
---

## Overview
Guides a TAM through rolling out the ARTEX defense kit (`{{kit_path}}`) for one customer, in a fixed order that never surprises production: **Detect → Hunt → Count → Prevent → Perimeter → Active defense**. Each phase edits the customer's tfvars, gives the exact commands to run, and has an exit gate that must pass before the next phase. Progress lives in `{{kit_path}}/customers/{{customer_name}}/ROLLOUT-STATUS.md`, so the skill can be resumed in any later chat.

The order matters because the first phases only observe (no blast radius), and the later ones block traffic or API calls. Skipping ahead is how pipelines break.

Kit root: `{{kit_path}}`. If it is on a connected device, use the device's file-tool path form when reading or writing it, and the bare path in on-device code. Phase details, commands and gates: `references/phases.md`. Quick wins in order (high impact, low break risk): `references/recommended-order.md`. What can break and what costs money: `references/risk-and-cost.md` (both in this skill folder).

> **⚠ Warning — read before Prevent / Perimeter / blocking modes.** These switches can **break deployments or live traffic**: `aof-require-imdsv2`, `aof-deny-iam-user-keys`, `aof-protect-security-logging`, `bedrock_mode = deny_all`, `enable_instance_credential_perimeter`, `vpc_block_public_access_mode`, `imds_hop_limit = 1`, S3 account Block Public Access, WAF/DNS Firewall in BLOCK, Network Firewall deny-by-default, and `containment_dry_run = false`.
> These add the **most recurring cost** (× accounts × Regions): GuardDuty protection plans + Runtime Monitoring, org trail S3 data events and a second management-event copy, CloudWatch Logs ingestion, VPC Flow Logs (ALL, 60 s), WAF Bot Control targeted, Network Firewall endpoints, interface VPC endpoints for the perimeter, Security Hub (+ AWS Config) and Inspector.

## Workflow

### Step 1: Load the customer and status
- **Mode**: `agentic`
- **Tool**: `folder_list`, `file_read`
- **Input**: `{{customer_name}}`, `{{phase}}`
- **Output**: The current tracker contents and the phase to work on
- **Validate**: `{{kit_path}}/customers/{{customer_name}}/` contains `targets.csv`, `backend.hcl` and tfvars
- **On failure**: If the folder is missing, copy `{{kit_path}}/customers/example-customer` to `{{kit_path}}/customers/{{customer_name}}` with `run_python_on_device_with_write`, then ask the user for account IDs (management, security admin, workload accounts), the state bucket and the alert email. Create `ROLLOUT-STATUS.md` from the template in `references/phases.md`.

If `{{phase}}` is `status`, show the tracker as a table and recommend the first phase whose gate isn't checked. For a new customer, or when the customer wants protection fast without outage risk, lead with **Tier 1** of `references/recommended-order.md` as the first sprint (then Tier 2), and keep Tier 3 items behind sandbox tests and sign-off. If the user asks for a phase whose previous gate isn't met, say which gate is open and ask before continuing — they may have a good reason (e.g. Prevent already done by Control Tower).

### Step 2: Warn, then prepare the phase configuration
- **Mode**: `agentic`
- **Tool**: `run_python_on_device_with_write`
- **Input**: The phase section of `references/phases.md` (incl. its ⚠ Warnings block), `references/risk-and-cost.md`, the customer tfvars, `{{regions}}`
- **Output**: Updated tfvars / targets.csv with only that phase's switches changed
- **Validate**: Re-read the changed files and show a short diff to the user
- **On failure**: Restore the previous file content and report what failed

Before changing anything, show the phase's **⚠ Warnings** block and the matching rows of the risk-and-cost matrix as a short table (switch · ⛔ break risk · 💲 cost driver · rollback). For any ⛔ or 💲 High item, run the pre-checks from `risk-and-cost.md`, ask for the volume that drives the cost (events, GB, requests, AZs) and get an explicit yes from the user on a decision card. Don't quote prices from memory — point to the AWS Pricing Calculator. The point is that the customer hears about outages and bills from the TAM before they see them.

Change only the variables the phase lists. Make sure every Region in `{{regions}}` plus us-east-1 has a row in `targets.csv`, because IAM and STS events only reach EventBridge in us-east-1.

### Step 3: Give the run commands
- **Mode**: `agentic`
- **Input**: Phase commands from `references/phases.md`, `{{customer_name}}`, `{{aws_profile}}`
- **Output**: A copy-paste command block for the user's terminal
- **Validate**: Commands always run `plan` before `apply`
- **On failure**: n/a

Terraform runs in the user's terminal, not from here. Always `plan` first and ask the user to paste or save the plan summary (`Plan: X to add, Y to change, Z to destroy`). Treat any `destroy` of existing customer resources as a stop: ask before apply.

### Step 4: Check the exit gate
- **Mode**: `agentic`
- **Tool**: `file_read`, `run_python`
- **Input**: Plan/apply output or CLI output the user pastes or saves into the customer folder; the phase gate list
- **Output**: Each gate item marked pass / fail with evidence
- **Validate**: Every gate item has evidence (command output, alarm name, finding count)
- **On failure**: List the failing items with the fix, and keep the phase open

Gates are the point of the skill: they prove the phase works before the next one adds risk. For Hunt, any real ARTEX hit (artex/artx name, session name or user agent that isn't the self-test) stops the rollout and switches to the incident response steps in `references/phases.md`.

### Step 5: Update the tracker
- **Mode**: `deterministic`
- **Tool**: `run_python_on_device_with_write`
- **Input**: Gate results, date (user's timezone), who approved
- **Output**: Updated `{{kit_path}}/customers/{{customer_name}}/ROLLOUT-STATUS.md`
- **Validate**: Re-read the file; the phase row shows status, date and evidence
- **On failure**: Show the intended row in chat so the user can paste it

Then open the tracker with `open_in_session_tab` (copy it to the workspace first) and offer the next phase as a decision card.

## Output
- Updated customer tfvars and `targets.csv` for the phase
- A command block to run (plan → review → apply)
- A gate checklist with pass/fail and evidence
- `{{kit_path}}/customers/{{customer_name}}/ROLLOUT-STATUS.md` showing every phase, its status, date and evidence

## Lessons Learned

### Do
- Start with the Tier 1 quick wins: GuardDuty everywhere, IoC alerts, hunt, remove unused keys, IMDSv2 default for new instances (hop 2), block public snapshot/AMI sharing, Bedrock logging and API-key SCP. They close most of what ARTEX used with almost no break risk.
- Keep WAF `waf_count_only = true` and DNS Firewall `ALERT` for 1–2 weeks before blocking; check WAF logs for false positives on login and API paths first.
- Attach SCPs to a sandbox OU first and confirm the pipeline and break-glass roles are in `scp_exempt_principal_arns`.
- Run `validate/artex-selftest.sh` in a non-prod account after Detect, and tell the SOC beforehand so it isn't treated as a real incident.
- Keep `containment_dry_run = true` for at least a week and review every "would …" SNS message before going live.
- Use an encrypted remote state backend before enabling `deception`, because the honeytoken secret ends up in state.

### Don't
- Don't flip a ⛔ switch or a 💲 High feature without showing the warning table and getting a yes — these are the changes that cause outages and surprise bills.
- Don't enable a second org trail when Control Tower already has one: it doubles management-event charges.
- Don't enable `enable_instance_credential_perimeter` or VPC Block Public Access before VPC endpoints and approved public entry points (exclusions) exist — they cut off legitimate traffic.
- Don't treat "no ARTEX names found" as proof the account is clean; operators can rename. Behavior findings (GuardDuty, discovery bursts) still matter.
- Don't run `apply` with `-auto-approve` on a customer's production account without a reviewed plan.

### Common Failures
- GuardDuty org config fails: delegated admin not set in that Region → run the `org-management` stack for that Region first.
- `aws_guardduty_detector` already exists: the account already has a detector → `terraform import` it, or set `in_organization = true`.
- Cost Anomaly monitor error "only one SERVICE monitor" → set `create_anomaly_monitor = false`.
- Managed rule group / DNS list not found → names and IDs differ per Region; look them up with the CLI commands in each module.
- CloudWatch alarms never fire for IAM events → the baseline isn't deployed in us-east-1.

### When to Ask the User
- Before any ⛔ (break risk) or 💲 High (cost) switch from `references/risk-and-cost.md`, with the pre-check results and rollback line.
- Account IDs, OUs to target, the state bucket and alert emails.
- Before moving from COUNT/ALERT to BLOCK, from dry-run to live containment, and before attaching SCPs beyond the test OU.
- Whenever a plan shows `destroy` or `replace` of an existing resource.
- When Hunt finds a real hit: confirm whether to stop the rollout and start incident response.
