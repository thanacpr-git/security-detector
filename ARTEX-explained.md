# ARTEX / Agentic Offensive Frameworks - quick brief
Source: AWS Security Blog, "How to detect and defend against ARTEX AI agent activity in your AWS environment" (18 Dec 2026)
https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/

## 1. What it is
An orchestrator drives a planner agent + worker agents that run offensive tools 24x7. ARTEX is one of 11+ AOFs
(Cairn, CyberStrike, HexStrike, PentAGI, RedAmon, RedCell, ScopeWeaver, Strix, Xalgorix...). No new techniques -
just speed (minutes), persistence (weeks) and cost (~$25/target).

## 2. Impact on AWS
Ways in (AWS CIRT since Aug 2026): exposed long-lived IAM keys (~half), IMDSv1 instance creds via SSRF/RCE (~a third),
unpatched internet-facing apps (rest, growing). Then: one over-privileged role -> whole account; snapshot/AMI/S3 exfil;
RDS takeover; Lambda/SSM code execution; Bedrock LLMjacking; logging disabled.

## 3. Pattern
Access -> fast discovery (GetCallerIdentity + List*/Describe* + AccessDenied burst) -> secret harvesting ->
persistence/priv-esc (CreateUser, CreateAccessKey, trust policy, admin attach) -> lateral (SSH key push) ->
execution (UpdateFunctionCode, SendCommand, user data) -> exfil (share snapshots/AMIs, bucket policy) -> LLMjacking -> evasion.
IoCs: names starting artex/artx, session names artx*, user agents artex/1.0, ARTEX-worker/1.0, Mozilla/5.0 ARTeX.

## 4. Contents of this folder
- artex-explainer.mp4 - 73 s explainer video
- artex-defense-iac/ (+ .zip) - Terraform kit: 14 modules, 3 stacks, multi-customer deploy.sh
- artex-defense-iac/cloudwatch/ARTEX-CloudWatch-Search-Patterns.md - CloudWatch search cheat-sheet
