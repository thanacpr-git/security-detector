#!/usr/bin/env bash
# SAFE attack simulation: emits ARTEX-like indicators so you can prove detections fire.
# Creates and immediately deletes harmless resources. Run in a NON-PROD account first and
# tell your SOC beforehand. Usage:
#   AWS_PROFILE=customer-sandbox ./artex-selftest.sh ap-southeast-1 [role-arn-to-assume]
set -euo pipefail
REGION="${1:?region}"; ROLE_ARN="${2:-}"; TS=$(date +%s)
echo "== 1) ARTEX user agent (AWS CLI v2 appends app/<id> to the user agent)"
AWS_SDK_UA_APP_ID="artex-verify-selftest" aws sts get-caller-identity --region "$REGION" >/dev/null && echo "sent"

echo "== 2) Resource named artex-* (SQS queue, created and deleted)"
Q=$(aws sqs create-queue --region "$REGION" --queue-name "artex-selftest-$TS" --query QueueUrl --output text)
aws sqs delete-queue --region "$REGION" --queue-url "$Q" && echo "created+deleted $Q"

if [[ -n "$ROLE_ARN" ]]; then
  echo "== 3) Role session name artx-*"
  aws sts assume-role --role-arn "$ROLE_ARN" --role-session-name "artx-selftest-$TS" --query 'AssumedRoleUser.Arn' --output text
fi

echo "== 4) Discovery burst (read-only AccessDenied noise is NOT generated; only harmless List calls)"
for s in "iam list-roles" "s3api list-buckets" "ec2 describe-instances" "lambda list-functions" "secretsmanager list-secrets"; do
  AWS_SDK_UA_APP_ID="artex-verify-selftest" aws $s --region "$REGION" --max-items 1 >/dev/null 2>&1 || true
done

cat <<EOF

Expected within ~5-15 min (CloudTrail delivery delay):
  - CloudWatch alarms: aof-ArtexUserAgent, aof-ArtexResourceName${ROLE_ARN:+, aof-ArtexSessionName}
  - EventBridge -> SNS email: aof-artex-naming-ioc
  - auto-containment (DRY_RUN): SNS "would revoke_role_sessions ..." for the assumed role
  - Logs Insights saved queries AOF-ARTEX/01..03 return these events
Honeytoken test (optional): aws secretsmanager get-secret-value --secret-id prod/backup/aws-admin-credentials
  then configure the returned key in a throwaway profile and run 'aws sts get-caller-identity' -> aof-HoneytokenUsed
EOF
