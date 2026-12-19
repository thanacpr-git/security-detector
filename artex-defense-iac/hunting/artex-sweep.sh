#!/usr/bin/env bash
# Read-only sweep of CURRENT resources for ARTEX naming IoCs + key exposure gaps.
# Usage: AWS_PROFILE=customer ./artex-sweep.sh "ap-southeast-1 us-east-1"
set -uo pipefail
REGIONS="${1:-$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)}"
P='^(artex|artx)'
echo "## IAM (global)"
aws iam list-users  --query 'Users[].UserName' --output text | tr '\t' '\n' | grep -Ei "$P" && echo "!! ARTEX IAM user"
aws iam list-roles  --query 'Roles[].RoleName' --output text | tr '\t' '\n' | grep -Ei "$P" && echo "!! ARTEX IAM role"
echo "-- IAM users with ACTIVE access keys (long-lived creds):"
for u in $(aws iam list-users --query 'Users[].UserName' --output text); do
  aws iam list-access-keys --user-name "$u" --query "AccessKeyMetadata[?Status=='Active'].[UserName,AccessKeyId,CreateDate]" --output text
done
echo "-- S3 buckets:"; aws s3api list-buckets --query 'Buckets[].Name' --output text | tr '\t' '\n' | grep -Ei "$P"

for R in $REGIONS; do
  echo "## $R"
  aws ec2 describe-key-pairs --region "$R" --query 'KeyPairs[].KeyName' --output text | tr '\t' '\n' | grep -Ei "$P"
  aws ec2 describe-security-groups --region "$R" --query 'SecurityGroups[].GroupName' --output text | tr '\t' '\n' | grep -Ei "$P"
  aws ec2 describe-instances --region "$R" --query "Reservations[].Instances[].Tags[?Key=='Name'].Value[]" --output text | tr '\t' '\n' | grep -Ei "$P"
  aws lambda list-functions --region "$R" --query 'Functions[].FunctionName' --output text | tr '\t' '\n' | grep -Ei "$P"
  aws sqs list-queues --region "$R" --query 'QueueUrls[]' --output text 2>/dev/null | tr '\t' '\n' | grep -Ei '/(artex|artx)'
  echo "-- Instances still allowing IMDSv1:"
  aws ec2 describe-instances --region "$R" --filters Name=metadata-options.http-tokens,Values=optional \
    --query 'Reservations[].Instances[].[InstanceId,State.Name]' --output text
  echo "-- GuardDuty detector:"; aws guardduty list-detectors --region "$R" --query 'DetectorIds' --output text
done
