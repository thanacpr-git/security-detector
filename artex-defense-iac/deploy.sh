#!/usr/bin/env bash
# Usage: ./deploy.sh <customer-folder> [plan|apply|destroy] [stack-filter]
# Loops over customers/<customer>/targets.csv and runs each stack per account/region
# with its own state key: <customer>/<stack>/<account>/<region>.tfstate
set -euo pipefail
CUSTOMER="${1:?customer folder name}"; ACTION="${2:-plan}"; FILTER="${3:-}"
ROOT="$(cd "$(dirname "$0")" && pwd)"; CDIR="$ROOT/customers/$CUSTOMER"

grep -v '^#' "$CDIR/targets.csv" | grep -v '^\s*$' | while IFS=, read -r STACK ACCOUNT REGION TFVARS; do
  [[ -n "$FILTER" && "$STACK" != "$FILTER" ]] && continue
  echo "==> [$CUSTOMER] $STACK  $ACCOUNT  $REGION  ($ACTION)"
  export TF_DATA_DIR="$ROOT/.terraform-cache/$CUSTOMER/$STACK/$ACCOUNT/$REGION"
  pushd "$ROOT/stacks/$STACK" >/dev/null
  terraform init -input=false -reconfigure \
    -backend-config="$CDIR/backend.hcl" \
    -backend-config="key=$CUSTOMER/$STACK/$ACCOUNT/$REGION.tfstate" >/dev/null
  ARGS=(-input=false -var "account_id=$ACCOUNT" -var "region=$REGION" -var-file="$CDIR/$TFVARS")
  case "$ACTION" in
    plan)    terraform plan "${ARGS[@]}" ;;
    apply)   terraform apply "${ARGS[@]}" -auto-approve ;;
    destroy) terraform destroy "${ARGS[@]}" ;;
  esac
  popd >/dev/null
done
