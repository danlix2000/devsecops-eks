#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard
aws sts get-caller-identity
aws eks describe-cluster-versions --version-status STANDARD_SUPPORT --query 'clusterVersions[].{Version:clusterVersion,StandardSupportEnds:endOfStandardSupportDate}' --output table
printf 'Project: %s | Region: %s | Account: %s (%s) | Profile: %s\n' "$PROJECT_NAME" "$AWS_REGION" "$AWS_ACCOUNT_ID" "$ACCOUNT_USE" "$AWS_PROFILE"
echo "No AWS resources changed."
