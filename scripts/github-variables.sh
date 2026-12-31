#!/usr/bin/env bash
# Configure the GitHub repository for releases from verified receipts. This script can be repeated safely.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; need gh
[[ "${CONFIRM_REPOSITORY:-}" == "${GITHUB_REPOSITORY:?}" ]] || die "Set CONFIRM_REPOSITORY=$GITHUB_REPOSITORY after reviewing the target"
for kind in app-repo key role; do ownership check "$kind" >/dev/null || die "Cannot verify $kind"; done
key_arn="$(jq -er .KeyMetadata.Arn "$STATE/key.json")"
role_arn="$(jq -er .Role.Arn "$STATE/github-role.json")"
role_id="$(jq -er .Role.RoleId "$STATE/github-role.json")"
# Logs of a public repository are public. GitHub masks secrets in them, so store account identifiers as secrets.
for pair in "AWS_ACCOUNT_ID=$AWS_ACCOUNT_ID" "KMS_KEY_ARN=$key_arn" "AWS_PUBLISH_ROLE_ARN=$role_arn" "AWS_PUBLISH_ROLE_ID=$role_id"; do
  gh secret set "${pair%%=*}" --body "${pair#*=}" --repo "$GITHUB_REPOSITORY"
done
for pair in "AWS_REGION=$AWS_REGION" "ECR_REPOSITORY=$APP_REPO"; do
  gh variable set "${pair%%=*}" --body "${pair#*=}" --repo "$GITHUB_REPOSITORY"
done
echo "GitHub secrets and variables configured. RELEASE_ENABLED is unchanged."
