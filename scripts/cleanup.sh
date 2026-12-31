#!/usr/bin/env bash
# Preview or delete the AWS resources of this project. A deletion accepts only the reviewed and unchanged plan.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
usage="Usage: cleanup.sh --scope cluster|full [--preview|--delete]"
scope=""; mode=--preview
while (($#)); do
  case "$1" in
    --scope) scope="${2:-}"; shift 2 || die "$usage";;
    --preview|--delete) mode="$1"; shift;;
    *) die "$usage";;
  esac
done
[[ "$scope" == cluster || "$scope" == full ]] || die "$usage"
load_config
if [[ "$mode" == --delete ]]; then
  confirm_account
  [[ "${CONFIRM_DELETE:-}" == "$PROJECT_NAME" ]] || die "Set CONFIRM_DELETE=$PROJECT_NAME"
  [[ -n "${CONFIRM_PLAN:-}" ]] || die "Review --preview and confirm its plan digest"
fi
aws_guard
plan="$(ownership plan "$scope")"
read -r label fingerprint <<<"$plan"
[[ "$label" == CONFIRM_PLAN && "$fingerprint" =~ ^[0-9a-f]{64}$ ]] || die "Invalid cleanup plan"
printf 'Account %s (%s), profile %s, region %s, project %s, scope %s\n%s\n' \
  "$AWS_ACCOUNT_ID" "$ACCOUNT_USE" "$AWS_PROFILE" "$AWS_REGION" "$PROJECT_NAME" "$scope" "$plan"
if [[ "$mode" == --delete && "$CONFIRM_PLAN" != "$fingerprint" ]]; then die "Cleanup plan changed. Review --preview again."; fi
if [[ "$plan" == *$'\napp-repo '* ]]; then
  # The deletion of the repository also removes every signature, SBOM and attestation.
  if ! ownership evidence; then
    advice="Run scripts/export-release-evidence.sh first, or set DISCARD_RELEASE_EVIDENCE=yes to lose the release evidence"
    [[ "$mode" == --preview || "${DISCARD_RELEASE_EVIDENCE:-}" == yes ]] || die "$advice"
    echo "WARNING: $advice" >&2
  fi
fi
if [[ "$mode" == --preview ]]; then
  if [[ "$scope" == cluster ]]; then
    echo "This scope keeps the releases, the signing key, the publishing role and the alerts."
  else
    echo "This scope deletes all releases. AWS deletes the signing key after a waiting period of seven days."
    if [[ "$ACCOUNT_USE" == shared ]]; then
      echo "Cleanup never changes the GitHub OIDC provider in a shared account."
      echo "It restores the registry scan type only if this project changed it and no other repository exists in the region."
    else
      echo "The plan contains the GitHub OIDC provider only with DELETE_OIDC_PROVIDER=yes."
    fi
  fi
  echo "Read-only preview. Review every target before the deletion."
  exit 0
fi
while read -r kind target; do
  [[ "$kind" != CONFIRM_PLAN ]] || continue
  verified="$(ownership check "$kind")"
  [[ "$verified" == "$target" ]] || die "Resource identity changed"
  case "$kind" in
    cluster)
      need eksctl
      # EKS drains the managed workers and terminates them after five minutes even if a disruption budget blocks an eviction.
      eksctl delete cluster --name "$PROJECT_NAME" --region "$AWS_REGION" --wait
      rm -f "$KUBECONFIG";;
    kyverno-iam) aws iam delete-policy --policy-arn "$target";;
    rule)
      aws events remove-targets --rule "$RULE_NAME" --ids SecurityAlerts | jq -e '.FailedEntryCount==0'
      aws events delete-rule --name "$RULE_NAME";;
    topic)
      # SNS deletes the subscriptions of a deleted topic later, so remove each confirmed subscription first.
      subscriptions="$(aws sns list-subscriptions-by-topic --topic-arn "$target" | jq -r '.Subscriptions[].SubscriptionArn')"
      while read -r subscription; do
        if [[ "$subscription" == "$target":* ]]; then aws sns unsubscribe --subscription-arn "$subscription"; fi
      done <<<"$subscriptions"
      aws sns delete-topic --topic-arn "$target";;
    scanning)
      restored(){ aws ecr get-registry-scanning-configuration | jq -e --slurpfile previous "$STATE/previous-scanning.json" \
        '.scanningConfiguration | [.scanType, .rules // []] == ($previous[0] | [.scanType, .rules // []])' >/dev/null; }
      if jq -e 'any(.accounts[]; .resourceState.ecr.status=="DISABLED")' "$STATE/previous-inspector.json" >/dev/null; then
        # Deactivation returns the registry to basic scanning and keeps the rules.
        aws inspector2 disable --resource-types ECR
        for ((attempt=1; attempt<=60; attempt++)); do if restored; then break; fi; sleep "${POLL_SECONDS:-5}"; done
      fi
      if ! restored; then
        type="$(jq -er .scanType "$STATE/previous-scanning.json")"
        rules="$(jq -c '.rules // []' "$STATE/previous-scanning.json")"
        aws ecr put-registry-scanning-configuration --scan-type "$type" --rules "$rules"
      fi
      touch "$STATE/scanning.restored"; continue;;
    role)
      aws iam delete-role-policy --role-name "$ROLE_NAME" --policy-name PublishAndSign
      aws iam delete-role --role-name "$ROLE_NAME";;
    app-repo)
      aws ecr delete-repository --repository-name "${target#*:repository/}" --force;;
    oidc-provider) aws iam delete-open-id-connect-provider --open-id-connect-provider-arn "$target";;
    key-alias) aws kms delete-alias --alias-name "$target";;
    key)
      aws kms schedule-key-deletion --key-id "$target" --pending-window-in-days 7
      touch "$STATE/key.deletion-scheduled"; continue;;
    *) die "Unexpected cleanup target";;
  esac
  touch "$STATE/$kind.deleted"
done <<<"$plan"
echo "Every target of the plan is deleted or scheduled for deletion. Run scripts/verify-cleanup.sh --scope $scope."
