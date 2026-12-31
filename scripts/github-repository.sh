#!/usr/bin/env bash
# Protect the main branch and the release environment of the GitHub repository. This script can be repeated safely.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; need gh; need jq
[[ "${CONFIRM_REPOSITORY:-}" == "${GITHUB_REPOSITORY:?}" ]] || die "Set CONFIRM_REPOSITORY=$GITHUB_REPOSITORY after reviewing the target"
# Authors cannot approve their own pull requests, so a single maintainer needs 0 approvals.
[[ "${REVIEWS:?Set the number of required approvals}" =~ ^[0-6]$ ]] || die "REVIEWS must be a number from 0 to 6"
[[ "${REVIEWER_ID:-}" =~ ^[0-9]*$ ]] || die "REVIEWER_ID must be a numeric GitHub account ID"
api="repos/$GITHUB_REPOSITORY"
gh api "$api" >/dev/null || die "Cannot read $GITHUB_REPOSITORY. Create the repository first."
gh api "$api/branches/main" >/dev/null || die "Push the main branch first"

# Workflows receive a read-only token unless a job requests more.
gh api --method PUT "$api/actions/permissions/workflow" -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
if [[ "$(gh api "$api" --jq .visibility)" == public ]]; then
  jq -n '{security_and_analysis:{secret_scanning:{status:"enabled"},secret_scanning_push_protection:{status:"enabled"}}}' |
    gh api --method PATCH "$api" --input - >/dev/null
fi

# An update without reviewers would remove existing ones.
if [[ -z "${REVIEWER_ID:-}" ]] && environment="$(gh api "$api/environments/release" 2>/dev/null)" &&
  jq -e 'any(.protection_rules[]?; .type=="required_reviewers")' <<<"$environment" >/dev/null; then
  die "The release environment has a required reviewer. Set REVIEWER_ID to keep one."
fi
jq -n --arg reviewer "${REVIEWER_ID:-}" '{deployment_branch_policy:{protected_branches:false,custom_branch_policies:true}} +
  if $reviewer == "" then {} else {prevent_self_review:true,reviewers:[{type:"User",id:($reviewer | tonumber)}]} end' |
  gh api --method PUT "$api/environments/release" --input - >/dev/null
branches="$(gh api "$api/environments/release/deployment-branch-policies" --jq '[.branch_policies[] | "\(.type):\(.name)"] | sort | join(" ")')"
case "$branches" in
  "") gh api --method POST "$api/environments/release/deployment-branch-policies" -f name=main -f type=branch >/dev/null;;
  branch:main) ;;
  *) die "The release environment allows other references: $branches";;
esac

# Only GitHub Actions, which has the app ID 15368, can report the required check.
jq -n --argjson reviews "$REVIEWS" '{required_status_checks:{strict:true,checks:[{context:"checks",app_id:15368}]},
  enforce_admins:true,required_pull_request_reviews:{required_approving_review_count:$reviews,dismiss_stale_reviews:true},
  restrictions:null,allow_force_pushes:false,allow_deletions:false}' |
  gh api --method PUT "$api/branches/main/protection" --input - >/dev/null
gh api "$api/branches/main/protection" | jq -e --argjson reviews "$REVIEWS" '
  {checks:[.required_status_checks.checks[].context],strict:.required_status_checks.strict,administrators:.enforce_admins.enabled,
   approvals:.required_pull_request_reviews.required_approving_review_count,force_pushes:.allow_force_pushes.enabled,deletions:.allow_deletions.enabled} |
  select(. == {checks:["checks"],strict:true,administrators:true,approvals:$reviews,force_pushes:false,deletions:false})' ||
  die "GitHub reports different branch protection"
echo "GitHub protects main and the release environment."
