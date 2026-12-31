#!/usr/bin/env bash
# Check the GitHub release environment and print the OIDC claims that the publishing role must require. Read-only.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; need gh; need jq
: "${GITHUB_REPOSITORY:?}" "${OIDC_SUBJECT_MODE:?}"
[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid GitHub repository"
[[ "$OIDC_SUBJECT_MODE" == immutable || "$OIDC_SUBJECT_MODE" == legacy ]] || die "OIDC_SUBJECT_MODE must be immutable or legacy"
api="repos/$GITHUB_REPOSITORY"
metadata="$(gh api "$api")" || die "Cannot read $GITHUB_REPOSITORY. Create the repository before the AWS resources."
environment="$(gh api "$api/environments/release")" ||
  die "Cannot read the release environment. Private repositories need a GitHub plan that supports environments."
# Another branch rule would let unreviewed code request a token with the trusted environment subject.
jq -e '.deployment_branch_policy.custom_branch_policies == true' <<<"$environment" >/dev/null ||
  die "Configure release environment custom branch policy"
gh api "$api/environments/release/deployment-branch-policies" |
  jq -e '.total_count==1 and .branch_policies[0].name=="main" and .branch_policies[0].type=="branch"' >/dev/null ||
  die "Release environment must allow main branch only"
jq -e 'any(.protection_rules[]?; .type=="required_reviewers")' <<<"$environment" >/dev/null ||
  echo "WARNING: The release environment has no required reviewer." >&2

oidc="$(gh api "$api/actions/oidc/customization/sub")" || die "Cannot read the OIDC subject settings"
if [[ "$(jq -r .use_default <<<"$oidc")" == true ]]; then
  # Build the subject from the repository identity, then compare it with the prefix that GitHub reports.
  sub="$(jq -er --arg name "$GITHUB_REPOSITORY" --arg mode "$OIDC_SUBJECT_MODE" --argjson oidc "$oidc" '
    (if $mode == "immutable" then ($name | split("/")) as $parts |
      "repo:\($parts[0])@\(.owner.id)/\($parts[1])@\(.id)" else "repo:\($name)" end) |
    select(. == $oidc.sub_claim_prefix) + ":environment:release"' <<<"$metadata")" ||
    die "GitHub reports the subject prefix $(jq -r .sub_claim_prefix <<<"$oidc"). Correct GITHUB_REPOSITORY or OIDC_SUBJECT_MODE."
  [[ -z "${OIDC_SUBJECT_OVERRIDE:-}" || "$OIDC_SUBJECT_OVERRIDE" == "$sub" ]] || die "OIDC_SUBJECT_OVERRIDE differs from $sub"
else
  sub="${OIDC_SUBJECT_OVERRIDE:-}"
  [[ -n "$sub" ]] || die "The repository customises its OIDC subject. Set OIDC_SUBJECT_OVERRIDE to the complete subject."
fi
[[ "$sub" != *'*'* && "$sub" != *'?'* && "$sub" == repo:* ]] || die "Specify the exact OIDC subject for this repository"
jq --arg sub "$sub" '{sub:$sub,ref:"refs/heads/main",repository_id:(.id|tostring),repository_owner_id:(.owner.id|tostring)}' <<<"$metadata"
