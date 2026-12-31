#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/gitops.sh"
release="${1:?Usage: scripts/promote.sh reports/release.json}"
prepare_gitops
jq -es 'length==1 and (.[0] | (.commit|test("^[0-9a-f]{40}$")) and
  (.tag | test("^sha-[0-9a-f]{40}-[1-9][0-9]*-[1-9][0-9]*$")) and
  (.tag | split("-")) as $parts | $parts[1]==.commit and
  (.runId // $parts[2])==$parts[2] and (.runAttempt // $parts[3])==$parts[3])' "$release" >/dev/null ||
  die "Invalid release metadata"
digest="$(jq -er .digest "$release")"
image="$GITOPS_IMAGE@$digest"
source_commit="$(jq -er .commit "$release")"
is_app_digest "$GITOPS_IMAGE" "$image" || die "Invalid release digest"
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  [[ "$digest" == "${PUBLISHED_DIGEST:?}" && "$source_commit" == "$GITHUB_SHA" && "$(jq -er .tag "$release")" == "$(release_tag)" ]] ||
    die "Evidence does not match this workflow run"
fi
git merge-base --is-ancestor "$source_commit" "$tip" || die "Source commit not in main"
# Only changes under docs/ leave the release inputs unchanged.
git diff --quiet "$source_commit" "$tip" -- . ':(exclude)docs/**' || die "Release superseded by changes on main"
open_gitops_pr "promote/${source_commit:0:12}-${image##*:}" "Deploy ${source_commit:0:12}" \
  "Review the release evidence, Inspector findings and policy for $digest before merging."
