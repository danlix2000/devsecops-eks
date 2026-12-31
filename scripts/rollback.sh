#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/gitops.sh"
commit="${1:?Pass the known-good GitOps commit to restore}"
[[ "$commit" =~ ^[0-9a-f]{7,40}$ ]] || die "Invalid commit"
prepare_gitops
target="$(git rev-parse --verify "$commit^{commit}")"
git merge-base --is-ancestor "$target" "$tip" || die "Rollback must target a known main commit"
fields="$(git show "$target:$manifest" | run_yaml_script gitops_release.py read "$GITOPS_IMAGE")"
read -r image source_commit <<<"$fields"
git merge-base --is-ancestor "$source_commit" "$target" || die "Source commit not in target history"
aws_guard
require_release "${image#*@}"
open_gitops_pr "rollback/$(date -u +%Y%m%d%H%M%S)" "Roll back to $target" \
  "Restore ${image#*@} from commit $source_commit. The ECR repository contains this release. Kyverno verifies its evidence at admission."
