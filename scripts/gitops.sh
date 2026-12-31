#!/usr/bin/env bash
# Shared helpers for promotion and rollback pull requests.
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
cd "$ROOT"
manifest=gitops/app/deployment.yaml

github_git(){
  # Restrict the helper to GitHub HTTPS for this command. gh reads GH_TOKEN directly.
  git -c credential.helper= -c 'credential.https://github.com.helper=!gh auth git-credential' "$@"
}

prepare_gitops(){
  need gh; need git; need jq
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    : "${GH_TOKEN:?Missing promotion App token}" "${GITHUB_REPOSITORY:?}"
  else
    load_config
  fi
  [[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid GitHub repository"
  local remote status
  for remote in "$(git remote get-url origin)" "$(git remote get-url --push --all origin)"; do
    [[ "${remote%.git}" == "https://github.com/$GITHUB_REPOSITORY" ||
       ( "${GITHUB_ACTIONS:-}" != true && "${remote%.git}" == "git@github.com:$GITHUB_REPOSITORY" ) ]] ||
      die "Unexpected GitOps remote"
  done
  status="$(git status --porcelain)"
  [[ -z "$status" ]] || die "Clean working tree required (place evidence in ignored reports/)"
  local -a fetch=(fetch --no-tags)
  if [[ "$(git rev-parse --is-shallow-repository)" == true ]]; then fetch+=(--unshallow); fi
  github_git "${fetch[@]}" origin refs/heads/main:refs/remotes/origin/main
  tip="$(git rev-parse --verify origin/main)"
}

open_gitops_pr(){
  local branch=$1 title=$2 body=$3 current_tip
  git switch -c "$branch" "$tip"
  run_yaml_script gitops_release.py update "$GITOPS_IMAGE" "$image" "$source_commit"
  git add -- "$manifest"
  if git diff --cached --quiet; then die "The manifest already specifies this release"; fi
  git -c user.name=devsecops-promotion -c user.email=devsecops-promotion@users.noreply.github.com commit -m "gitops: $title" -- "$manifest"
  current_tip="$(github_git ls-remote --exit-code origin refs/heads/main | cut -f1)"
  [[ "$current_tip" == "$tip" ]] || die "main changed during preparation. Review and retry."
  github_git push -u origin "$branch"
  gh pr create --repo "$GITHUB_REPOSITORY" --base main --head "$branch" --title "$title" --body "$body"
}
