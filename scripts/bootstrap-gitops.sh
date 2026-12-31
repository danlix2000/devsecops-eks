#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard; need git
: "${GITOPS_REPO_URL:?}"
[[ "$GITOPS_REPO_URL" == "https://github.com/$GITHUB_REPOSITORY.git" ]] || die "Expected the matching GitHub HTTPS repository URL"
git -C "$ROOT" fetch origin main
release="$(git -C "$ROOT" show origin/main:gitops/app/deployment.yaml | run_yaml_script gitops_release.py read "$GITOPS_IMAGE")" ||
  die "Merge the first verified release into the manifest before bootstrap"
read -r image _ <<<"$release"
require_release "${image#*@}"
policies_ready 10s >/dev/null
cat <<YAML | "${KUBECTL[@]}" apply -f -
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: devsecops
  namespace: argocd
spec:
  sourceRepos: ["$GITOPS_REPO_URL"]
  destinations:
    - namespace: devsecops
      server: https://kubernetes.default.svc
  clusterResourceWhitelist: []
  namespaceResourceWhitelist:
    - group: apps
      kind: Deployment
    - group: ""
      kind: Service
    - group: policy
      kind: PodDisruptionBudget
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: sample
  namespace: argocd
spec:
  project: devsecops
  source:
    repoURL: "$GITOPS_REPO_URL"
    targetRevision: main
    path: gitops/app
    kustomize:
      images: ["$GITOPS_IMAGE=$REGISTRY/$APP_REPO"]
  destination:
    server: https://kubernetes.default.svc
    namespace: devsecops
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - PruneLast=true
YAML
