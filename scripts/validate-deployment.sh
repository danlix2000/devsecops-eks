#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard; need curl
expected="$REGISTRY/$APP_REPO@${1:?Pass the release digest}"
is_app_digest "$REGISTRY/$APP_REPO" "$expected" || die "Invalid expected digest"
for i in $(seq 1 60); do
  desired="$("${KUBECTL[@]}" -n devsecops get deploy sample -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  [[ "$desired" == "$expected" ]] && break
  sleep 5
done
[[ "$desired" == "$expected" ]] || die "Argo CD has not deployed the expected digest"
"${KUBECTL[@]}" -n devsecops rollout status deploy/sample --timeout=5m
"${KUBECTL[@]}" -n devsecops get deploy sample -o json | jq -e '.status.readyReplicas == .spec.replicas and .status.updatedReplicas == .spec.replicas'
"${KUBECTL[@]}" -n argocd get application sample -o json | jq -e '.status.sync.status=="Synced" and .status.health.status=="Healthy"'
"${KUBECTL[@]}" -n devsecops get pods -l app=sample -o json | jq -e --arg image "$expected" '[.items[]|select(.metadata.deletionTimestamp==null)]|length==2 and all(.[];.spec.containers[0].image==$image and .status.containerStatuses[0].ready==true)'
"${KUBECTL[@]}" -n devsecops port-forward svc/sample 18080:8080 >"$STATE/port-forward.log" 2>&1 &
pf=$!; trap 'kill "$pf" 2>/dev/null || true' EXIT
wait_ready http://127.0.0.1:18080/readyz 20
kill -0 "$pf" || die "Port-forward terminated"
commit="$("${KUBECTL[@]}" -n devsecops get deploy sample -o json | jq -r '.spec.template.metadata.annotations["devsecops.example/source-commit"]')"
curl --max-time 5 -fsS http://127.0.0.1:18080/ | jq -e --arg commit "$commit" '.service=="sample" and .version==$commit'
curl --max-time 5 -fsS http://127.0.0.1:18080/metrics
echo "Deployment converged and smoke checks passed."
