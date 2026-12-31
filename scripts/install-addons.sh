#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard; need helm; need eksctl; confirm_account
: "${ARGO_CHART_VERSION:?}" "${KYVERNO_CHART_VERSION:?}" "${PROMETHEUS_CHART_VERSION:?}" "${GRAFANA_CHART_VERSION:?}"
[[ -s "$STATE/cosign.pub" ]] || die "Missing exported trusted signing key"
install_chart(){
  # Name the repository for each chart so that the operator's Helm repository list stays unchanged.
  local release=$1 namespace=$2 chart=$3 repository=$4 version=$5
  "${HELM[@]}" upgrade --install "$release" "$chart" --repo "$repository" --version "$version" \
    --namespace "$namespace" --create-namespace "${@:6}" --wait --timeout 10m
}
"${KUBECTL[@]}" apply -f "$ROOT/platform/namespace.yaml"
# Kyverno uses IRSA for read-only registry access.
jq -n --arg app "arn:aws:ecr:$AWS_REGION:$AWS_ACCOUNT_ID:repository/$APP_REPO" '{Version:"2012-10-17",Statement:[{Effect:"Allow",Action:"ecr:GetAuthorizationToken",Resource:"*"},{Effect:"Allow",Action:["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"],Resource:$app}]}' > "$STATE/kyverno-policy.json"
project_owner="$(ownership identity)"
if [[ ! -s "$STATE/kyverno-iam.json" ]]; then
  ownership preflight kyverno
  create_resource kyverno-iam.json aws iam create-policy --policy-name "$PROJECT_NAME-kyverno-read" --policy-document "file://$STATE/kyverno-policy.json" --tags Key=Project,Value="$PROJECT_NAME" Key=ProjectOwner,Value="$project_owner"
fi
policy_arn="$(ownership check kyverno-iam)"
eksctl create iamserviceaccount --cluster "$PROJECT_NAME" --region "$AWS_REGION" --namespace kyverno --name kyverno-admission-controller --role-name "$PROJECT_NAME-kyverno" --attach-policy-arn "$policy_arn" --tags "Project=$PROJECT_NAME,ProjectOwner=$project_owner" --role-only --approve
role="arn:aws:iam::$AWS_ACCOUNT_ID:role/$PROJECT_NAME-kyverno"
# The policies require a chart that provides the policies.kyverno.io/v1 API and verifies Sigstore bundles.
install_chart kyverno kyverno kyverno https://kyverno.github.io/kyverno/ "$KYVERNO_CHART_VERSION" \
  -f "$ROOT/platform/kyverno-values.yaml" \
  --set-string "admissionController.rbac.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=$role"
"${KUBECTL[@]}" -n kyverno get sa kyverno-admission-controller -o json | jq -e --arg role "$role" '.metadata.annotations["eks.amazonaws.com/role-arn"]==$role'
python3 "$ROOT/scripts/render-policy.py" "$REGISTRY/$APP_REPO" "$STATE/cosign.pub" >"$STATE/kyverno-policy-k8s.json"
apply_policies "$STATE/kyverno-policy-k8s.json"
install_chart argocd argocd argo-cd https://argoproj.github.io/argo-helm "$ARGO_CHART_VERSION" \
  -f "$ROOT/platform/argocd-values.yaml"
install_chart prometheus monitoring prometheus https://prometheus-community.github.io/helm-charts "$PROMETHEUS_CHART_VERSION" \
  -f "$ROOT/platform/prometheus-values.yaml"
"${KUBECTL[@]}" -n monitoring create configmap grafana-dashboards --dry-run=client -o json \
  --from-file="sample.json=$ROOT/platform/grafana-dashboard.json" | "${KUBECTL[@]}" apply -f -
install_chart grafana monitoring grafana https://grafana-community.github.io/helm-charts "$GRAFANA_CHART_VERSION" \
  -f "$ROOT/platform/grafana-values.yaml"
echo "Add-ons installed. GitOps manages application deployment separately."
