#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELEASE_PREDICATE_TYPE=https://example.org/devsecops/release/v1
# Git names the image without the registry because the address contains the AWS account ID. Argo CD adds the address.
GITOPS_IMAGE=registry.invalid/devsecops
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need(){ command -v "$1" >/dev/null || die "Install $1 first"; }
load_config(){
  [[ -f "$ROOT/.env" ]] || die "Copy config.env.example to .env and complete it"
  # Only .env selects the account, profile and region. Credentials in the environment would override the profile.
  unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_REGION AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN \
    AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE ACCOUNT_USE
  # Source only the operator-owned local configuration.
  # shellcheck source=/dev/null
  source "$ROOT/.env"
  : "${AWS_ACCOUNT_ID:?}" "${PROJECT_NAME:?}" "${AWS_REGION:?}" "${AWS_PROFILE:?Select the AWS CLI profile in .env}"
  export AWS_PROFILE AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION"
  export AWS_PAGER="" AWS_DEFAULT_OUTPUT=json
  umask 077
  [[ "$AWS_ACCOUNT_ID" =~ ^[0-9]{12}$ && "$PROJECT_NAME" =~ ^[a-z][a-z0-9-]{2,19}$ ]] || die "Invalid account ID or project name"
  [[ "$AWS_REGION" =~ ^[a-z]{2}-[a-z]+-[0-9]+$ ]] || die "Invalid AWS commercial region"
  [[ "${PROTECTED_REGIONS:-}" =~ ^([a-z]{2}(-[a-z]+)+-[0-9]+( |$))*$ ]] || die "Separate the PROTECTED_REGIONS with single spaces"
  [[ " ${PROTECTED_REGIONS:-} " != *" $AWS_REGION "* ]] || die "$AWS_REGION is a protected region"
  # A shared account contains resources and settings that this project must not change.
  [[ "${ACCOUNT_USE:-}" == dedicated || "${ACCOUNT_USE:-}" == shared ]] ||
    die "Review the non-production account and set ACCOUNT_USE to dedicated or shared"
  STATE="$ROOT/.state"
  [[ ! -L "$STATE" ]] || die "Refusing symlinked state"
  mkdir -p "$STATE"; chmod 700 "$STATE"
  REGISTRY="$AWS_ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com"
  APP_REPO="$PROJECT_NAME/app"
  ROLE_NAME="$PROJECT_NAME-github-publisher"; KEY_ALIAS="alias/$PROJECT_NAME-sign"
  TOPIC_NAME="$PROJECT_NAME-findings"; RULE_NAME="$PROJECT_NAME-inspector"
  use_context "$STATE/kubeconfig" "arn:aws:eks:$AWS_REGION:$AWS_ACCOUNT_ID:cluster/$PROJECT_NAME"
}
use_context(){
  # Use a kubeconfig and context for this project only. eksctl reads the exported path instead of the default file.
  export KUBECONFIG="$1"
  KUBE_CONTEXT="$2"
  KUBECTL=(kubectl --kubeconfig "$KUBECONFIG" --context "$KUBE_CONTEXT")
  HELM=(helm --kubeconfig "$KUBECONFIG" --kube-context "$KUBE_CONTEXT")
  # kubectl preferences and Helm variables can select another API server despite an explicit context.
  export KUBERC=off
  unset "${!HELM_KUBE@}"
}
aws_guard(){
  need aws; need jq
  local actual
  actual="$(aws sts get-caller-identity --query Account --output text)"
  [[ "$actual" == "$AWS_ACCOUNT_ID" ]] || die "Wrong AWS account: $actual"
}
confirm_account(){
  [[ "${CONFIRM_ACCOUNT:-}" == "$AWS_ACCOUNT_ID" ]] || die "Review the target account, then set CONFIRM_ACCOUNT=$AWS_ACCOUNT_ID"
}
private_directory(){
  # Receipts and evidence contain account details, so never write them inside the repository.
  local parent target
  parent="$(cd "$(dirname "$1")" 2>/dev/null && pwd -P)" || die "The parent directory of $1 does not exist"
  target="$parent/$(basename "$1")"
  [[ "$target/" != "$(cd "$ROOT" && pwd -P)"/* ]] || die "Select a directory outside the repository"
  [[ ! -e "$target" && ! -L "$target" ]] || die "$target already exists"
  printf '%s\n' "$target"
}
write_kubeconfig(){
  ownership check cluster >/dev/null || die "Cannot verify the project cluster"
  # Start from an empty file so that entries for other clusters cannot remain.
  rm -f "$KUBECONFIG"
  aws eks update-kubeconfig --name "$PROJECT_NAME" --region "$AWS_REGION" --kubeconfig "$KUBECONFIG" --alias "$KUBE_CONTEXT"
}
cluster_guard(){
  need kubectl; need jq
  local expected
  [[ -f "$KUBECONFIG" && ! -L "$KUBECONFIG" && -O "$KUBECONFIG" ]] ||
    die "Missing or unsafe project kubeconfig. Run scripts/write-kubeconfig.sh"
  # Compare the live account, region, ownership and creation receipt before trusting the endpoint.
  expected="$(ownership connection)" || die "Cannot verify the project cluster"
  # Require one cluster and context. Exact matching also rejects proxies and disabled TLS verification.
  "${KUBECTL[@]}" config view --raw -o json | jq -es --arg name "$KUBE_CONTEXT" --argjson expected "$expected" '
    length == 1 and (.[0] | .clusters == [{name:$name,cluster:$expected}] and
      .contexts == [{name:$name,context:{cluster:$name,user:$name}}] and
      (.users | length) == 1 and .users[0].name == $name)' >/dev/null ||
    die "The project kubeconfig does not match the verified cluster"
}
run_yaml_script(){
  local interpreter
  # Never fall back to system packages in CI or an active virtual environment.
  if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    python3 "$ROOT/scripts/$1" "${@:2}"
    return
  fi
  if [[ -n ${VIRTUAL_ENV:-} ]]; then
    "$VIRTUAL_ENV/bin/python3" "$ROOT/scripts/$1" "${@:2}"
    return
  fi
  for interpreter in python3 /usr/bin/python3; do
    if "$interpreter" -c 'import yaml' 2>/dev/null; then
      "$interpreter" "$ROOT/scripts/$1" "${@:2}"
      return
    fi
  done
  die "Install the locked development packages in a virtual environment"
}
load_tool_images(){
  local definitions key value
  definitions="$(cd "$ROOT" && run_yaml_script dependency_locks.py --print-images)" || die "Dependency locks required"
  while IFS='=' read -r key value; do
    case "$key" in
      BASE_IMAGE|TRIVY_IMAGE|SEMGREP_IMAGE|GITLEAKS_IMAGE|COSIGN_IMAGE|REGISTRY_IMAGE|KIND_IMAGE) printf -v "$key" '%s' "$value";;
      *) die "Unexpected tool definition";;
    esac
  done <<<"$definitions"
}

release_tag(){
  [[ ${GITHUB_SHA:-} =~ ^[0-9a-f]{40}$ && ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]*$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[1-9][0-9]*$ ]] ||
    die "Invalid release commit, run ID or attempt"
  printf 'sha-%s-%s-%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
}
wait_ready(){
  local url=$1 attempts=$2 attempt
  for ((attempt=1; attempt<=attempts; attempt++)); do
    if curl --connect-timeout 1 --max-time 2 -fsS "$url" | jq -es 'length==1 and .[0].status=="ok"' >/dev/null; then
      return 0
    fi
    if ((attempt < attempts)); then sleep 1; fi
  done
  die "Readiness failed after $attempts attempts"
}

ownership(){
  AWS_ACCOUNT_ID="$AWS_ACCOUNT_ID" PROJECT_NAME="$PROJECT_NAME" ACCOUNT_USE="$ACCOUNT_USE" GITHUB_REPOSITORY="${GITHUB_REPOSITORY:?}" \
    DELETE_OIDC_PROVIDER="${DELETE_OIDC_PROVIDER:-no}" python3 "$ROOT/scripts/aws_ownership.py" "$@"
}

create_resource(){
  local receipt="$STATE/$1"
  # Cleanup trusts every receipt, so write one only after AWS confirms the creation.
  "${@:2}" >"$receipt.unconfirmed" || die "Creation not confirmed for $1. Follow the recovery section of docs/CLEANUP.md."
  mv "$receipt.unconfirmed" "$receipt"
}

is_app_digest(){
  local prefix="$1@sha256:"
  [[ "$2" == "$prefix"* && "${2#"$prefix"}" =~ ^[0-9a-f]{64}$ ]]
}

require_release(){
  # A full cleanup deletes every release, but Git still names them.
  aws ecr describe-images --repository-name "$APP_REPO" --image-ids "imageDigest=$1" >/dev/null ||
    die "The ECR repository does not contain the release $1"
}

apply_policies(){
  "${KUBECTL[@]}" apply --dry-run=server -f "$1"
  "${KUBECTL[@]}" apply -f "$1"
  policies_ready 3m
}
policies_ready(){
  "${KUBECTL[@]}" wait --for=jsonpath='{.status.conditionStatus.ready}'=true --timeout="$1" \
    validatingpolicies.policies.kyverno.io/devsecops-approved-images \
    imagevalidatingpolicies.policies.kyverno.io/devsecops-release-evidence
  "${KUBECTL[@]}" get validatingadmissionpolicybinding devsecops-require-kyverno
}
admission_pod(){
  jq -n --arg image "$1" '{apiVersion:"v1",kind:"Pod",metadata:{name:"admission-test",namespace:"devsecops"},spec:{automountServiceAccountToken:false,securityContext:{runAsNonRoot:true,runAsUser:10001,seccompProfile:{type:"RuntimeDefault"}},containers:[{name:"test",image:$image,securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}}}]}}'
}
