#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard
signed="$REGISTRY/$APP_REPO@${1:?Signed release digest}"
: "${2:?Pass at least one digest without valid release evidence from the application repository}"
# Count a denial only when the server identifies the admission policy.
deny(){
  local out
  if out="$(admission_pod "$1" | "${KUBECTL[@]}" apply --dry-run=server -f - 2>&1)"; then die "Unexpectedly allowed: $1"; fi
  grep -F "Policy $2 failed" <<<"$out" || die "Failed for unexpected reason: $out"
}
is_app_digest "$REGISTRY/$APP_REPO" "$signed" || die "Invalid release digest"
for digest in "${@:2}"; do
  is_app_digest "$REGISTRY/$APP_REPO" "$REGISTRY/$APP_REPO@$digest" && [[ "$signed" != *"@$digest" ]] ||
    die "Expected digests that differ from the signed release"
done
admission_pod "$signed" | "${KUBECTL[@]}" apply --dry-run=server -f -
deny docker.io/library/nginx:latest devsecops-approved-images
deny "$REGISTRY/$APP_REPO:latest" devsecops-approved-images
for digest in "${@:2}"; do deny "$REGISTRY/$APP_REPO@$digest" devsecops-release-evidence; done
echo "Kyverno positive and negative server-side admission tests passed."
