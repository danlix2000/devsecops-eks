#!/usr/bin/env bash
# Add the description of an outdated package to a release image, wait for the Inspector findings and delete the test image.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; confirm_account; need docker
[[ "${CONFIRM_NEGATIVE_TEST:-}" == "$PROJECT_NAME" ]] || die "Set CONFIRM_NEGATIVE_TEST=$PROJECT_NAME to publish the test image"
release="$REGISTRY/$APP_REPO@${1:?Pass the digest of a release without findings}"
is_app_digest "$REGISTRY/$APP_REPO" "$release" || die "Invalid release digest"
ownership check app-repo >/dev/null
ownership check rule >/dev/null
topic="$(ownership check topic)"
aws sns list-subscriptions-by-topic --topic-arn "$topic" |
  jq -e 'any(.Subscriptions[]; .Protocol=="email" and (.SubscriptionArn | startswith("arn:")))' >/dev/null ||
  die "Confirm the SNS email subscription first"
work="$(mktemp -d)"
# The lifecycle policy expires images with this prefix if the deletion below fails.
tag="unsigned-test-alert-$(date -u +%Y%m%d%H%M%S)"
image="$REGISTRY/$APP_REPO:$tag"
digest=""
finish(){
  if [[ -n "$digest" ]]; then
    aws ecr batch-delete-image --repository-name "$APP_REPO" --image-ids "imageDigest=$digest" | jq -e '.failures==[]' >/dev/null ||
      echo "WARNING: Delete the test image $tag" >&2
  fi
  docker image rm "$image" >/dev/null 2>&1 || true
  docker logout "$REGISTRY" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap finish EXIT
# The image contains the name and version of the package, but none of its code.
printf 'Metadata-Version: 2.1\nName: certifi\nVersion: 2022.12.6\n' >"$work/METADATA"
printf 'FROM %s\nCOPY METADATA /opt/outdated/lib/python3.13/site-packages/certifi-2022.12.6.dist-info/METADATA\n' "$release" >"$work/Dockerfile"
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY" >/dev/null
docker build --quiet --platform linux/amd64 -t "$image" "$work" >/dev/null
docker push --quiet "$image" >/dev/null
digest="$(aws ecr describe-images --repository-name "$APP_REPO" --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text)"
is_app_digest "$REGISTRY/$APP_REPO" "$REGISTRY/$APP_REPO@$digest" || die "Invalid test image digest"
echo "Published the test image $digest. Waiting for Inspector."
criteria="$(jq -nc --arg digest "$digest" '{ecrImageHash:[{comparison:"EQUALS",value:$digest}],
  severity:[{comparison:"EQUALS",value:"HIGH"},{comparison:"EQUALS",value:"CRITICAL"}]}')"
for ((attempt=1; ; attempt++)); do
  aws inspector2 list-findings --filter-criteria "$criteria" >"$work/findings.json"
  if jq -e '.findings | length > 0' "$work/findings.json" >/dev/null; then break; fi
  ((attempt < 60)) || die "Inspector reported no HIGH or CRITICAL finding"
  sleep "${POLL_SECONDS:-5}"
done
jq -r '.findings[] | "\(.severity) \(.packageVulnerabilityDetails.vulnerabilityId)"' "$work/findings.json"
echo "SNS sends one email for each finding. Check the inbox of the alert address."
