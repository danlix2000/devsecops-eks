#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; confirm_account; need docker
[[ "${CONFIRM_NEGATIVE_TEST:-}" == "$PROJECT_NAME" ]] || die "Set CONFIRM_NEGATIVE_TEST=$PROJECT_NAME to publish the unsigned test image"
load_tool_images
ownership check app-repo >/dev/null
tag="unsigned-test-$(date -u +%Y%m%d%H%M%S)"
# Use this unsigned image only for admission tests. Never deploy it.
image="$REGISTRY/$APP_REPO:$tag"
trap 'docker logout "$REGISTRY" >/dev/null 2>&1 || true; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$BASE_IMAGE" --label "devsecops.test=$tag" -t "$image" "$ROOT"
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY"
docker push "$image"
digest="$(aws ecr describe-images --repository-name "$APP_REPO" --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text)"
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
printf 'Use this digest for server-side negative tests only: %s\n' "$digest"
