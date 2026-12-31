#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"
need aws; need docker; need jq; need cosign
: "${AWS_REGION:?}" "${AWS_ACCOUNT_ID:?}" "${ECR_REPOSITORY:?}" "${KMS_KEY_ARN:?}" "${GITHUB_SHA:?}"
tag="$(release_tag)"
local_image="devsecops-local:$tag"
scripts/verify-build.sh
image_id="$(jq -er .localImageId reports/build.json)"
[[ "$(aws sts get-caller-identity --query Account --output text)" == "$AWS_ACCOUNT_ID" ]] || die "Wrong account"
registry="$AWS_ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com"
key="awskms:///$KMS_KEY_ARN"
docker load -i reports/image.tar
docker image inspect "$local_image" | jq -e --arg id "$image_id" --arg sha "$GITHUB_SHA" --arg tag "$tag" '
  length==1 and (.[0] | .Id==$id and .Config.Labels["org.opencontainers.image.revision"]==$sha
  and .Config.Labels["org.opencontainers.image.version"]==$tag)' >/dev/null || die "Image ID or labels mismatch"
aws ecr get-login-password | docker login --username AWS --password-stdin "$registry"
trap 'docker logout "$registry" >/dev/null 2>&1 || true' EXIT
uri="$registry/$ECR_REPOSITORY"
docker tag "$local_image" "$uri:$tag"
docker push "$uri:$tag" | tee reports/push.log
digest="$(aws ecr describe-images --repository-name "$ECR_REPOSITORY" --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text)"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Invalid registry digest"
[[ "$(awk '$2=="digest:" {print $3}' reports/push.log)" == "$digest" ]] || die "Push digest differs from ECR"
ref="$uri@$digest"
cosign public-key --key "$key" > reports/cosign.pub
scripts/sign-release.sh "$key" "$ref" reports
scripts/verify-release.sh reports/cosign.pub "$ref" reports
# The release record and job output can be public, so they omit the registry address and its account ID.
jq -n --arg digest "$digest" --arg tag "$tag" --arg commit "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" '{digest:$digest,tag:$tag,commit:$commit,runId:$run,runAttempt:$attempt}' >reports/release.json
printf 'digest=%s\n' "$digest" >> "${GITHUB_OUTPUT:?}"
