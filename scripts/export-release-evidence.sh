#!/usr/bin/env bash
# Save the signed evidence of every release outside the repository, because a full cleanup deletes the originals.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
out="$(private_directory "${1:?Usage: export-release-evidence.sh NEW_DIRECTORY}")"
load_config; aws_guard; need cosign; need curl; need openssl
key="$(ownership check key)" || die "Cannot verify the signing key"
ownership check app-repo >/dev/null || die "Cannot verify the ECR repository"
matches(){ [[ "sha256:$(sha256sum "$2" | cut -d' ' -f1)" == "$1" ]] || die "$2 differs from its digest"; }
manifest(){
  aws ecr batch-get-image --repository-name "$APP_REPO" --image-ids "imageDigest=$1" --accepted-media-types \
    application/vnd.oci.image.manifest.v1+json application/vnd.docker.distribution.manifest.v2+json |
    jq -ej '.images[0].imageManifest' >"$2"
  matches "$1" "$2"
}
blob(){
  local url
  url="$(aws ecr get-download-url-for-layer --repository-name "$APP_REPO" --layer-digest "$1" --query downloadUrl --output text)"
  # The address contains a temporary credential, so keep it out of the process list.
  printf 'url = "%s"\n' "$url" | curl -q --config - --max-time 60 -fsS -o "$2"
  matches "$1" "$2"
}

# Test images have another tag prefix. Signatures and attestations have no tag.
releases="$(aws ecr describe-images --repository-name "$APP_REPO" | jq '[.imageDetails[] | . as $image | (.imageTags // [])[] |
  select(startswith("sha-")) | {tag:., digest:$image.imageDigest, pushedAt:$image.imagePushedAt}] | sort_by(.pushedAt)')"
images="$(jq -r '.[] | "\(.tag) \(.digest)"' <<<"$releases")"
[[ -n "$images" ]] || die "The repository contains no release"
mkdir -m 700 "$out"
printf '%s\n' "$releases" >"$out/releases.json"
aws kms get-public-key --key-id "$key" --query PublicKey --output text | base64 --decode |
  openssl pkey -pubin -inform DER -out "$out/cosign.pub"
cmp -s "$STATE/cosign.pub" "$out/cosign.pub" || die "The saved public key differs from the key in AWS KMS"
while read -r tag digest; do
  [[ "$tag" =~ ^sha-[0-9a-f]{40}-[1-9][0-9]*-[1-9][0-9]*$ ]] || die "Unexpected release tag $tag"
  mkdir "$out/$tag"
  manifest "$digest" "$out/$tag/manifest.json"
  blob "$(jq -er .config.digest "$out/$tag/manifest.json")" "$out/$tag/config.json"
  aws ecr list-image-referrers --repository-name "$APP_REPO" --subject-id "imageDigest=$digest" >"$out/$tag/referrers.json"
  statements="$(jq -r '.referrers[] | "\(.digest) \(.annotations["dev.sigstore.bundle.predicateType"])"' "$out/$tag/referrers.json")"
  while read -r reference type; do
    case "$type" in
      https://sigstore.dev/cosign/sign/v1) name=signature;;
      https://cyclonedx.org/bom) name=sbom;;
      "$RELEASE_PREDICATE_TYPE") name=release;;
      *) continue;;
    esac
    file="$out/$tag/$name-${reference:7:12}"
    manifest "$reference" "$file.manifest.json"
    blob "$(jq -er '.layers[0].digest' "$file.manifest.json")" "$file.sigstore.json"
  done <<<"$statements"
done <<<"$images"
(cd "$out" && find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
"$ROOT/scripts/verify-evidence-export.sh" "$out" "$STATE/cosign.pub"
jq --arg directory "$out" --arg manifest "$(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)" \
  '{$directory, manifestSha256:$manifest, releases:map(.digest)}' "$out/releases.json" >"$STATE/evidence.json"
echo "Exported the release evidence to $out. Keep it private, because it contains the AWS account ID."
