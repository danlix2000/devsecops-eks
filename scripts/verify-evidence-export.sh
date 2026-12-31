#!/usr/bin/env bash
# Verify exported release evidence with an independently saved public key. No AWS, registry or network access is needed.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
usage="Usage: verify-evidence-export.sh DIRECTORY TRUSTED_PUBLIC_KEY"
key="$(realpath -e "${2:?$usage}")"
cd "${1:?$usage}"
need cosign; need jq
errors="$(mktemp)"; trap 'rm -f "$errors"' EXIT
sha256sum --check --strict --quiet SHA256SUMS || die "The export has changed"
digest_of(){ printf 'sha256:%s\n' "$(sha256sum "$1" | cut -d' ' -f1)"; }
# The releases have no transparency log entry, so the verification relies on the public key alone.
accepts(){
  cosign verify-blob-attestation --key "$key" --insecure-ignore-tlog=true --bundle "$1" --type "$2" \
    --digestAlg sha256 --digest "$3" >/dev/null 2>"$errors"
}

releases="$(jq -er '.[] | "\(.tag) \(.digest)"' releases.json)"
other="$(printf 'another image' | sha256sum | cut -d' ' -f1)"
verified=0; total=0
while read -r tag digest; do
  total=$((total + 1)); complete=yes
  IFS=- read -r _ commit _ <<<"$tag"
  [[ "$(digest_of "$tag/manifest.json")" == "$digest" ]] || die "$tag has another manifest digest"
  [[ "$(digest_of "$tag/config.json")" == "$(jq -r .config.digest "$tag/manifest.json")" ]] || die "$tag has another configuration"
  jq -e --arg commit "$commit" '.config.Labels["org.opencontainers.image.revision"]==$commit' "$tag/config.json" >/dev/null ||
    die "$tag names another source commit"
  for type in https://sigstore.dev/cosign/sign/v1 https://cyclonedx.org/bom "$RELEASE_PREDICATE_TYPE"; do
    # The registry listed these statements during the export.
    expected="$(jq --arg type "$type" '[.referrers[] | select(.annotations["dev.sigstore.bundle.predicateType"]==$type)] | length' \
      "$tag/referrers.json")"
    found=0
    for bundle in "$tag"/*.sigstore.json; do
      [[ -e "$bundle" ]] || continue
      statement="$(jq -ce '.dsseEnvelope.payload | @base64d | fromjson' "$bundle")"
      [[ "$(jq -r .predicateType <<<"$statement")" == "$type" ]] || continue
      accepts "$bundle" "$type" "${digest#sha256:}" || die "$bundle is not valid for $digest: $(tail -n 1 "$errors")"
      if accepts "$bundle" "$type" "$other"; then die "Cosign accepted $bundle for another image"; fi
      if [[ "$type" == "$RELEASE_PREDICATE_TYPE" ]]; then
        jq -e --arg digest "$digest" --arg commit "$commit" '.predicate | .digest==$digest and .commit==$commit and
          ([.qualityGate, .imageScan, .advisoryCheck] | all(.=="PASS"))' <<<"$statement" >/dev/null ||
          die "$bundle does not confirm the gates of $tag"
      fi
      found=$((found + 1))
    done
    ((found == expected)) || die "$tag contains $found of $expected statements of the type $type"
    ((expected > 0)) || complete=no
  done
  if [[ "$complete" == yes ]]; then
    verified=$((verified + 1)); echo "Verified the signature, SBOM and release attestation of $tag"
  else
    echo "WARNING: The registry contained no complete signed evidence for $tag" >&2
  fi
done <<<"$releases"
echo "Verified the signed evidence of $verified of $total images"
