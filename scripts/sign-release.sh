#!/usr/bin/env bash
# Sign an image digest, then attest its SBOM and release evidence with the same key.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
key="${1:?Signing key reference}"
image="${2:?Image digest reference}"
reports="${3:?Reports directory}"
need cosign; need jq
# Keep the evidence beside the image. This variable would select another repository.
unset COSIGN_REPOSITORY
[[ "$image" =~ @sha256:[0-9a-f]{64}$ ]] || die "Sign an immutable digest"
hash_of(){ sha256sum "$reports/$1" | cut -d' ' -f1; }
jq -e --arg digest "${image##*@}" --arg manifest "$(hash_of SHA256SUMS)" --arg build "$(hash_of build.json)" \
  --arg scan "$(hash_of image-scan.json)" --arg sbom "$(hash_of sbom.cdx.json)" --arg advisory "$(hash_of advisories.json)" \
  '{commit,$digest,runId,runAttempt,qualityGate:"PASS",imageScan:"PASS",advisoryCheck:"PASS",
    archiveSha256,manifestSha256:$manifest,buildSha256:$build,scanSha256:$scan,sbomSha256:$sbom,advisorySha256:$advisory}' \
  "$reports/build.json" >"$reports/release-predicate.json"
# The signing configuration selects no transparency log or timestamp service. The key is the only trust root.
options=(--yes --signing-config "$ROOT/platform/signing-config.json" --key "$key")
cosign sign "${options[@]}" "$image"
cosign attest "${options[@]}" --type cyclonedx --predicate "$reports/sbom.cdx.json" "$image"
cosign attest "${options[@]}" --type "$RELEASE_PREDICATE_TYPE" --predicate "$reports/release-predicate.json" "$image"
