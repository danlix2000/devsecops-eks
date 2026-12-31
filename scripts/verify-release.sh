#!/usr/bin/env bash
# Verify the signature and attestations with a trusted public key, then compare them with the reports.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
key="${1:?Trusted public key}"
image="${2:?Image digest reference}"
reports="${3:?Reports directory}"
need cosign
# Keep the evidence beside the image. This variable would select another repository.
unset COSIGN_REPOSITORY
# The release has no transparency log entry, so verification relies on the public key alone.
options=(--key "$key" --rekor-threshold=0)
cosign verify "${options[@]}" "$image" >"$reports/signature-verification.json"
cosign verify-attestation "${options[@]}" --type cyclonedx "$image" >"$reports/sbom-verification.json"
cosign verify-attestation "${options[@]}" --type "$RELEASE_PREDICATE_TYPE" "$image" >"$reports/release-verification.json"
python3 -I "$ROOT/scripts/verify_release.py" "$image" "$reports" "$RELEASE_PREDICATE_TYPE"
