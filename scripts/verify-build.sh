#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"
tag="$(release_tag)"
reports="${1:-$ROOT/reports}"
[[ -d "$reports" && ! -L "$reports" ]] || die "Invalid reports directory"
[[ ${BUILD_MANIFEST_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || die "Missing build manifest digest"
(
  cd "$reports"
  for file in SHA256SUMS image.tar image-scan.json sbom.cdx.json build.json advisories.json; do
    [[ -s "$file" && -f "$file" && ! -L "$file" ]] || die "Invalid release file: $file"
  done
  printf '%s  SHA256SUMS\n' "$BUILD_MANIFEST_SHA256" | sha256sum -c - || die "Manifest digest mismatch"
  sha256sum image.tar image-scan.json sbom.cdx.json build.json advisories.json | cmp - SHA256SUMS ||
    die "Release contents or checksum entries differ"
)
python3 -I scripts/verify_build.py "$reports" "$tag"
