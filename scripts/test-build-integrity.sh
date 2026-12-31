#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
source "$(dirname "$0")/common.sh"
cd "$ROOT"
reports="${1:-$ROOT/reports}"
scripts/verify-build.sh "$reports"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
files=(image.tar image-scan.json sbom.cdx.json build.json advisories.json SHA256SUMS)
for file in "${files[@]}"; do
  cp --reflink=auto "$reports/$file" "$scratch/"
done
for file in "${files[@]}"; do
  printf 'tampered\n' >> "$scratch/$file"
  if scripts/verify-build.sh "$scratch" >"$scratch/rejected-$file.log" 2>&1; then
    die "Accepted an altered $file."
  fi
  grep -Eq 'Release contents or checksum entries differ|Manifest digest mismatch' "$scratch/rejected-$file.log" ||
    die "Unexpected failure while checking $file."
  cp --reflink=auto "$reports/$file" "$scratch/$file"
  printf 'Rejected an altered %s\n' "$file"
done
scripts/verify-build.sh "$reports"
