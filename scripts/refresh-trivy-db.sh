#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"
need docker; need jq
load_tool_images
source scripts/scanners.sh
trivy_scan "" image --download-db-only --no-progress
trivy_scan "" image --download-java-db-only --no-progress
# A successful download from a lagging mirror is insufficient. Check both schedules.
trivy_scan "" version --format json | jq -es '
  def timestamp: sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601;
  def current: (.UpdatedAt | timestamp) <= now and (.NextUpdate | timestamp) > now;
  select(length == 1) | .[0] |
  select(.VulnerabilityDB.Version == 2 and .JavaDB.Version == 1 and
         (.VulnerabilityDB | current) and (.JavaDB | current)) |
  {Version, VulnerabilityDB, JavaDB}' || die "Missing, invalid or stale Trivy databases"
