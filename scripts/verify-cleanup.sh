#!/usr/bin/env bash
# Check that a cleanup left no project resource in AWS, then optionally archive the receipts so that a new setup can start.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
usage="Usage: verify-cleanup.sh --scope cluster|full [--archive NEW_DIRECTORY]"
scope=""; archive=""
while (($#)); do
  case "$1" in
    --scope) scope="${2:-}"; shift 2 || die "$usage";;
    --archive) archive="${2:?$usage}"; shift 2;;
    *) die "$usage";;
  esac
done
[[ "$scope" == cluster || "$scope" == full ]] || die "$usage"
if [[ -n "$archive" ]]; then archive="$(private_directory "$archive")"; fi
load_config; aws_guard
ownership verify "$scope"
if [[ "$scope" == full ]]; then
  echo "The GitHub OIDC provider can remain in the account. It grants no access without a role that trusts it."
fi
[[ -n "$archive" ]] || exit 0
if [[ "$scope" == full ]]; then
  mv "$STATE" "$archive"
else
  # The other receipts still describe the releases, the signing key, the publishing role and the alerts.
  shopt -s nullglob
  receipts=("$STATE"/cluster.* "$STATE"/kyverno-iam.*)
  ((${#receipts[@]})) || die "No cluster receipts to archive"
  mkdir -m 700 "$archive"
  mv "${receipts[@]}" "$archive"/
fi
echo "Moved the receipts to $archive. A new setup can start."
