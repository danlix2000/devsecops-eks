#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
need gh; need docker; need python3
cd "$ROOT"
gh auth status
run_yaml_script dependency_locks.py --resolve
scripts/assert-locks.sh
echo "Review resolved SHAs, digests, upstream releases and git diff before committing."
