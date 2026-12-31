#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard
write_kubeconfig
cluster_guard
printf 'Wrote %s with context %s\n' "$KUBECONFIG" "$KUBE_CONTEXT"
