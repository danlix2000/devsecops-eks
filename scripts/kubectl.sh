#!/usr/bin/env bash
# Run kubectl against the verified project cluster only.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard
for argument in "$@"; do
  case "$argument" in
    --) break;;
    --kubeconfig|--kubeconfig=*|--context|--context=*|--cluster|--cluster=*|--server|--server=*|-s*|--user|--user=*|\
    --kuberc|--kuberc=*|--tls-server-name|--tls-server-name=*|--insecure-skip-tls-verify|--insecure-skip-tls-verify=*|\
    --certificate-authority|--certificate-authority=*)
      die "The project configuration sets the connection. Remove ${argument%%=*}";;
  esac
done
exec "${KUBECTL[@]}" "$@"
