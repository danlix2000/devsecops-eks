#!/usr/bin/env bash
# Sourced by scanner entry points after common.sh and load_tool_images.
# A per-job cache is outside the checkout, reports and Docker build context.
trivy_scan(){
  local input=$1 cache
  shift
  cache="${RUNNER_TEMP:-${XDG_CACHE_HOME:-$HOME/.cache}}/devsecops-trivy"
  [[ ! -L "$cache" ]] || die "Unexpected Trivy cache symlink"
  mkdir -p -m 700 "$cache" || die "Cannot create Trivy cache"
  local -a mounts=(-v "$cache:/cache")
  if [[ -n "$input" ]]; then mounts+=(-v "$input:ro"); fi
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_CACHE_DIR=/cache \
    "${mounts[@]}" "$TRIVY_IMAGE" "$@"
}

scan_files(){
  local dir=$1 scanners=$2
  trivy_scan "$dir:/src" fs --file-patterns 'pip:requirements-.*\.txt' \
    --scanners "$scanners" --severity HIGH,CRITICAL --exit-code 42 --list-all-pkgs --format json \
    --skip-dirs /src/.git --skip-dirs /src/reports --skip-dirs /src/.state /src
}

scan_python(){
  docker run --rm --network none -v "$1:/src:ro" -v "$ROOT/platform/semgrep.yml:/rules.yml:ro" \
    "$SEMGREP_IMAGE" semgrep scan --config /rules.yml --metrics=off --disable-version-check \
    --strict --error --json /src
}

scan_history(){
  git -C "$1" rev-parse --verify HEAD >/dev/null || die "Missing Git history"
  docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$1:/repo:ro" "$GITLEAKS_IMAGE" git /repo --redact=100 --no-banner --exit-code 42 \
    --report-format json --report-path -
}
