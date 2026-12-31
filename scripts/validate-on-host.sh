#!/usr/bin/env bash
# Run from the root of the reviewed checkout.
set -Eeuo pipefail
umask 077
unset PYTHONHOME PYTHONPATH
export PYTHONDONTWRITEBYTECODE=1

failure() { printf 'Validation stopped. %s\n' "$*" >&2; exit 1; }
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --preflight && $1 != --container ) ]]; then
  failure "Usage: scripts/validate-on-host.sh [--preflight | --container]"
fi

for tool in bash git docker make jq python3.13 awk sed grep cmp cat cp cut date dirname head id \
  chmod ls mkdir mktemp rm sha256sum sleep sort tee touch uname
do
  command -v "$tool" >/dev/null || failure "Missing $tool."
done
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || failure "Use Linux x86-64."
[[ -d .git && "$(git rev-parse --show-toplevel)" == "$PWD" ]] ||
  failure "Run from the root of a full Git checkout with its own .git directory."
commit="$(git rev-parse --verify HEAD)"
printf 'Validating commit %s\n' "$commit"
[[ "$(git rev-parse --is-shallow-repository)" == false ]] || failure "Full Git history is required."
status="$(git status --porcelain --untracked-files=all)" || failure "Cannot inspect Git status."
[[ -z "$status" ]] || failure "Use a clean checkout containing the reviewed changes."
for script in assert-locks refresh-trivy-db test-security-gates source-checks build-scan verify-build test-build-integrity
do
  [[ -x "scripts/$script.sh" ]] || failure "Missing or non-executable scripts/$script.sh."
done
temporary="${TMPDIR:-/tmp}"
[[ -w "$temporary" && -x "$temporary" ]] || failure "A writable temporary directory is required."

python3.13 -I - <<'PY'
import os
import socket
import sys
import sysconfig

if (sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 13, 18)
        or sysconfig.get_config_var("Py_GIL_DISABLED")):
    sys.exit("Use the standard CPython 3.13.18 build to match CI.")
if not os.confstr("CS_GNU_LIBC_VERSION"):
    sys.exit("Use a glibc Linux host for the locked wheels.")
try:
    import ensurepip
    import venv
    ensurepip.version()
except (ImportError, OSError) as error:
    sys.exit(f"CPython requires venv and ensurepip. {error}")
try:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
except OSError as error:
    sys.exit(f"IPv4 loopback is required for the HTTP tests. {error}")
for host in ("github.com", "pypi.org", "files.pythonhosted.org", "ghcr.io", "registry-1.docker.io"):
    try:
        socket.getaddrinfo(host, 443)
    except OSError as error:
        sys.exit(f"Cannot resolve {host}. {error}")
PY

endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
[[ "$endpoint" == unix://* && ${DOCKER_HOST:-unix://} == unix://* ]] ||
  failure "Use a local Docker engine for the checkout and cache mounts."
platform="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" ||
  failure "Cannot connect to the local Docker engine."
[[ "$platform" == linux/amd64 ]] || failure "Use a Linux amd64 Docker engine."
if [[ ${1:-} == --container ]]; then
  command -v curl >/dev/null || failure "Missing curl."
  docker buildx version || failure "Install the Docker Buildx plugin."
  [[ ${BUILDX_BUILDER:-default} == default && ${DOCKER_BUILDKIT:-1} == 1 ]] ||
    failure "Use the local Docker engine's default BuildKit builder."
fi
printf '%s\n' 'Host prerequisites checked.'
if [[ ${1:-} == --preflight ]]; then exit 0; fi

work="$(mktemp -d "$temporary/devsecops-host.XXXXXXXX")"
printf 'Local validation directory %s\n' "$work"
export RUNNER_TEMP="$work" TMPDIR="$work" VIRTUAL_ENV="$work/venv"
python3.13 -I -m venv "$VIRTUAL_ENV"
export PATH="$VIRTUAL_ENV/bin:$PATH"
python="$VIRTUAL_ENV/bin/python3"
"$python" -I scripts/python_locks.py

# Compare the release tag with the workflow. Annotated tags require the peeled commit.
refs="$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  git -C "$work" ls-remote --exit-code --tags https://github.com/sigstore/cosign-installer.git \
  'refs/tags/v4.1.4' 'refs/tags/v4.1.4^{}')"
resolved="$(awk '$2 == "refs/tags/v4.1.4" {tag=$1}
                $2 == "refs/tags/v4.1.4^{}" {commit=$1}
                END {print (commit ? commit : tag)}' <<<"$refs")"
pin="$(sed -nE 's|^[[:space:]]*- uses: sigstore/cosign-installer@([a-f0-9]{40}) # v4\.1\.4$|\1|p' .github/workflows/release.yml)"
[[ "$pin" == 881c63bd87e38389154debd8331404ce7ca8a3ab && "$pin" == "$resolved" ]] ||
  failure "Cosign installer tag or workflow pin mismatch."
printf 'Cosign installer v4.1.4 matches %s\n' "$resolved"

pip=("$python" -I -m pip --isolated --require-virtualenv --disable-pip-version-check --no-cache-dir)
locked=(--only-binary=:all: --require-hashes -r requirements-dev.txt)
for version in 3.12 3.13
do
  "${pip[@]}" download "${locked[@]}" --python-version "$version" --implementation cp \
    --abi "cp${version/./}" --dest "$work/wheels-$version"
done
"${pip[@]}" install "${locked[@]}" --no-index --find-links "$work/wheels-3.13"
"${pip[@]}" check
"$python" -I scripts/python_locks.py --check-installed

scripts/assert-locks.sh
make test-offline
make test

source scripts/common.sh
load_tool_images
for ref in "$BASE_IMAGE" "$TRIVY_IMAGE" "$SEMGREP_IMAGE" "$GITLEAKS_IMAGE"
do
  docker pull --platform linux/amd64 "$ref"
  [[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ref")" == linux/amd64 ]] ||
    failure "Unexpected image platform for $ref."
done
scripts/refresh-trivy-db.sh
scripts/test-security-gates.sh
scripts/source-checks.sh

if [[ ${1:-} == --container ]]; then
  status="$(git status --porcelain --untracked-files=all)"
  [[ -z "$status" && "$(git rev-parse --verify HEAD)" == "$commit" ]] ||
    failure "Checkout changed during validation."
  # Local run identifiers keep the release tag format without contacting a CI service.
  run="$(date +%s%N)"
  export GITHUB_SHA="$commit" GITHUB_RUN_ID="$run" GITHUB_RUN_ATTEMPT=1
  reports="$work/reports"
  GITHUB_OUTPUT="$work/build-output" scripts/build-scan.sh "$reports" | tee "$work/container-validation.log"
  digest="$(sed -n 's/^manifest_sha256=//p' "$work/build-output")"
  export BUILD_MANIFEST_SHA256="$digest"
  scripts/test-build-integrity.sh "$reports" | tee -a "$work/container-validation.log"
  printf 'Verified local build in %s with manifest SHA-256 %s\n' "$reports" "$digest"
fi
printf '%s\n' 'Host checks completed. Review the results before any further work.'
