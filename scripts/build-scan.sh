#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
source "$(dirname "$0")/common.sh"
cd "$ROOT"
load_tool_images
source scripts/scanners.sh
need docker; need jq; need curl; need sha256sum
tag="$(release_tag)"
image="devsecops-local:$tag"
reports="${1:-$ROOT/reports}"
[[ ! -L "$reports" ]] || die "Unexpected reports symlink"
mkdir -p "$reports"
reports="$(cd "$reports" && pwd -P)"
entries="$(ls -A "$reports")"
[[ -z "$entries" ]] || die "Use an empty reports directory"

if ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  docker pull --platform linux/amd64 "$BASE_IMAGE"
fi
base_layers="$(docker image inspect "$BASE_IMAGE" | jq -ce '
  select(length == 1) | .[0] | select(.Os == "linux" and .Architecture == "amd64") |
  .RootFS.Layers | select(type == "array" and length > 0)')"
containers=()
library="$(mktemp -d)"
cleanup(){
  if ((${#containers[@]})); then docker rm -f "${containers[@]}" >/dev/null 2>&1 || true; fi
  docker image rm "$image-runtime" >/dev/null 2>&1 || true
  rm -rf "$library"
}
trap cleanup EXIT
build(){
  docker build --platform linux/amd64 --load --network=none \
    --build-arg "BASE_IMAGE=$BASE_IMAGE" --build-arg "APP_VERSION=$GITHUB_SHA" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.version=$tag" "$@" .
}
# The build stage must extend the pinned base. The final image must contain the same files in new layers.
build --target runtime -t "$image-runtime"
docker image inspect "$image-runtime" | jq -e --argjson base "$base_layers" '
  length == 1 and (.[0].RootFS.Layers | .[:($base | length)] == $base and length > ($base | length))' \
  >/dev/null || die "Unexpected base layers"
# The build cache can contain layers that were copied from an earlier build stage, so create the final layers again.
build --no-cache-filter release -t "$image"
id="$(docker image inspect "$image" | jq -er --argjson base "$base_layers" --arg sha "$GITHUB_SHA" --arg tag "$tag" '
  select(length == 1) | .[0] | select(.Os == "linux" and .Architecture == "amd64" and
    (.RootFS.Layers | length > 0) and $base - .RootFS.Layers == $base and
    .Config.User == "10001:10001" and .Config.Labels["org.opencontainers.image.revision"] == $sha and
    .Config.Labels["org.opencontainers.image.version"] == $tag) | .Id')" ||
  die "Unexpected image platform, inherited layers, user or labels"
[[ "$id" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Invalid local image ID"
printf 'Verified Linux amd64 image %s built from %s\n' "$id" "$BASE_IMAGE"

cid="$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 "$id")"
containers+=("$cid")
stage="$(docker create --network none "$image-runtime")"
containers+=("$stage")
python3 -I scripts/compare_filesystems.py <(docker export "$stage") <(docker export "$cid") app
docker container inspect "$cid" | jq -e --arg id "$id" '
  length == 1 and (.[0] | .State.Running == true and .Image == $id and
    .Config.User == "10001:10001" and .Mounts == [] and
    (.HostConfig | .ReadonlyRootfs == true and .Privileged == false and
      (.CapAdd | length) == 0 and any(.CapDrop[]; ascii_upcase == "ALL") and
      any(.SecurityOpt[]; . == "no-new-privileges" or . == "no-new-privileges=true")))' \
  >/dev/null || die "Unexpected container identity or security settings"
docker exec "$cid" python -I -c '
import os
from importlib.metadata import distributions
from importlib.util import find_spec
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines())
if (any(status[key].split() != ["10001"] * 4 for key in ("Uid", "Gid"))
        or int(status["CapEff"], 16) or int(status["CapBnd"], 16)
        or int(status["NoNewPrivs"]) != 1 or not os.statvfs("/").f_flag & os.ST_RDONLY):
    raise SystemExit("Unsafe application process or writable root file system")
print("Verified PID 1 as 10001:10001, empty effective and bounding capability sets, no new privileges and a read-only root")
removed = ("pip", "ensurepip", "_sqlite3", "_ssl", "_hashlib", "pyexpat")
if (any(find_spec(name) for name in removed) or any(distributions())
        or any(map(os.path.lexists, ("/bin/sh", "/bin/busybox", "/sbin/apk")))):
    raise SystemExit("Unexpected packages, modules or shell in the runtime image")
print("Verified a runtime without a shell, package managers or the removed native modules")
'
python_version="$(docker exec "$cid" python -I -c 'import platform; print(platform.python_version())')"
[[ "$python_version" =~ ^3\.13\.[0-9]+$ ]] || die "Unexpected Python version"
binding="$(docker port "$cid" 8080/tcp)"
[[ "$binding" =~ ^127\.0\.0\.1:[0-9]+$ ]] || die "Expected a loopback port"
export no_proxy=127.0.0.1
url="http://$binding"
wait_ready "$url/readyz" 30
curl -q --max-time 5 -fsS "$url/healthz" | jq -es 'length == 1 and .[0].status == "ok"' >/dev/null
curl -q --max-time 5 -fsS "$url/" | jq -es --arg sha "$GITHUB_SHA" '
  length == 1 and (.[0] | .service == "sample" and .version == $sha)' >/dev/null
metrics="$(curl -q --max-time 5 -fsS "$url/metrics")"
grep -Ex 'sample_http_requests_total\{code="200"\} [1-9][0-9]*' <<<"$metrics"
grep -Fx "sample_build_info{version=\"$GITHUB_SHA\"} 1" <<<"$metrics"
for ((attempt=1; attempt<=30; attempt++)); do
  health="$(docker container inspect --format '{{.State.Health.Status}}' "$cid")"
  [[ "$health" == healthy ]] && break
  [[ "$health" == starting && "$attempt" -lt 30 ]] || die "Docker health check failed"
  sleep 1
done
printf 'Docker health and HTTP checks passed for %s\n' "$GITHUB_SHA"
# Leave room for the preStop delay within the pod termination grace period. SIGKILL returns status 137.
docker stop -t 20 "$cid" >/dev/null
[[ "$(docker container inspect --format '{{.State.ExitCode}}' "$cid")" == 0 ]] ||
  die "Application did not exit cleanly on SIGTERM"
printf 'Application exited cleanly on SIGTERM\n'
# Test the C library of the final image with the base interpreter, because the final image has no ctypes module.
docker cp -q "$cid:/lib/ld-musl-x86_64.so.1" "$library/"
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g \
  --user "$(id -u):$(id -g)" -v "$library/ld-musl-x86_64.so.1:/lib/ld-musl-x86_64.so.1:ro" \
  -v "$ROOT/scripts/check_regcomp.py:/check.py:ro" "$BASE_IMAGE" python3 -I /check.py ||
  die "The C library of the final image fails the regcomp test"
printf 'Verified the regcomp fix in the C library of the final image\n'
cleanup
trap - EXIT

# Save the tag for transfer and bind both scans to the bytes exported here.
docker save "$image" -o "$reports/image.tar"
archive_sha="$(sha256sum "$reports/image.tar" | cut -d' ' -f1)"
scan_archive(){
  trivy_scan "$reports/image.tar:/image.tar" image --input /image.tar "$@"
  printf '%s  %s\n' "$archive_sha" "$reports/image.tar" | sha256sum -c --quiet - >&2 ||
    die "Archive changed during scanning"
}
scan_archive --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --list-all-pkgs --format json \
  >"$reports/image-scan.json"
scan_archive --format cyclonedx >"$reports/sbom.cdx.json"
jq -n --arg image "$image" --arg tag "$tag" --arg commit "$GITHUB_SHA" --arg id "$id" \
  --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" --arg base "$BASE_IMAGE" \
  --arg scanner "$TRIVY_IMAGE" --arg python "$python_version" --arg archive "$archive_sha" \
  '{localImage:$image,tag:$tag,commit:$commit,localImageId:$id,runId:$run,runAttempt:$attempt,
    baseImage:$base,trivyImage:$scanner,pythonVersion:$python,archiveSha256:$archive}' >"$reports/build.json"
# Write the advisory report before the checksum manifest so that publication verifies and attests it.
python3 -I scripts/check_advisories.py "$reports" >"$reports/advisories.json"
(cd "$reports"; sha256sum image.tar image-scan.json sbom.cdx.json build.json advisories.json > SHA256SUMS)
manifest="$(sha256sum "$reports/SHA256SUMS" | cut -d' ' -f1)"
BUILD_MANIFEST_SHA256="$manifest" scripts/verify-build.sh "$reports"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'manifest_sha256=%s\n' "$manifest" >> "$GITHUB_OUTPUT"
fi
