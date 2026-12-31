#!/usr/bin/env bash
# Test release signing and admission in a temporary Kind cluster with a local registry and temporary keys.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
umask 077
reports="$(cd "${1:?Build reports directory}" && pwd)"
manifest="${2:?SHA-256 of the build checksum manifest}"
for tool in docker helm jq kind kubectl openssl python3; do need "$tool"; done
cd "$ROOT"
load_tool_images
chart="$(sed -n 's/^KYVERNO_CHART_VERSION=//p' config.env.example)"
[[ -n "$chart" ]] || die "Missing Kyverno chart version"

# Accept only evidence that passes the checks made before publication.
read -r commit run attempt < <(jq -er '"\(.commit) \(.runId) \(.runAttempt)"' "$reports/build.json")
GITHUB_SHA="$commit" GITHUB_RUN_ID="$run" GITHUB_RUN_ATTEMPT="$attempt" BUILD_MANIFEST_SHA256="$manifest" \
  scripts/verify-build.sh "$reports"

# The random name identifies every resource that this run creates and may delete.
name="devsecops-eks-admission-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
if docker container inspect "$name-control-plane" >/dev/null 2>&1; then die "Cluster name already in use"; fi
work="$(mktemp -d "${TMPDIR:-/tmp}/devsecops-admission.XXXXXXXX")"
mkdir "$work"/{bin,helm,keys,registry,logs,release}
printf 'Local admission test %s with private directory %s\n' "$name" "$work"
use_context "$work/kubeconfig" "kind-$name"
export HELM_CACHE_HOME="$work/helm" HELM_CONFIG_HOME="$work/helm" HELM_DATA_HOME="$work/helm"

cleanup(){
  local status=$? owner
  trap - EXIT
  # Let background operations finish so that they cannot create resources after the removal.
  wait
  owner="$(docker container inspect --format '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' \
    "$name-control-plane" 2>/dev/null)" || owner=""
  if [[ "$owner" == "$name" ]]; then kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG" || status=1; fi
  docker rm -f "$name-registry" >/dev/null 2>&1 || true
  docker network rm "$name" "$name-signing" >/dev/null 2>&1 || true
  rm -rf "${work:?}"/{bin,helm,keys,registry,kubeconfig}
  if docker ps -a --format '{{.Names}}' | grep -F "$name" >&2; then status=1; fi
  exit "$status"
}
trap cleanup EXIT

wait_all(){
  local pid failed=0
  for pid in "$@"; do wait "$pid" || failed=1; done
  ((failed == 0)) || die "A parallel operation failed. Review $work/logs"
}
registry(){
  local port
  port="$(docker port "$name-registry" 443/tcp)"
  python3 -I scripts/local_registry.py "${port##*:}" "$work/tls.crt" "$@"
}
digest(){ awk -v name="$1" '$1 == name {found=$2} END {if (!found) exit 1; print found}' "$work/digests"; }

start_registry(){
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$name" \
    -addext "subjectAltName=DNS:$host,IP:127.0.0.1" -keyout "$work/keys/tls.key" -out "$work/tls.crt" \
    2>"$work/logs/openssl.log"
  jq -n '{distSpecVersion:"1.1.1",storage:{rootDirectory:"/var/lib/registry",gc:false},log:{level:"warn"},
    http:{address:"0.0.0.0",port:"443",tls:{cert:"/tls.crt",key:"/tls.key"}}}' >"$work/registry.json"
  docker network create "$name" >/dev/null
  docker network create --internal "$name-signing" >/dev/null
  docker create --name "$name-registry" --network "$name" --network-alias "$host" --publish 127.0.0.1::443 \
    --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$work/registry:/var/lib/registry" -v "$work/registry.json:/config.json:ro" \
    -v "$work/tls.crt:/tls.crt:ro" -v "$work/keys/tls.key:/tls.key:ro" "$REGISTRY_IMAGE" serve /config.json >/dev/null
  docker network connect --alias "$host" "$name-signing" "$name-registry"
  docker start "$name-registry" >/dev/null
}

create_cluster(){
  local node="$name-control-plane" trust="/etc/containerd/certs.d/$host" address
  KIND_EXPERIMENTAL_DOCKER_NETWORK="$name" kind create cluster --name "$name" --image "$KIND_IMAGE" \
    --kubeconfig "$KUBECONFIG" --wait 90s
  # Stop if the registry name could resolve to a public service.
  address="$(docker container inspect --format "{{(index .NetworkSettings.Networks \"$name\").IPAddress}}" "$name-registry")"
  [[ -n "$address" && "$(docker exec "$node" getent ahostsv4 "$host" | awk 'NR==1 {print $1}')" == "$address" ]] ||
    die "The registry name does not resolve to the local registry"
  docker exec "$node" mkdir -p "$trust"
  docker exec -i "$node" tee "$trust/ca.crt" <"$work/tls.crt" >/dev/null
  printf 'server = "https://%s"\n\n[host."https://%s"]\n  ca = "%s/ca.crt"\n' "$host" "$host" "$trust" |
    docker exec -i "$node" tee "$trust/hosts.toml" >/dev/null
  kube apply -f platform/namespace.yaml
  jq -n --rawfile ca "$work/tls.crt" '{admissionController:{caCertificates:{data:$ca},
    container:{extraEnvVars:[{name:"AWS_EC2_METADATA_DISABLED",value:"true"}]}}}' >"$work/values.json"
  "${HELM[@]}" upgrade --install kyverno kyverno --repo https://kyverno.github.io/kyverno/ --version "$chart" \
    --namespace kyverno --create-namespace -f platform/kyverno-values.yaml -f "$work/values.json" --wait --timeout 6m
}

# Sign each listed item of evidence with the selected key.
evidence(){
  local key="$work/keys/$1.key" image="$app@$2" item options statement
  statement="$work/statement-${2#sha256:}.json"
  shift 2
  options=(--yes --signing-config "$ROOT/platform/signing-config.json" --key "$key")
  for item in "$@"; do
    case "$item" in
      signature) cosign sign "${options[@]}" "$image";;
      sbom*) cosign attest "${options[@]}" --type cyclonedx --predicate "$work/$item.json" "$image";;
      release*)
        jq --arg digest "${image##*@}" '.digest = (.claimedDigest // $digest) | del(.claimedDigest)' \
          "$work/$item.json" >"$statement"
        cosign attest "${options[@]}" --type "$RELEASE_PREDICATE_TYPE" --predicate "$statement" "$image";;
    esac
  done
}
sign_images(){
  local key variant items release="$work/release/release-predicate.json" pids=()
  for key in release other; do
    (cd "$work" && cosign generate-key-pair --output-key-prefix "keys/$key")
    mv "$work/keys/$key.pub" "$work/$key.pub"
  done
  cp "$reports"/{SHA256SUMS,build.json,image-scan.json,sbom.cdx.json,advisories.json} "$work/release/"
  registry devsecops-eks/app push "$reports/image.tar" release unsigned untrusted unsigned-attested missing-sbom \
    missing-release other-sbom failed-gate failed-scan failed-advisory missing-claim other-digest conflicting altered \
    withdrawn >"$work/digests"
  scripts/sign-release.sh "$work/keys/release.key" "$app@$(digest valid)" "$work/release"

  cp "$release" "$work/release.json"
  cp "$work/release/sbom.cdx.json" "$work/sbom.json"
  jq '.metadata.component.properties |= map(if .name == "aquasecurity:trivy:ImageID"
    then .value = "sha256:" + "0" * 64 else . end)' "$work/sbom.json" >"$work/sbom-other.json"
  jq '.qualityGate = "FAIL"' "$release" >"$work/release-gate.json"
  jq '.imageScan = "FAIL"' "$release" >"$work/release-scan.json"
  jq '.advisoryCheck = "FAIL"' "$release" >"$work/release-advisory.json"
  jq 'del(.advisoryCheck)' "$release" >"$work/release-incomplete.json"
  jq '.claimedDigest = .digest' "$release" >"$work/release-other.json"
  while read -r variant key items; do
    # shellcheck disable=SC2086
    evidence "$key" "$(digest "$variant")" $items >"$work/logs/sign-$variant.log" 2>&1 &
    pids+=($!)
    if ((${#pids[@]} == 4)); then wait_all "${pids[@]}"; pids=(); fi
  done <<'VARIANTS'
index release signature sbom release
untrusted other signature sbom release
unsigned-attested release sbom release
missing-sbom release signature release
missing-release release signature sbom
other-sbom release signature sbom-other release
failed-gate release signature sbom release-gate
failed-scan release signature sbom release-scan
failed-advisory release signature sbom release-advisory
missing-claim release signature sbom release-incomplete
other-digest release signature sbom release-other
conflicting release signature sbom release release-gate
altered release signature sbom release
withdrawn release signature sbom release
VARIANTS
  wait_all "${pids[@]}"
  registry devsecops-eks/app alter "$(digest altered)"
}

# Record whether a command succeeds, or fails with the expected reason.
check(){
  local label="$1" expected="$2" output outcome=rejected result=FAIL
  if output="$("${@:3}" 2>&1)"; then outcome=accepted; fi
  output="${output//$'\n'/ }"
  if [[ "$expected" == accepted ]]; then
    if [[ "$outcome" == accepted ]]; then result=PASS; fi
  elif [[ "$outcome" == rejected && "$output" == *"$expected"* ]]; then
    result=PASS
  fi
  printf '%s\t%s\t%s\t%s\n' "$result" "$label" "$outcome" "$(tail -c 700 <<<"$output")" >>"$work/results.tsv"
  printf '%s  %s (%s)\n' "$result" "$label" "$outcome"
}
kube(){ "${KUBECTL[@]}" "$@"; }
dry_run(){ check "$1" "$2" kube create --dry-run=server -f -; }
verify_copy(){
  local copy
  copy="$(mktemp -d "$work/copy.XXXXXX")"
  cp "$work"/release/{build.json,image-scan.json,sbom.cdx.json,advisories.json} "$copy/"
  if [[ -n "${3:-}" ]]; then printf ' ' >>"$copy/$3"; fi
  scripts/verify-release.sh "$work/$1.pub" "$app@$(digest "$2")" "$copy"
}
poll(){
  local attempt
  for ((attempt=0; attempt<90; attempt++)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  die "Timed out waiting for: $*"
}
admitted(){ admission_pod "$app@$(digest valid)" | kube create --dry-run=server -f -; }
# Controllers retry a request that reaches a stopping replica. A replacement needs longer than this pause to start.
admitted_with_retry(){ admitted || { sleep 1; admitted; }; }
webhook(){ kube get validatingwebhookconfiguration kyverno-resource-validating-webhook-cfg -o json; }
webhook_removed(){ kube get --raw /readyz && ! webhook; }
evidence_webhook_removed(){ webhook | jq -e 'all(.webhooks[]; .name | contains("release-evidence") | not)'; }

approved="digest from the approved immutable repository"
signature="requires a signature from the trusted release key"
sbom="requires a signed CycloneDX SBOM"
release="requires one signed release attestation"
gates="must report PASS for every gate"

test_verification(){
  local file pids=()
  check "verify the signed release" accepted verify_copy release valid & pids+=($!)
  check "verify with another key" "accepted signatures do not match threshold" verify_copy other valid & pids+=($!)
  check "verify an altered attestation" "none of the attestations matched the predicate type" verify_copy release altered & pids+=($!)
  check "verify an unsigned image" "no signatures found" verify_copy release unsigned & pids+=($!)
  wait_all "${pids[@]}"; pids=()
  for file in image-scan.json advisories.json build.json sbom.cdx.json; do
    check "verify against a changed $file" "differs from the reports" verify_copy release valid "$file" & pids+=($!)
  done
  wait_all "${pids[@]}"
}
test_evidence(){
  local variant expected pids=()
  while IFS='|' read -r variant expected; do
    admission_pod "$app@$(digest "$variant")" | dry_run "$variant image" "$expected" & pids+=($!)
  done <<VARIANTS
valid|accepted
index|accepted
unsigned|$signature
untrusted|$signature
unsigned-attested|$signature
missing-sbom|$sbom
missing-release|$release
other-sbom|must describe this image
failed-gate|$gates
failed-scan|$gates
failed-advisory|$gates
missing-claim|$gates
other-digest|must name this image digest
conflicting|$release
altered|$release
VARIANTS
  wait_all "${pids[@]}"
}
test_references(){
  local valid unsigned
  valid="$(digest valid)"; unsigned="$app@$(digest unsigned)"
  admission_pod "$app:release" | dry_run "mutable tag" "$approved"
  admission_pod "$app:release@$valid" | dry_run "tag with a digest" "$approved"
  admission_pod docker.io/library/nginx:latest | dry_run "other registry" "$approved"
  admission_pod "registry.invalid/devsecops-eks/app@$valid" | dry_run "signed digest from another registry" "$approved"
  admission_pod "$host/devsecops-eks/other@$valid" | dry_run "signed digest from another repository" "$approved"
  admission_pod "$app@$valid" | jq --arg image "$unsigned" '.spec.initContainers = [.spec.containers[0] | .name = "init" | .image = $image]' |
    dry_run "unsigned init container" "$signature"
  admission_pod "$app@$valid" | jq '.spec.volumes = [{name:"data",image:{reference:"docker.io/library/nginx:latest"}}]' |
    dry_run "image volume" "Image volumes are not permitted"
}
test_workload(){
  local pod variant expected
  cp -R gitops/app "$work/app"
  sed -i "s|@sha256:[0-9a-f]\{64\}|@$(digest valid)|" "$work/app/deployment.yaml"
  # Add the registry address in the same way as Argo CD. The digest comes from the manifest.
  printf 'images:\n  - name: %s\n    newName: %s\n' "$GITOPS_IMAGE" "$app" >>"$work/app/kustomization.yaml"
  check "GitOps workload with the signed image" accepted kube apply -k "$work/app"
  check "GitOps workload rollout" accepted kube -n devsecops rollout status deployment/sample --timeout=2m
  pod="$(kube -n devsecops get pod -l app=sample -o jsonpath='{.items[0].metadata.name}')"
  while IFS='|' read -r variant expected; do
    kube -n devsecops get pod "$pod" -o json | jq --arg image "$app@$(digest "$variant")" '.spec.ephemeralContainers = [
      {name:"debug",image:$image,securityContext:.spec.containers[0].securityContext}]' |
      check "ephemeral container with the $variant image" "$expected" \
        kube replace --raw "/api/v1/namespaces/devsecops/pods/$pod/ephemeralcontainers?dryRun=All" -f -
  done <<VARIANTS
valid|accepted
unsigned|$signature
VARIANTS
  kube apply -k "$work/app" --dry-run=client -o yaml | sed "s|$(digest valid)|$(digest unsigned)|" |
    check "Deployment with the unsigned image" "$signature" kube apply --dry-run=server -f -
}
test_failures(){
  local valid unsigned attempt
  valid="$app@$(digest valid)"; unsigned="$app@$(digest unsigned)"
  kube -n kyverno delete pod --wait=false \
    "$(kube -n kyverno get pod -l app.kubernetes.io/component=admission-controller -o jsonpath='{.items[0].metadata.name}')"
  for attempt in 1 2 3 4 5; do
    check "signed image while a Kyverno replica restarts, request $attempt" accepted admitted_with_retry
  done
  admission_pod "$unsigned" | dry_run "unsigned image while a Kyverno replica restarts" "$signature"
  kube -n kyverno rollout status deployment/kyverno-admission-controller --timeout=90s
  admission_pod "$app@$(digest withdrawn)" | dry_run "image before evidence withdrawal" accepted
  registry devsecops-eks/app withdraw "$(digest withdrawn)"
  admission_pod "$app@$(digest withdrawn)" | dry_run "image after evidence withdrawal" "$release"

  docker stop -t 2 "$name-registry" >/dev/null
  admission_pod "$valid" | dry_run "registry unavailable" "Policy devsecops-release-evidence error"
  docker start "$name-registry" >/dev/null
  poll admitted

  # Restarting the pod closes connections that the API server could reuse.
  kube -n kyverno patch service kyverno-svc --type merge -p '{"spec":{"selector":{"devsecops.test/absent":"yes"}}}'
  kube -n kyverno delete pod -l app.kubernetes.io/component=admission-controller --timeout=60s
  kube -n kyverno rollout status deployment/kyverno-admission-controller --timeout=90s
  admission_pod "$valid" | dry_run "webhook unreachable" "failed calling webhook"
  kube -n kyverno patch service kyverno-svc --type merge -p '{"spec":{"selector":{"devsecops.test/absent":null}}}'
  poll admitted

  # Kyverno removes its webhook configuration when it is scaled to zero.
  kube -n kyverno scale deployment/kyverno-admission-controller --replicas=0
  poll webhook_removed
  admission_pod "$valid" | dry_run "Kyverno stopped" "devsecops-require-kyverno"
  admission_pod "$valid" | jq '.metadata.namespace = "default"' | dry_run "other namespace while Kyverno is stopped" accepted
  kube -n kyverno scale deployment/kyverno-admission-controller --replicas=2
  kube -n kyverno rollout status deployment/kyverno-admission-controller --timeout=90s
  poll admitted

  kube delete imagevalidatingpolicies.policies.kyverno.io devsecops-release-evidence
  poll evidence_webhook_removed
  admission_pod "$unsigned" | dry_run "evidence policy deleted" "does not currently enforce the release policies"
  apply_policies "$work/policy.json"
  poll admitted
  admission_pod "$unsigned" | dry_run "unsigned image after recovery" "$signature"
}

for ref in "$COSIGN_IMAGE" "$REGISTRY_IMAGE" "$KIND_IMAGE"; do docker pull --quiet --platform linux/amd64 "$ref"; done
# The registry uses a documentation account ID. Docker resolves the name to the local container on both networks.
host=123456789012.dkr.ecr.eu-central-1.amazonaws.com
app="$host/devsecops-eks/app"
start_registry

# Run Cosign without Internet access to show that signing and verification need no public service.
COSIGN_PASSWORD="$(openssl rand -hex 24)"
export COSIGN_PASSWORD
cat >"$work/bin/cosign" <<EOF
#!/bin/sh
exec docker run --rm --network "$name-signing" --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \\
  --security-opt no-new-privileges --tmpfs /tmp -e HOME=/tmp -e COSIGN_PASSWORD \\
  -e SSL_CERT_FILE="$work/tls.crt" -v "$ROOT/platform:$ROOT/platform:ro" -v "$work:$work" -w "$work" "$COSIGN_IMAGE" "\$@"
EOF
chmod 700 "$work/bin/cosign"
export PATH="$work/bin:$PATH"

create_cluster >"$work/logs/cluster.log" 2>&1 & cluster_pid=$!
sign_images 2>&1 | tee "$work/logs/signing.log"
test_verification
wait_all "$cluster_pid"
python3 scripts/render-policy.py "$app" "$work/release.pub" >"$work/policy.json"
apply_policies "$work/policy.json"
poll admitted
test_evidence
test_references
test_workload
test_failures

passed="$(grep -c '^PASS' "$work/results.tsv")"
total="$(wc -l <"$work/results.tsv")"
printf '%s of %s admission and verification checks passed. Results are in %s\n' "$passed" "$total" "$work/results.tsv"
[[ "$passed" == "$total" ]] || die "Admission test failed"
