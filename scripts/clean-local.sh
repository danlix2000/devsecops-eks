#!/usr/bin/env bash
# Preview or delete the local images and temporary files of this project. Run it only while no validation is running.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
mode="${1:---preview}"
[[ $# -le 1 && ( "$mode" == --preview || "$mode" == --delete ) ]] || die "Usage: clean-local.sh [--preview|--delete]"
need docker
remove(){ if [[ "$mode" == --delete ]]; then "$@"; fi; }

# Select by the exact names that the scripts use. A Docker prune would also delete the data of other projects.
images="$(docker image ls --filter reference=devsecops-local --format '{{.Repository}}:{{.Tag}}')"
while read -r image; do
  [[ -n "$image" ]] || continue
  echo "Image $image"
  remove docker image rm "$image"
done <<<"$images"
directories="$(find "${TMPDIR:-/tmp}" "${XDG_CACHE_HOME:-$HOME/.cache}" -maxdepth 1 -type d -user "$(id -u)" \
  \( -name 'devsecops-host.????????' -o -name 'devsecops-admission.????????' -o -name devsecops-trivy \) 2>/dev/null || true)"
while read -r directory; do
  [[ -n "$directory" ]] || continue
  echo "Directory $directory ($(du -sh "$directory" | cut -f1))"
  remove rm -rf -- "$directory"
done <<<"$directories"

# The next resources need a decision by the operator.
containers="$(docker ps -a --filter name=devsecops-eks-admission- --format '{{.Names}}')"
networks="$(docker network ls --filter name=devsecops-eks-admission- --format '{{.Name}}')"
if [[ -n "$containers$networks" ]]; then
  echo "An admission test is running or was interrupted. Delete its resources by name after an interruption:"
  sed -nE 's/^(devsecops-eks-admission-[0-9a-f]{8})-control-plane$/  kind delete cluster --name \1/p' <<<"$containers"
  sed -nE 's/^(devsecops-eks-admission-[0-9a-f]{8}-registry)$/  docker rm -f \1/p' <<<"$containers"
  sed -nE 's/^(devsecops-eks-admission-[0-9a-f]{8}(-signing)?)$/  docker network rm \1/p' <<<"$networks"
fi
while IFS='=' read -r _ reference; do
  if docker image inspect "$reference" >/dev/null 2>&1; then
    echo "Kept a pinned tool image that other projects can use. Delete it with: docker image rm $reference"
  fi
done < <(grep -E '^[A-Z]+_IMAGE=' "$ROOT/tool-images.env")
if [[ "$mode" == --preview ]]; then echo "Preview only. Review every line, then run scripts/clean-local.sh --delete."; fi
