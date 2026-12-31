#!/usr/bin/env bash
# Create the SonarQube Cloud project and store its settings in GitHub. This script can be repeated safely.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; need gh; need curl; need jq
[[ "${CONFIRM_REPOSITORY:-}" == "${GITHUB_REPOSITORY:?}" ]] || die "Set CONFIRM_REPOSITORY=$GITHUB_REPOSITORY after reviewing the target"
[[ "${SONAR_ORGANIZATION:-}" =~ ^[a-z0-9-]+$ ]] || die "Set SONAR_ORGANIZATION to the organisation key"
[[ "${SONAR_HOST_URL:-}" == https://sonarcloud.io || "${SONAR_HOST_URL:-}" == https://sonarqube.us ]] ||
  die "Set SONAR_HOST_URL to https://sonarcloud.io or https://sonarqube.us"
name="${GITHUB_REPOSITORY#*/}"; key="${SONAR_ORGANIZATION}_$name"
# Read the token without showing it. It never appears in an argument, a file or the output.
if [[ -t 0 ]]; then read -rsp "SonarQube token: " token; echo; else read -r token; fi
[[ "$token" =~ ^[A-Za-z0-9_-]+$ ]] || die "Enter the token as one line"
api(){ curl -q -fsS --max-time 40 -X "$1" -H @- "${@:3}" "$SONAR_HOST_URL/api/$2" <<<"Authorization: Bearer $token"; }
api GET authentication/validate | jq -e '.valid == true' >/dev/null || die "SonarQube rejected the token"
found="$(api GET "projects/search?organization=$SONAR_ORGANIZATION&projects=$key" | jq -er '.components | length')" ||
  die "Cannot read the projects of the organisation $SONAR_ORGANIZATION"
if [[ "$found" == 0 ]]; then
  # A project from the API has no automatic analysis, which would compete with the analysis in CI.
  api POST projects/create -d "organization=$SONAR_ORGANIZATION" -d "project=$key" --data-urlencode "name=$name" -d visibility=public >/dev/null ||
    die "Cannot create the project. The token needs permission to create projects."
fi
branch="$(api GET "project_branches/list?project=$key" | jq -er '.branches[] | select(.isMain) | .name')"
[[ "$branch" == main ]] || api POST project_branches/rename -d "project=$key" -d name=main
printf '%s' "$token" | gh secret set SONAR_TOKEN --repo "$GITHUB_REPOSITORY"
for pair in "SONAR_HOST_URL=$SONAR_HOST_URL" "SONAR_ORGANIZATION=$SONAR_ORGANIZATION" "SONAR_PROJECT_KEY=$key"; do
  gh variable set "${pair%%=*}" --body "${pair#*=}" --repo "$GITHUB_REPOSITORY"
done
echo "SonarQube project $key and its GitHub settings are ready."
