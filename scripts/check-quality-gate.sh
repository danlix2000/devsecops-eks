#!/usr/bin/env bash
# Require a passed SonarQube quality gate and project measures within fixed limits for the commit that was just analysed.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"; need curl; need jq
: "${SONAR_HOST_URL:?}" "${SONAR_TOKEN:?}" "${SONAR_PROJECT_KEY:?}" "${GITHUB_SHA:?}"
[[ "$SONAR_HOST_URL" =~ ^(https://|http://127\.0\.0\.1:) ]] || die "SONAR_HOST_URL must use HTTPS"
[[ "$SONAR_PROJECT_KEY" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "Invalid SONAR_PROJECT_KEY"
# MIN_COVERAGE can raise the limit but never lower it.
coverage="${MIN_COVERAGE:-80}"
[[ "$coverage" =~ ^([89][0-9]|100)$ ]] || die "MIN_COVERAGE must be a whole number from 80 to 100"
task="$(sed -n 's/^ceTaskId=//p' .scannerwork/report-task.txt)"
[[ "$task" =~ ^[A-Za-z0-9_-]+$ ]] || die "The scanner did not report an analysis task"
api(){ curl -fsS --max-time 30 -H @- "${SONAR_HOST_URL%/}/api/$1" <<<"Authorization: Bearer $SONAR_TOKEN"; }
analysis="$(api "ce/task?id=$task" | jq -er '.task | select(.status == "SUCCESS") | .analysisId')" || die "The analysis did not complete"
[[ "$analysis" =~ ^[A-Za-z0-9_-]+$ ]] || die "Invalid analysis ID"
gate="$(api "qualitygates/project_status?analysisId=$analysis")" || die "Cannot read the quality gate"
jq -e '.projectStatus | .status == "OK" and all(.conditions[]?; .status == "OK")' <<<"$gate" >/dev/null || die "The quality gate failed"
jq -r '.projectStatus.conditions[]? | "PASS gate \(.metricKey) \(.actualValue) (fails if \(.comparator) \(.errorThreshold))"' <<<"$gate"

# The built-in gate checks only new code and passes a first analysis without evaluating a condition, so check the whole project.
newest="$(api "project_analyses/search?project=$SONAR_PROJECT_KEY&ps=1")" || die "Cannot read the analysis history"
jq -e --arg analysis "$analysis" --arg commit "$GITHUB_SHA" '.analyses[0] | .key == $analysis and .revision == $commit' <<<"$newest" >/dev/null ||
  die "The newest analysis does not belong to this commit"
measures="$(api "measures/component?component=$SONAR_PROJECT_KEY&metricKeys=coverage,security_rating,reliability_rating,security_hotspots")" ||
  die "Cannot read the project measures"
result="$(jq -er --argjson coverage "$coverage" '
  (.component.measures | map({(.metric): (.value | tonumber)}) | add) as $m |
  ["coverage", "at least \($coverage)", $m.coverage >= $coverage],
  ["security_rating", "1", $m.security_rating == 1],
  ["reliability_rating", "1", $m.reliability_rating == 1],
  ["security_hotspots", "0", $m.security_hotspots == 0] |
  "\(if .[2] then "PASS" else "FAIL" end) project \(.[0]) \($m[.[0]] // "missing") (required \(.[1]))"' <<<"$measures")" || die "Invalid project measures"
echo "$result"
[[ "$(grep -c '^PASS project ' <<<"$result")" == 4 ]] || die "The project measures do not meet the limits"
