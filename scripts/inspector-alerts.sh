#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; confirm_account
: "${ALERT_EMAIL:?Set the alert address in .env}"
[[ -s "$STATE/app-repo.json" ]] || die "Run scripts/aws-prerequisites.sh first"
[[ ! -e "$STATE/inspector.started" ]] || die "The alert setup has already started. Follow docs/CLEANUP.md before another setup."
project_owner="$(ownership identity)"
ownership check app-repo >/dev/null
ownership preflight alerts
aws inspector2 batch-get-account-status --account-ids "$AWS_ACCOUNT_ID" >"$STATE/previous-inspector.json"
aws ecr get-registry-scanning-configuration --query 'scanningConfiguration' >"$STATE/previous-scanning.json"
inspector_ecr(){ jq -e --arg status "$1" 'any(.accounts[]; .resourceState.ecr.status==$status)' "$2" >/dev/null; }
# An ECR filter without a wildcard matches every repository name that contains it.
covered=no
if jq -e --arg repo "$APP_REPO" 'any(.rules[]?; .scanFrequency=="CONTINUOUS_SCAN" and
    any(.repositoryFilters[]; .filterType=="WILDCARD" and (.filter as $filter |
      ($filter | gsub("(?<c>[^a-z0-9*])"; "[\(.c)]") | gsub("[*]"; ".*")) as $pattern | $repo |
      test(if $filter | contains("*") then "^\($pattern)$" else $pattern end))))' "$STATE/previous-scanning.json" >/dev/null; then
  covered=yes
fi
change=none
if [[ "$covered" == yes ]] && jq -e '.scanType=="ENHANCED"' "$STATE/previous-scanning.json" >/dev/null; then
  inspector_ecr ENABLED "$STATE/previous-inspector.json" || die "Inspector does not report active ECR scanning"
  echo "The existing registry rules already scan $APP_REPO continuously and remain unchanged."
elif [[ "$ACCOUNT_USE" == dedicated ]]; then
  change=rules
else
  # In a shared account, change only the scan type, and only while no other project has a repository in this region.
  [[ "$covered" == yes ]] || die "The registry rules do not scan $APP_REPO continuously. Agree on a change with the other projects."
  [[ "${ENABLE_INSPECTOR_ECR:-no}" == yes ]] ||
    die "The registry uses basic scanning. Set ENABLE_INSPECTOR_ECR=yes after approval to activate Inspector for ECR in this region"
  inspector_ecr DISABLED "$STATE/previous-inspector.json" || die "Inspector reports an unexpected ECR status"
  ownership preflight scanning
  change=type
fi
touch "$STATE/inspector.started"
# Cleanup restores the saved registry-wide scan settings.
if [[ "$change" == rules ]]; then
  jq -n --arg repo "$APP_REPO" '[{scanFrequency:"CONTINUOUS_SCAN",repositoryFilters:[{filter:$repo,filterType:"WILDCARD"}]}]' >"$STATE/scan-rules.json"
  aws ecr put-registry-scanning-configuration --scan-type ENHANCED --rules "file://$STATE/scan-rules.json" >"$STATE/scanning-set.json"
  # Check Inspector separately because registry settings alone do not confirm coverage.
  aws inspector2 batch-get-account-status --account-ids "$AWS_ACCOUNT_ID" >"$STATE/inspector-status.json"
elif [[ "$change" == type ]]; then
  jq '.rules' "$STATE/previous-scanning.json" >"$STATE/scan-rules.json"
  aws inspector2 enable --resource-types ECR >"$STATE/inspector-enabled.json"
  # Activation also changes the registry to enhanced scanning. Both changes take some time.
  for ((attempt=1; ; attempt++)); do
    aws inspector2 batch-get-account-status --account-ids "$AWS_ACCOUNT_ID" >"$STATE/inspector-status.json"
    aws ecr get-registry-scanning-configuration | jq '{registryScanningConfiguration:.scanningConfiguration}' >"$STATE/scanning-set.json"
    if inspector_ecr ENABLED "$STATE/inspector-status.json" &&
      jq -e '.registryScanningConfiguration.scanType=="ENHANCED"' "$STATE/scanning-set.json" >/dev/null; then break; fi
    ((attempt < 60)) || die "Inspector did not activate ECR scanning. Review .state/inspector-status.json"
    sleep "${POLL_SECONDS:-5}"
  done
  jq -e --slurpfile rules "$STATE/scan-rules.json" '.registryScanningConfiguration.rules==$rules[0]' "$STATE/scanning-set.json" >/dev/null ||
    die "The activation changed the registry rules. Review .state/previous-scanning.json"
  echo "Inspector scans $APP_REPO continuously. The registry rules are unchanged."
fi
topic="$(aws sns create-topic --name "$TOPIC_NAME" --tags Key=Project,Value="$PROJECT_NAME" Key=ProjectOwner,Value="$project_owner" --query TopicArn --output text)"
printf '%s\n' "$topic" > "$STATE/topic-arn"
ownership check topic >/dev/null
jq --arg repo "$APP_REPO" '.detail.resources.details.awsEcrContainerImage.repositoryName=[$repo]' "$ROOT/platform/inspector-pattern.json" >"$STATE/event-pattern.json"
rule="$(aws events put-rule --name "$RULE_NAME" --event-pattern "file://$STATE/event-pattern.json" --state ENABLED --tags Key=Project,Value="$PROJECT_NAME" Key=ProjectOwner,Value="$project_owner" --query RuleArn --output text)"
printf '%s\n' "$rule" > "$STATE/rule-arn"
ownership check rule >/dev/null
# The SNS topic policy grants EventBridge permission to publish. The valid SNS policy actions do not include a wildcard.
jq -n --arg topic "$topic" --arg acct "$AWS_ACCOUNT_ID" '{
  Version:"2012-10-17", Id:"InspectorFindings", Statement:[
    {Sid:"OwnerAdmin",Effect:"Allow",Principal:{AWS:("arn:aws:iam::"+$acct+":root")},Action:["sns:GetTopicAttributes","sns:SetTopicAttributes","sns:ListTagsForResource","sns:ListSubscriptionsByTopic","sns:Subscribe","sns:Publish","sns:DeleteTopic"],Resource:$topic},
    {Sid:"EventBridgePublish",Effect:"Allow",Principal:{Service:"events.amazonaws.com"},Action:"sns:Publish",Resource:$topic}
  ]
}' >"$STATE/topic-policy.json"
aws sns set-topic-attributes --topic-arn "$topic" --attribute-name Policy --attribute-value "$(cat "$STATE/topic-policy.json")"
# Send a short text instead of the complete event. Inspector sends one event for each finding.
jq -n --arg topic "$topic" '"$.detail.resources[0].details.awsEcrContainerImage." as $image | [{Id:"SecurityAlerts",Arn:$topic,InputTransformer:{
  InputPathsMap:{severity:"$.detail.severity",vulnerability:"$.detail.packageVulnerabilityDetails.vulnerabilityId",title:"$.detail.title",
    repository:($image+"repositoryName"),digest:($image+"imageHash"),observed:"$.detail.firstObservedAt",finding:"$.detail.findingArn"},
  InputTemplate:(["<severity> vulnerability <vulnerability> in the ECR repository <repository>","<title>","Image: <digest>",
    "First observed: <observed>","Finding: <finding>"] | map("\"\(.)\"") | join("\n"))}}]' >"$STATE/targets.json"
aws events put-targets --rule "$RULE_NAME" --targets "file://$STATE/targets.json" | jq -e '.FailedEntryCount==0'
aws sns subscribe --topic-arn "$topic" --protocol email --notification-endpoint "$ALERT_EMAIL"
echo "Confirm the SNS email subscription. Inspector findings arrive after publication. Keep CI checks enabled."
