#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard
[[ -s "$STATE/event-pattern.json" ]] || die "Run alerts setup"
event="$(jq -n --arg acct "$AWS_ACCOUNT_ID" --arg region "$AWS_REGION" --arg repo "$APP_REPO" '{version:"0",id:"00000000-0000-4000-8000-000000000000","detail-type":"Inspector2 Finding",source:"aws.inspector2",account:$acct,time:"2026-01-01T00:00:00Z",region:$region,resources:[],detail:{severity:"HIGH",status:"ACTIVE",resources:[{type:"AWS_ECR_CONTAINER_IMAGE",details:{awsEcrContainerImage:{repositoryName:$repo}}}]}}')"
aws events test-event-pattern --event-pattern "file://$STATE/event-pattern.json" --event "$event" | jq -e '.Result==true'
for change in '.detail.resources[0].details.awsEcrContainerImage.repositoryName="other/repo"' '.detail.severity="MEDIUM"' '.detail.status="CLOSED"'; do
  other="$(jq "$change" <<<"$event")"
  aws events test-event-pattern --event-pattern "file://$STATE/event-pattern.json" --event "$other" | jq -e '.Result==false'
done
echo "Event pattern checks passed. Confirm the SNS subscription and verify delivery with an Inspector finding."
