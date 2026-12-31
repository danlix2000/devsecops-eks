#!/usr/bin/env bash
# Check that Prometheus reaches every application pod and that Grafana can show the results.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; cluster_guard; need curl
prometheus=http://127.0.0.1:19090; grafana=http://127.0.0.1:13000
"${KUBECTL[@]}" -n monitoring port-forward svc/prometheus-server 19090:80 >"$STATE/prometheus-forward.log" 2>&1 & forwards=($!)
"${KUBECTL[@]}" -n monitoring port-forward svc/grafana 13000:80 >"$STATE/grafana-forward.log" 2>&1 & forwards+=($!)
trap 'kill "${forwards[@]}" 2>/dev/null || true' EXIT
curl -q --retry 20 --retry-delay 1 --retry-all-errors --max-time 5 -fsS "$prometheus/-/ready" "$grafana/api/health" >/dev/null
query(){ curl -q --max-time 10 -fsS --get --data-urlencode "query=$1" "$prometheus/api/v1/query" | jq -ce '.data.result'; }

"${KUBECTL[@]}" -n devsecops get pods -l app=sample -o json |
  jq -ce '[.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name] | sort' >"$STATE/expected-pods.json"
query 'up{job="devsecops-app"} == 1' | jq -ce --slurpfile pods "$STATE/expected-pods.json" \
  '[.[].metric.pod] | sort | select(length > 0 and . == $pods[0])' || die "Prometheus does not reach every application pod"
query 'sum(rate(sample_http_requests_total[1m])) > 0' | jq -e 'length == 1' >/dev/null || die "Missing application request metrics"
query 'kube_deployment_status_replicas_available{deployment="sample"} == kube_deployment_spec_replicas' |
  jq -e 'length == 1' >/dev/null || die "The Deployment has fewer available pods than requested"
curl -q --max-time 10 -fsS "$prometheus/api/v1/rules?type=alert" | jq -ce '[.data.groups[].rules[] | {name, state, health}]
  | select((map(.name) | sort) == ["SampleReplicasMissing", "SampleUnavailable"] and all(.health == "ok" and .state == "inactive"))' ||
  die "Expected two healthy alert rules without an active alert"

# Grafana must reject anonymous requests and the password that a default installation uses.
status(){ curl -q --max-time 10 -sS -o /dev/null -w '%{http_code}' "$@" "$grafana/api/search"; }
[[ "$(status)" == 401 && "$(status --user admin:admin)" == 401 ]] || die "Grafana accepts anonymous or default access"
password="$("${KUBECTL[@]}" -n monitoring get secret grafana -o json | jq -er '.data["admin-password"] | @base64d')"
# A configuration file on standard input keeps the password out of the process list.
api(){ printf 'user = "admin:%s"\n' "$password" | curl -q --config - --max-time 15 -fsS "$@"; }
api "$grafana/api/datasources/uid/prometheus/health" | jq -ce 'select(.status == "OK") | {status}' || die "Grafana cannot query Prometheus"
dashboard="$(api "$grafana/api/dashboards/uid/sample")"
jq -c '{from: "now-15m", to: "now", queries: [.dashboard.panels[] | .title as $title | .targets[] |
  {refId: "\($title) \(.refId)", datasource, expr, instant: true, range: false}]}' <<<"$dashboard" >"$STATE/panel-queries.json"
api -H 'Content-Type: application/json' --data "@$STATE/panel-queries.json" "$grafana/api/ds/query" | jq -re '.results | to_entries |
  if length > 0 and all(.value.status == 200 and ([.value.frames[].data.values[]? | length] | add // 0) > 0)
  then "Grafana returned data for \(length) panel queries." else error("empty panel: \(map(select((.value.frames | length) == 0) | .key))") end'
echo "Monitoring checks passed."
