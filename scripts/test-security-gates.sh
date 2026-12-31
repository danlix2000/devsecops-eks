#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"
need docker; need jq; need git
load_tool_images
source scripts/scanners.sh
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/code" "$tmp/deps" "$tmp/secrets"
# Check the report as well as the exit status to distinguish findings from scanner failures.
check(){
  local label=$1 expected=$2 query=$3 status=0
  shift 3
  "$@" > "$tmp/report.json" || status=$?
  [[ "$status" == "$expected" ]] || die "$label returned $status, expected $expected"
  jq -es "length == 1 and (.[0] | ($query))" "$tmp/report.json" >/dev/null ||
    die "$label missing expected scanner evidence"
  echo "PASS $label"
}

# These samples are data only. Never run the sample code or install the vulnerable package.
printf 'def parse(x):\n    return int(x)\n' > "$tmp/code/sample.py"
check "Semgrep clean" 0 '.errors == [] and .results == [] and
  any(.paths.scanned[]; endswith("sample.py"))' scan_python "$tmp/code"
printf 'def parse(x):\n    return eval(x)\n' > "$tmp/code/sample.py"
check "Semgrep unsafe" 1 '.errors == [] and any(.results[];
  (.check_id | split(".") | last) == "python-unsafe-eval" and (.path | endswith("sample.py")))' \
  scan_python "$tmp/code"

cp requirements-dev.txt "$tmp/deps/"
check "Trivy SCA clean" 0 '([.Results[].Vulnerabilities[]?] == []) and
  ([.Results[] | select(.Type=="pip" and .Target=="requirements-dev.txt") |
    .Packages[].Name] | sort == ["coverage","pyyaml"])' scan_files "$tmp/deps" vuln
printf 'requests==2.19.1\n' > "$tmp/deps/requirements-dev.txt"
check "Trivy SCA vulnerable" 42 'any(.Results[].Vulnerabilities[]?;
  .PkgName=="requests" and .InstalledVersion=="2.19.1" and
  (.Severity=="HIGH" or .Severity=="CRITICAL"))' scan_files "$tmp/deps" vuln

# Scan an isolated Git history without inherited hooks, identity or remotes.
sample_commit(){
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -C "$tmp/secrets" \
    -c core.hooksPath=/dev/null -c user.email=test@example.invalid -c user.name=Fixture "$@"
}
sample_commit init --quiet
printf 'credential = example\n' > "$tmp/secrets/sample.txt"
sample_commit add sample.txt
sample_commit commit -qm "Add a clean input for secret scanning"
check "Gitleaks clean" 0 '. == []' scan_history "$tmp/secrets"
check "Trivy secret clean" 0 '.SchemaVersion==2 and [.Results[]?.Secrets[]?] == []' \
  scan_files "$tmp/secrets" secret
python3 - "$tmp/secrets/sample.txt" <<'PY'
import pathlib, secrets, string, sys
suffix = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
pathlib.Path(sys.argv[1]).write_text('github_token = "gh' + 'p_' + suffix + '"\n')
PY
sample_commit commit -qam "Add a synthetic token for secret scanning"
check "Gitleaks synthetic" 42 'any(.[]; .RuleID=="github-pat" and .File=="sample.txt")' \
  scan_history "$tmp/secrets"
check "Trivy secret synthetic" 42 'any(.Results[].Secrets[]?; .RuleID=="github-pat")' \
  scan_files "$tmp/secrets" secret
