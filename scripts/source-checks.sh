#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
cd "$ROOT"
need docker; need jq; need git
load_tool_images
source scripts/scanners.sh
python3 -m unittest discover -s tests -p 'test_app.py' -v
# Require a successful exit and a valid report from each scanner.
scan_python "$ROOT/app" | jq -es '
  select(length == 1) | .[0] |
  select((.paths.scanned | length) > 0 and .errors == [] and .results == []) |
  .paths.scanned' || die "Semgrep failed or reported findings"
scan_history "$ROOT" | jq -es '. == [[]]' || die "Gitleaks failed or reported findings"
# Compare the inventory to the manifest so a change in pip file detection fails closed.
expected="$(awk '/^[a-z0-9]/{print $1}' requirements-dev.txt | LC_ALL=C sort)"
scan_files "$ROOT" vuln,misconfig,secret | jq -es --arg expected "$expected" '
  select(length == 1) | .[0] |
  select([.Results[] | .Vulnerabilities[]?, .Secrets[]?, .Misconfigurations[]?] == []) |
  [.Results[] | select(.Type=="pip" and .Target=="requirements-dev.txt") |
    .Packages[] | .Name + "==" + .Version] | sort |
    select(length > 0 and join("\n") == $expected)' || die "Trivy blocked source or missed locked packages"
