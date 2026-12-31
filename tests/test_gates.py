"""Exercise gate orchestration with isolated reports. No scanner or cloud calls."""
import json
import shutil
import subprocess
import unittest

from helpers import ROOT, SHA, ScriptTest


class GateTests(ScriptTest):
    def setUp(self):
        super().setUp()
        # The fixture script commits only in a new, short-lived local repository.
        self.stub("git", 'exec "' + shutil.which("git") + '" "$@"')
        self.env["TMPDIR"] = str(self.root)
        self.stub("docker", r"""
        case "$*" in
          *"semgrep scan"*)
            if grep -q 'eval(' "$TMPDIR"/tmp.*/code/sample.py; then
              [[ ${FAULT:-} != crash ]] || exit 1
              echo '{"errors":[],"paths":{"scanned":["sample.py"]},"results":[{"check_id":"python-unsafe-eval","path":"sample.py"}]}'
              exit 1
            fi
            [[ ${FAULT:-} != empty ]] || exit 0
            echo '{"errors":[],"paths":{"scanned":["sample.py"]},"results":[]}' ;;
          *"git /repo"*)
            if grep -q github_token "$TMPDIR"/tmp.*/secrets/sample.txt; then
              echo '[{"RuleID":"github-pat","File":"sample.txt"}]'
              [[ ${FAULT:-} != secret_status ]] || exit 0
              exit 42
            fi
            echo '[]' ;;
          *"--scanners vuln "*)
            if grep -q requests "$TMPDIR"/tmp.*/deps/requirements-dev.txt; then
              echo '{"Results":[{"Vulnerabilities":[{"PkgName":"requests","InstalledVersion":"2.19.1","Severity":"HIGH"}]}]}'
              [[ ${FAULT:-} != sca_status ]] || exit 1
              exit 42
            fi
            if [[ ${FAULT:-} == missed ]]; then echo '{"Results":[]}'; exit 0; fi
            echo '{"Results":[{"Type":"pip","Target":"requirements-dev.txt","Packages":[{"Name":"pyyaml"},{"Name":"coverage"}]}]}' ;;
          *"--scanners secret "*)
            if grep -q github_token "$TMPDIR"/tmp.*/secrets/sample.txt; then
              echo '{"Results":[{"Secrets":[{"RuleID":"github-pat"}]}]}'
              exit 42
            fi
            echo '{"SchemaVersion":2}' ;;
          *) exit 97;;
        esac""")

    def test_all_fixture_decisions_and_isolation(self):
        result = self.script("test-security-gates")
        self.assertEqual(result.stdout.count("PASS "), 8)
        commands = self.log.read_text()
        self.assertNotIn("docker.sock", commands)
        self.assertNotIn("--skip-db-update", commands)
        self.assertEqual(commands.count("--network none"), 4)
        self.assertIn("--strict --error", commands)
        self.assertIn("--redact=100", commands)
        self.assertIn("--severity HIGH,CRITICAL", commands)
        self.assertFalse(list(self.root.glob("tmp.*")))

    def test_bad_reports_crashes_and_wrong_exit_codes_block(self):
        for fault in ("empty", "crash", "missed", "sca_status", "secret_status"):
            with self.subTest(fault=fault):
                self.script("test-security-gates", ok=False, FAULT=fault)

    def test_source_requires_real_inventory_and_nonempty_reports(self):
        # Isolate scanner decisions from the real socket tests in tests/test_app.py.
        (self.root / "tests").mkdir()
        (self.root / "tests/test_app.py").write_text(
            "import unittest\nclass Fixture(unittest.TestCase):\n    def test_fixture(self): pass\n")
        self.stub("git", '[[ "$*" == *"rev-parse --verify HEAD" ]]')
        self.stub("docker", r"""
        case "$*" in
          *"semgrep scan"*)
            echo '{"errors":[],"results":[],"paths":{"scanned":["server.py"]}}' ;;
          *"git /repo"*)
            [[ ${FAULT:-} != empty ]] || exit 0
            echo '[]' ;;
          *"--scanners vuln,misconfig,secret "*)
            [[ "$*" == *"--file-patterns pip:requirements-"* ]]
            [[ ${FAULT:-} != error ]] || exit 42
            if [[ ${FAULT:-} == missing ]]; then echo '{"Results":[]}'; exit 0; fi
            jq -Rn '{Results:[{Type:"pip",Target:"requirements-dev.txt",Packages:[
              inputs | select(test("^[a-z]")) | split(" ")[0] | split("==") |
              {Name:.[0],Version:.[1]}]}]}' <requirements-dev.txt ;;
          *) exit 97;;
        esac""")
        self.script("source-checks")
        for fault in ("empty", "missing", "error"):
            self.script("source-checks", ok=False, FAULT=fault)

    def test_db_refresh_requires_two_current_databases(self):
        self.stub("docker", """
        case "$*" in
          *--download-db-only*) :;;
          *--download-java-db-only*) [[ ${FAULT:-} != java ]];;
          *"version --format json"*) printf '%s' "$METADATA";;
          *) exit 97;;
        esac""")
        current = dict(UpdatedAt="2026-01-01T01:02:03.456Z", NextUpdate="2099-01-02T00:00:00.001Z")
        dbs = dict(VulnerabilityDB=dict(current, Version=2), JavaDB=dict(current, Version=1))
        self.script("refresh-trivy-db", METADATA=json.dumps(dbs))
        self.assertIn("--download-db-only", self.log.read_text())
        self.assertIn("--download-java-db-only", self.log.read_text())
        self.script("refresh-trivy-db", METADATA=json.dumps(dbs), FAULT="java", ok=False)
        for metadata in ("", "{}", json.dumps(dbs) * 2, json.dumps({"JavaDB": dbs["JavaDB"]})):
            self.script("refresh-trivy-db", METADATA=metadata, ok=False)
        for key in dbs:
            stale = {**dbs, key: dict(dbs[key], NextUpdate="2020-01-02T00:00:00Z")}
            self.script("refresh-trivy-db", METADATA=json.dumps(stale), ok=False)

    def quality_gate(self, ok=True, task="AZ_task-1", state="SUCCESS", status="OK", conditions=("OK",), newest="AZ_analysis-1",
                     revision=SHA, url="https://sonar.example", project="demo_app", minimum="", **measures):
        report = self.root / ".scannerwork/report-task.txt"
        report.parent.mkdir(exist_ok=True)
        report.write_text(f"projectKey=demo\nserverUrl=https://other.example\nceTaskId={task}\n")
        self.log.write_text("")
        gate = {"projectStatus": {"status": status, "conditions": [
            {"status": value, "metricKey": "new_coverage", "comparator": "LT", "errorThreshold": "80", "actualValue": "91.2"} for value in conditions]}}
        values = {"coverage": "93.7", "security_rating": "1.0", "reliability_rating": "1.0", "security_hotspots": "0", **measures}
        component = {"component": {"measures": [{"metric": name, "value": value} for name, value in values.items() if value is not None]}}
        # The stub rejects a missing token and answers only for the expected task, analysis and project.
        self.stub("curl", """
        [[ "$(cat)" == "Authorization: Bearer token-value" ]] || exit 22
        case "${!#}" in
          */api/ce/task?id=AZ_task-1) echo "{\\"task\\":{\\"status\\":\\"$STATE\\",\\"analysisId\\":\\"AZ_analysis-1\\"}}";;
          */api/qualitygates/project_status?analysisId=AZ_analysis-1) printf '%s' "$GATE";;
          */api/project_analyses/search?project=demo_app*) printf '%s' "$NEWEST";;
          */api/measures/component?component=demo_app*) printf '%s' "$MEASURES";;
          *) exit 97;;
        esac""")
        return self.script("check-quality-gate", ok=ok, SONAR_HOST_URL=url, SONAR_TOKEN="token-value", SONAR_PROJECT_KEY=project,
                           GITHUB_SHA=SHA, MIN_COVERAGE=minimum, STATE=state, GATE=json.dumps(gate), MEASURES=json.dumps(component),
                           NEWEST=json.dumps({"analyses": [{"key": newest, "revision": revision}] if newest else []}))

    def test_quality_gate_belongs_to_this_analysis(self):
        output = self.quality_gate(url="https://sonar.example/").stdout
        self.assertIn("PASS gate new_coverage 91.2", output)
        self.assertIn("PASS project coverage 93.7 (required at least 80)", output)
        calls = self.log.read_text()
        self.assertEqual(calls.count("https://sonar.example/api/"), 4)
        self.assertNotIn("token-value", calls)
        for name, options in {
            "failed condition": {"conditions": ("OK", "ERROR")}, "failed gate": {"status": "ERROR"},
            "gate not computed": {"status": "NONE", "conditions": ()}, "analysis not completed": {"state": "FAILED"},
            "another analysis": {"newest": "AZ_analysis-2"}, "another commit": {"revision": "f" * 40}, "no history": {"newest": ""},
        }.items():
            with self.subTest(name):
                self.quality_gate(ok=False, **options)
        for name, options in {"missing task": {"task": ""}, "altered task": {"task": "x&id=y"}, "plain HTTP": {"url": "http://sonar.example"},
                              "altered project": {"project": "demo_app&ps=9"}, "missing project": {"project": ""}}.items():
            with self.subTest(name):
                self.quality_gate(ok=False, **options)
                self.assertNotIn("curl", self.log.read_text())

    def test_quality_gate_requires_every_project_measure(self):
        # A first analysis has no gate condition, so only the project measures can reject it.
        # The number format depends on the jq version.
        self.assertRegex(self.quality_gate(conditions=()).stdout, r"PASS project security_rating 1(\.0)? ")
        self.assertIn("(required at least 93)", self.quality_gate(minimum="93").stdout)
        for name, options in {
            "low coverage": {"coverage": "79.9"}, "raised limit": {"minimum": "94"}, "security rating": {"security_rating": "2.0"},
            "reliability rating": {"reliability_rating": "3.0"}, "open hotspot": {"security_hotspots": "1"},
            **{f"missing {metric}": {metric: None} for metric in ("coverage", "security_rating", "reliability_rating", "security_hotspots")},
        }.items():
            with self.subTest(name):
                self.assertIn("FAIL project ", self.quality_gate(ok=False, conditions=(), **options).stdout)
        for minimum in ("79", "0", "101", "-1", "80.5", "80 or 1", "080"):
            with self.subTest(minimum=minimum):
                self.quality_gate(ok=False, minimum=minimum)
                self.assertNotIn("curl", self.log.read_text())


class WorkflowLocks(unittest.TestCase):
    def test_checked_in_locks_and_ci(self):
        subprocess.run(["scripts/assert-locks.sh"], cwd=ROOT, check=True)
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        release = (ROOT / ".github/workflows/release.yml").read_text()
        for workflow in (ci, release):
            self.assertNotIn("continue-on-error", workflow)
            self.assertIn("scripts/refresh-trivy-db.sh", workflow)
            self.assertEqual(workflow.count("uses: actions/setup-python@"),
                             workflow.count("scripts/setup-ci-python.sh"))
        self.assertLess(ci.index("refresh-trivy-db.sh"), ci.index("test-security-gates.sh"))
        self.assertLess(ci.index("test-security-gates.sh"), ci.index("source-checks.sh"))
        self.assertIn("cosign-release: 'v3.1.7'", release)
        self.assertIn("skipSignatureVerification: 'false'", release)
        setup = (ROOT / "scripts/setup-ci-python.sh").read_text()
        self.assertIn("--require-hashes --only-binary=:all:", setup)
        self.assertLess(setup.index("python_locks.py"), setup.index("pip --isolated"))
