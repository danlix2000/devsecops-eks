from types import SimpleNamespace
from unittest.mock import patch

from helpers import DIGEST, LOCKS, SHA, ScriptTest

from scripts import python_locks


class LockTests(ScriptTest):
    def test_checked_formats_and_local_reuse(self):
        (self.workflows / "more.yaml").write_text(
            f'jobs: {{ci: {{uses: "./.github/workflows/test.yml"}}, build: {{steps: [{{uses: "org/repo/path@{SHA}"}}]}}}}\n')
        self.script("assert-locks")
        self.assertEqual(self.log.read_text(), "")

    def test_rejects_floating_quoted_inline_and_reusable_actions(self):
        other = self.workflows / "more.yaml"
        for value in ['"actions/checkout@v4"', "'org/repo/path@main'", "org/repo@1234",
                      'org/repo', 'docker://image:latest', "'./../escape'", '[]']:
            with self.subTest(value=value):
                other.write_text('jobs: {ci: {"uses": ' + value + '}}\n')
                self.script("assert-locks", ok=False)

    def test_rejects_missing_duplicate_and_ambiguous_yaml(self):
        for text in ["", "jobs: {}", "jobs: [", "jobs: {a: {uses: x, uses: y}}",
                     "jobs: {a: &x {uses: ./ok}, b: *x}"]:
            with self.subTest(text=text):
                self.workflow.write_text(text)
                self.script("assert-locks", ok=False)

    def test_image_definitions_are_data_and_publisher_bound(self):
        for text in [LOCKS + "touch injected\n", LOCKS + LOCKS, LOCKS.replace("python@", "other/python@"),
                     LOCKS.replace("ghcr.io/", "docker.io/ghcr.io/"), LOCKS.replace(DIGEST, "sha256:1"), LOCKS.replace("python@", "$(touch injected)@"),
                     LOCKS.split("\n", 1)[1]]:
            with self.subTest(text=text):
                (self.root / "tool-images.env").write_text(text)
                self.execute("bash", "-c", "source scripts/common.sh; load_tool_images", ok=False)
                self.assertFalse((self.root / "injected").exists())

    def test_resolver_preserves_structure_and_selects_matching_repository(self):
        other = self.workflows / "more.yaml"
        other.write_text('jobs: {ci: {uses: "org/repo/.github/workflows/ci.yml@v1"}} # Reusable workflow\n')
        self.stub("gh", f"""if [[ $1 == api ]]; then
          echo '{{"sha":"{SHA}", "html_url":"https://github.com/org/repo/commit/{SHA}"}}'
        fi""")
        (self.root / "tool-images.env").write_text(LOCKS.replace("python@" + DIGEST, "python:3.13-slim"))
        self.stub("docker", """if [[ $1 == image ]]; then echo '["wrong@sha256:1"]'; fi""")
        self.script("lock-dependencies", ok=False)
        self.assertIn("@v1", other.read_text())
        self.stub("docker", f"""if [[ $1 == image ]]; then echo '["wrong@sha256:1","docker.io/library/python@{DIGEST}"]'; fi""")
        self.script("lock-dependencies")
        self.assertIn(f'ci.yml@{SHA}"}}}} # Reusable workflow', other.read_text())
        self.assertEqual((self.root / "tool-images.env").read_text(), LOCKS)
        self.script("assert-locks")

    def test_wrong_action_repository_never_updates_workflow(self):
        before = "jobs: {ci: {uses: org/repo/workflow.yml@v1}}\n"
        self.workflow.write_text(before)
        self.stub("gh", f"""if [[ $1 == api ]]; then
          echo '{{"sha":"{SHA}", "html_url":"https://github.com/other/repo/commit/{SHA}"}}'
        fi""")
        self.script("lock-dependencies", ok=False)
        self.assertEqual(self.workflow.read_text(), before)

    def test_python_locks_reject_drift_unhashed_inputs_and_non_packages(self):
        dev = self.root / "requirements-dev.txt"
        pins = dev.read_text().splitlines()[1:]
        for invalid in [
            "coverage==7.18.0", pins[0].replace("==", ">="),
            pins[0].replace("sha256:", "sha1:"), pins[0][:-1],
            pins[0].split(" --hash", 1)[0], pins[0] + " --no-index",
            pins[0] + "\n-r external.txt", pins[0] + "\n" + pins[0],
            pins[0].replace("coverage", "unexpected"), "",
        ]:
            with self.subTest(invalid=invalid):
                dev.write_text(invalid + "\n" + pins[1] + "\n")
                self.script("assert-locks", ok=False)
        dev.write_text("\n".join(pins) + "\n")
        (self.root / "requirements.txt").write_text("flask==1.0.0\n")
        self.script("assert-locks", ok=False)

    def test_python_manifest_symlink_rejected_before_resolution(self):
        dev = self.root / "requirements-dev.txt"
        target = dev.rename(self.root / "hidden")
        dev.symlink_to(target)
        self.script("assert-locks", ok=False)

    def test_vulnerable_pyyaml_rejected_before_installation(self):
        dev = self.root / "requirements-dev.txt"
        line = next(line for line in dev.read_text().splitlines() if line.startswith("pyyaml=="))
        dev.write_text(dev.read_text().replace(line.split()[0], "pyyaml==6.0.4"))
        result = self.execute("python3", "-I", "scripts/python_locks.py", ok=False)
        self.assertIn("CVE-2026-142207", result.stderr)

    def test_installed_versions_and_import_paths_must_match(self):
        versions = python_locks.check_python_locks()
        prefix = str(self.root / "venv")
        modules = {
            "coverage": SimpleNamespace(__version__=versions["coverage"], __file__=prefix + "/coverage.py"),
            "yaml": SimpleNamespace(__version__=versions["pyyaml"], __file__=prefix + "/yaml.py"),
        }
        with (
            patch.object(python_locks, "sys", prefix="/usr", base_prefix="/usr"),
            self.assertRaisesRegex(ValueError, "isolated"),
        ):
            python_locks.check_installed(versions)
        with (
            patch.object(python_locks, "sys", prefix=prefix, base_prefix="/usr"),
            patch.object(python_locks, "import_module", side_effect=modules.__getitem__),
        ):
            python_locks.check_installed(versions)
            for attr, value, reason in (("__version__", "6.0.4", "pyyaml"), ("__file__", "/usr/lib/yaml.py", "outside")):
                with patch.object(modules["yaml"], attr, value), self.assertRaisesRegex(ValueError, reason):
                    python_locks.check_installed(versions)

    def test_active_environment_cannot_fall_back_to_system_yaml(self):
        self.stub("python3", "exit 0")
        self.script("assert-locks", VIRTUAL_ENV=str(self.root / "missing"), ok=False)
        self.assertEqual(self.log.read_text(), "")

    def test_trivy_must_use_publisher_registry(self):
        (self.root / "tool-images.env").write_text(
            LOCKS.replace("ghcr.io/aquasecurity/trivy", "other/trivy"))
        self.script("assert-locks", ok=False)
