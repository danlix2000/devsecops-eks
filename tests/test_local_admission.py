"""Check that the local admission test removes only its own cluster and never uses AWS settings."""
import json
import re
import unittest

from helpers import DIGEST, ROOT, SHA, ScriptTest

SCRIPT = (ROOT / "scripts/test-local-admission.sh").read_text()


class LocalAdmissionTests(ScriptTest):
    def setUp(self):
        super().setUp()
        reports = self.root / "reports"
        reports.mkdir()
        (reports / "build.json").write_text(json.dumps({"commit": SHA, "runId": "42", "runAttempt": "2"}))
        (self.root / "config.env.example").write_text("KYVERNO_CHART_VERSION=1.0.0\n")
        (self.root / "temporary").mkdir()
        # The release tests cover this verifier.
        (self.root / "scripts/verify-build.sh").write_text("#!/bin/bash\n[[ $BUILD_MANIFEST_SHA256 == valid ]]\n")
        self.env.update(TMPDIR=str(self.root / "temporary"), DIGEST=DIGEST)
        self.stub("kind", ":")
        self.stub("openssl", ":")
        # Stop at the first image pull, then report the owner of the cluster container.
        self.stub("docker", """case "$1 $2" in
          "container inspect")
            if [[ "$*" != *--format* ]]; then [[ ${EXISTING:-no} == yes ]]; exit; fi
            if [[ ${OWNER:-} == self ]]; then name="${*: -1}"; echo "${name%-control-plane}"; else echo "${OWNER:-}"; fi;;
          "pull --quiet") exit 1;;
          *) :;;
        esac""")

    def run_test(self, manifest="valid", **env):
        self.log.write_text("")
        self.script("test-local-admission", "reports", manifest, ok=False, **env)
        return self.log.read_text()

    def test_cleanup_deletes_only_the_cluster_created_by_this_run(self):
        for owner in ("", "other-cluster", "devsecops-eks-other"):
            with self.subTest(owner=owner):
                self.assertNotIn("kind ", self.run_test(OWNER=owner))
        log = self.run_test(OWNER="self")
        name = re.search(r"kind delete cluster --name (\S+) --kubeconfig (\S+)", log)
        self.assertRegex(name[1], r"^devsecops-eks-admission-[0-9a-f]{8}$")
        self.assertTrue(name[2].startswith(str(self.root / "temporary")))
        self.assertIn(f"docker network rm {name[1]} {name[1]}-signing", log)

    def test_invalid_evidence_or_an_existing_name_stops_before_any_resource(self):
        for log in (self.run_test(manifest="changed"), self.run_test(EXISTING="yes")):
            self.assertNotRegex(log, r"kind |docker (?!container inspect)")
        self.assertEqual(list((self.root / "temporary").iterdir()), [])

    def test_private_keys_are_removed(self):
        self.run_test()
        for name in ("keys", "registry", "bin", "helm", "kubeconfig"):
            self.assertEqual(list((self.root / "temporary").glob("*/" + name)), [])

    def test_only_temporary_credentials_and_connections_are_used(self):
        self.assertIn('use_context "$work/kubeconfig" "kind-$name"', SCRIPT)
        for item in ("load_config", "awskms", "docker login", "docker push", ".state", "--insecure"):
            self.assertNotIn(item, SCRIPT)
        self.assertEqual(SCRIPT.count("kind delete cluster"), 1)


if __name__ == "__main__":
    unittest.main()
