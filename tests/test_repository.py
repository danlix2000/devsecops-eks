"""Check repository structure and configuration offline."""
import json
import pathlib
import re
import subprocess
import unittest

from app.server import DRAIN_SECONDS

ROOT = pathlib.Path(__file__).resolve().parents[1]


class RepositoryTests(unittest.TestCase):
    def read(self, name):
        return (ROOT / name).read_text()

    def test_all_shell_scripts_parse(self):
        for path in (ROOT / "scripts").glob("*.sh"):
            with self.subTest(path=path.name):
                subprocess.run(["bash", "-n", str(path)], check=True)

    def test_publish_after_security_gates(self):
        workflow = self.read(".github/workflows/release.yml")
        self.assertIn("needs: [ci, sonar]", workflow)
        self.assertLess(workflow.index("sonarqube-scan-action@"), workflow.index("run: scripts/check-quality-gate.sh"))
        self.assertLess(workflow.index("run: scripts/check-quality-gate.sh"), workflow.index("  build:\n"))
        self.assertIn("publish:\n    needs: build", workflow)
        self.assertIn("propose:\n    needs: publish", workflow)
        self.assertEqual(workflow.count("id-token: write"), 1)
        self.assertIn("environment: release", workflow)
        self.assertNotIn("pull_request_target", workflow)

    def test_documentation_links_refer_to_distributed_files(self):
        ignored = self.read(".gitignore").split()
        for path in (ROOT / "README.md", *(ROOT / "docs").glob("*.md")):
            for link in re.findall(r"\]\(([^)#]+)[^)]*\)", path.read_text()):
                if "://" not in link:
                    with self.subTest(path=path.name, link=link):
                        target = (path.parent / link).resolve()
                        self.assertTrue(target.exists())
                        self.assertNotIn(target.name, ignored)

    def test_documentation_links_refer_to_existing_headings(self):
        def headings(path):
            text = re.sub(r"(?ms)^\s*```.*?^\s*```$", "", path.read_text())
            titles = re.findall(r"(?m)^#+ (.+)$", text)
            return {re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-") for title in titles}
        for path in (ROOT / "README.md", *(ROOT / "docs").glob("*.md")):
            for link, anchor in re.findall(r"\]\(([^)#]*)#([^)]+)\)", path.read_text()):
                if "://" not in link:
                    with self.subTest(path=path.name, link=link, anchor=anchor):
                        self.assertIn(anchor, headings(path.parent / link if link else path))

    def test_documentation_pictures_are_used_and_contain_no_metadata(self):
        documents = {path: path.read_text() for path in (ROOT / "README.md", *(ROOT / "docs").glob("*.md"))}
        used = set()
        for path, text in documents.items():
            for link in re.findall(r"!\[[^\]]*\]\(([^)]+)\)|<img src=\"([^\"]+)\"", text):
                target = "".join(link)
                if "://" not in target:
                    with self.subTest(path=path.name, picture=target):
                        self.assertTrue((path.parent / target).is_file())
                    used.add((path.parent / target).resolve())
        files = {path for path in (ROOT / "docs").rglob("*") if path.is_file()}
        self.assertEqual({path for path in files if path.suffix != ".md"}, used)
        for picture in used:
            with self.subTest(picture=picture.name):
                content = picture.read_bytes()
                self.assertEqual(content[:8], b"\x89PNG\r\n\x1a\n")
                chunks, position = [], 8
                while position < len(content):
                    length = int.from_bytes(content[position:position + 4], "big")
                    chunks.append(content[position + 4:position + 8].decode())
                    position += length + 12
                self.assertEqual(chunks[-1], "IEND")
                # Text chunks can hold an editable diagram, a file path or other data that a review does not see.
                self.assertFalse({"tEXt", "zTXt", "iTXt", "eXIf", "tIME"} & set(chunks), chunks)

    def test_release_evidence_retains_each_report(self):
        workflow = self.read(".github/workflows/release.yml")
        evidence = workflow[workflow.index("name: release-evidence"):]
        for name in ("SHA256SUMS", "build.json", "sbom.cdx.json", "image-scan.json", "advisories.json", "release-predicate.json"):
            self.assertIn("reports/" + name, evidence)

    def test_public_evidence_excludes_verification_output(self):
        # Cosign output contains the registry address in plain text and in encoded statements.
        self.assertNotIn("verification.json", self.read(".github/workflows/release.yml"))

    def test_ci_read_only(self):
        workflow = self.read(".github/workflows/ci.yml")
        self.assertIn("contents: read", workflow)
        self.assertNotIn("id-token: write", workflow)
        self.assertNotIn("secrets.", workflow)

    def test_publish_checks_evidence_and_digest(self):
        script = self.read("scripts/publish-sign.sh")
        self.assertLess(script.index("scripts/verify-build.sh"), script.index("aws sts"))
        self.assertLess(script.index("scripts/verify-build.sh"), script.index("docker load"))
        self.assertIn("sha256sum -c", self.read("scripts/verify-build.sh"))
        self.assertLess(script.index("docker push"), script.index("scripts/sign-release.sh"))
        self.assertLess(script.index("scripts/sign-release.sh"), script.index("scripts/verify-release.sh"))
        self.assertLess(script.index("scripts/verify-release.sh"), script.index("release.json"))
        self.assertIn('ref="$uri@$digest"', script)

    def test_signer_versions_agree(self):
        workflow = self.read(".github/workflows/release.yml")
        version = re.search(r"cosign-release: '(v[\d.]+)'", workflow)[1]
        self.assertIn(f'.gitVersion == "{version}"', workflow)
        self.assertIn(f"# ghcr.io/sigstore/cosign/cosign:{version}\nCOSIGN_IMAGE=", self.read("tool-images.env"))

    def test_private_keys_are_ignored(self):
        self.assertTrue({"*.key", "*.pem", ".state/", "reports/"} <= set(self.read(".gitignore").split()))

    def test_deployment_safety(self):
        manifest = self.read("gitops/app/deployment.yaml")
        for item in ["maxUnavailable: 0", "maxSurge: 1", "replicas: 2", "readinessProbe:", "livenessProbe:", "runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "automountServiceAccountToken: false"]:
            self.assertIn(item, manifest)

    def test_public_manifests_omit_the_registry_address(self):
        # The address of a private ECR registry contains the AWS account ID.
        for path in (*(ROOT / "gitops").rglob("*"), *(ROOT / "platform").iterdir()):
            if path.is_file():
                with self.subTest(path=path.name):
                    self.assertNotRegex(path.read_text(), r"\.dkr\.ecr|arn:aws|(?<![0-9a-f])\d{12}(?![0-9a-f])")
        self.assertRegex(self.read("gitops/app/deployment.yaml"), r"(?m)^          image: registry\.invalid/devsecops@sha256:[0-9a-f]{64}$")
        self.assertIn("\nGITOPS_IMAGE=registry.invalid/devsecops\n", self.read("scripts/common.sh"))

    def test_addon_images_use_digests(self):
        expected = {"argocd": 2, "grafana": 1, "kyverno": 6, "prometheus": 3}
        for name, count in expected.items():
            with self.subTest(name=name):
                images = re.findall(r"(?m)^ +(?:tag|sha|digest): (.+)$", self.read(f"platform/{name}-values.yaml"))
                self.assertEqual(len(images), count)
                for image in images:
                    self.assertRegex(image, r"^(\S+@)?(sha256:)?[0-9a-f]{64}$")

    def test_addons_stay_private_and_namespaced(self):
        for name in ("argocd", "grafana", "kyverno", "prometheus"):
            self.assertNotRegex(self.read(f"platform/{name}-values.yaml"), r"(?i)LoadBalancer|NodePort|ingress:|password:|kind: ClusterRole")
        self.assertIn("createClusterRoles: false\n", self.read("platform/argocd-values.yaml"))
        self.assertIn("useClusterRole: false\n", self.read("platform/prometheus-values.yaml"))
        self.assertIn("\nrbac:\n  create: false\n", self.read("platform/prometheus-values.yaml"))
        self.assertIn("preinstall_disabled: true\n", self.read("platform/grafana-values.yaml"))

    def test_dashboard_queries_use_the_provisioned_source(self):
        dashboard = json.loads(self.read("platform/grafana-dashboard.json"))
        uid = re.search(r"uid: (\w+)", self.read("platform/grafana-values.yaml"))[1]
        self.assertEqual(len({panel["id"] for panel in dashboard["panels"]}), len(dashboard["panels"]))
        for panel in (panel for panel in dashboard["panels"] if panel["type"] == "stat"):
            # A panel without data uses the first colour, which must not suggest a healthy service.
            steps = panel["fieldConfig"]["defaults"]["thresholds"]["steps"]
            self.assertEqual([step["value"] for step in steps], [None, 0, 1])
            self.assertEqual(steps[0]["color"], "#9c9c9c")
        # Colours derived from random names can coincide, so these panels assign them in order.
        colours = {panel["title"]: panel["fieldConfig"]["defaults"]["color"]["mode"] for panel in dashboard["panels"]}
        self.assertEqual({colours["Requests per second by pod"], colours["Pods by image digest"]}, {"palette-classic"})
        for panel in dashboard["panels"]:
            for target in panel["targets"]:
                with self.subTest(panel=panel["title"]):
                    self.assertEqual(target["datasource"], {"type": "prometheus", "uid": uid})
                    self.assertRegex(target["expr"], r"up\{|sample_http_requests_total|kube_(deployment|pod)_|ALERTS\{")

    def test_plain_http_exception_stays_narrow(self):
        # The accepted risk covers one line and one rule, and only while the service stays internal.
        suppressed = [line.strip() for path in (ROOT / "app").rglob("*.py") for line in path.read_text().splitlines()
                      if re.search(r"(?i)#.*\b(nosonar|noqa|nosec|nosemgrep)\b", line)]
        self.assertEqual(len(suppressed), 1)
        self.assertRegex(suppressed[0], r"^self\.serve_forever\(\)  # NOSONAR\(S5332\) ")
        for name in ("sonar-project.properties", ".github/workflows/release.yml"):
            self.assertNotRegex(self.read(name), r"sonar\.(issue\.ignore|exclusions|coverage\.exclusions)")
        manifests = "\n".join(path.read_text() for path in (ROOT / "gitops").rglob("*.yaml"))
        self.assertEqual(re.findall(r"(?m)^\s*type: (ClusterIP|NodePort|LoadBalancer|ExternalName)$", manifests), ["ClusterIP"])
        self.assertNotRegex(manifests, r"(?m)^kind: \w*(Ingress|Gateway|Route)\w*$|\b(nodePort|hostPort|hostNetwork|externalIPs):")

    def test_shutdown_fits_within_the_pod_grace_period(self):
        manifest = self.read("gitops/app/deployment.yaml")
        grace, delay = (int(re.search(pattern, manifest)[1]) for pattern in (
            r"terminationGracePeriodSeconds: (\d+)", r"preStop:\n.*\n\s+sleep:\n\s+seconds: (\d+)"))
        build_limit = int(re.search(r"docker stop -t (\d+)", self.read("scripts/build-scan.sh"))[1])
        self.assertLess(DRAIN_SECONDS, build_limit)
        self.assertLess(delay + build_limit, grace)

    def test_runtime_image_removes_unused_components_offline(self):
        dockerfile = self.read("Dockerfile")
        instructions = [line.split()[0] for line in dockerfile.splitlines() if line and line[0].isupper()]
        self.assertEqual(instructions.count("FROM"), 2)
        self.assertNotIn("RUN", instructions[instructions.index("COPY"):])
        final = re.search(r"FROM scratch AS (\w+)\nCOPY --from=runtime / /\n", dockerfile)[1]
        # Docker accepts an unknown stage name without an error and would then reuse outdated layers.
        self.assertIn(f'build --no-cache-filter {final} -t "$image"\n', self.read("scripts/build-scan.sh"))
        for item in ("ensurepip", "site-packages/pip", "_sqlite3", "_ssl", "pyexpat", "apk-tools busybox", "compileall"):
            self.assertIn(item, dockerfile)
        # Deleting the package database would hide packages from the scanner instead of removing them.
        self.assertNotIn("/lib/apk", dockerfile)
        for line in dockerfile.splitlines():
            if "apk add" in line or "apk del" in line:
                self.assertIn("--no-network", line)
                self.assertNotIn("--allow-untrusted", line)
        # Only checksums make a download reproducible. Alpine signatures also cover older, vulnerable packages.
        downloads = re.findall(r"^ADD ((?:.*\\\n)*.*)", dockerfile, re.M)
        self.assertEqual(len(downloads), dockerfile.count("https://"))
        for download in downloads:
            self.assertRegex(download, r"^--checksum=sha256:[0-9a-f]{64} \\\n  https://dl-cdn\.alpinelinux\.org/")

    def test_inspector_rule_scoped(self):
        detail=json.loads(self.read("platform/inspector-pattern.json"))["detail"]
        self.assertEqual(detail["severity"],["HIGH","CRITICAL"])
        self.assertEqual(detail["status"],["ACTIVE"])
        self.assertEqual(detail["resources"]["type"],["AWS_ECR_CONTAINER_IMAGE"])

    def test_cleanup_requires_explicit_confirmation(self):
        script=self.read("scripts/cleanup.sh")
        self.assertLess(script.index("CONFIRM_DELETE"),script.index("eksctl delete"))
        self.assertIn("confirm_account",script)


if __name__=="__main__":
    unittest.main(verbosity=2)
