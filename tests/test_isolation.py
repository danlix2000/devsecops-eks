"""Check that cluster operations reach only the project cluster and never use the operator's kubeconfig."""
import json
import re

from helpers import (ACCOUNT, CLUSTER_ARN, DIGEST, ENDPOINT, GITOPS_IMAGE, IMAGE, PROJECT, OWNER, REGION, REPO, ROOT, TAGS, ProjectTest,
                     kubeconfig)

UNSIGNED = "sha256:" + "c" * 64
OPERATIONS = {"install-addons": (), "bootstrap-gitops": (), "test-admission": (DIGEST, UNSIGNED),
              "validate-deployment": (DIGEST,), "validate-monitoring": (), "kubectl": ("get", "pods")}
FLAGS = {"kubectl": "--context", "helm": "--kube-context"}


class IsolationTests(ProjectTest):
    def setUp(self):
        super().setUp()
        self.owned_cluster()
        self.env.update({f"{name}_CHART_VERSION": "1.0.0" for name in ("ARGO", "KYVERNO", "PROMETHEUS", "GRAFANA")})
        self.stub("helm", """if [[ -n "${!HELM_KUBE@}" ]]; then echo "Unexpected Helm settings" >&2; exit 95; fi""")

    def assert_blocked(self, reason, scripts=OPERATIONS, **env):
        for name in scripts:
            with self.subTest(script=name, reason=reason):
                self.log.write_text("")
                self.assertIn(reason, self.script(name, *OPERATIONS[name], ok=False, **env).stderr)
                calls = [call for call in self.log.read_text().splitlines()
                         if re.match(r"kubectl|helm|eksctl|git|aws (?!sts get-caller-identity|eks describe-cluster )", call)
                         and not call.endswith(" config view --raw -o json")]
                self.assertEqual(calls, [])

    def assert_isolated(self):
        calls = [call for call in self.log.read_text().splitlines() if call.startswith(tuple(FLAGS))]
        for call in calls:
            tool = call.split()[0]
            self.assertTrue(call.startswith(f"{tool} --kubeconfig {self.kubeconfig} {FLAGS[tool]} {CLUSTER_ARN} "), call)
        return calls

    def test_missing_or_linked_kubeconfig_is_rejected(self):
        self.kubeconfig.unlink()
        self.assert_blocked("Missing or unsafe project kubeconfig")
        self.kubeconfig.symlink_to(self.operator_files[0])
        self.assert_blocked("Missing or unsafe project kubeconfig")
        self.kubeconfig.unlink()
        self.kubeconfig.mkdir()
        self.assert_blocked("Missing or unsafe project kubeconfig")

    def test_incorrect_context_is_rejected(self):
        renamed = kubeconfig()
        renamed["contexts"][0]["name"] = "other"
        redirected = kubeconfig()
        redirected["contexts"][0]["context"]["cluster"] = "unrelated"
        for config in (renamed, redirected, {}, {**kubeconfig(), "contexts": None}):
            self.save("kubeconfig", config)
            self.assert_blocked("does not match the verified cluster")
        self.kubeconfig.write_text("invalid")
        self.assert_blocked("does not match the verified cluster")

    def test_unrelated_cluster_is_rejected(self):
        unrelated = kubeconfig("unrelated", "https://unrelated.invalid")
        merged = {key: value + unrelated[key] if isinstance(value, list) else value
                  for key, value in kubeconfig().items()}
        for config in (unrelated, merged, kubeconfig(server="https://unrelated.invalid"),
                       kubeconfig(authority="other-ca"), kubeconfig(**{"insecure-skip-tls-verify": True}),
                       kubeconfig(**{"proxy-url": "https://unrelated.invalid"})):
            self.save("kubeconfig", config)
            self.assert_blocked("does not match the verified cluster")

    def test_account_region_and_live_cluster_must_match(self):
        self.assert_blocked("Wrong AWS account", CALLER="999999999999")
        for change in ({"arn": CLUSTER_ARN.replace(REGION, "us-east-1")}, {"arn": CLUSTER_ARN.replace(ACCOUNT, "9" * 12)},
                       {"endpoint": "https://replacement.invalid"}, {"createdAt": "2026-01-01T00:00:01Z"}, {"tags": {"Project": PROJECT}},
                       {"certificateAuthority": {"data": ""}}):
            self.live_response("eks-describe-cluster", cluster={**self.cluster, **change})
            self.assert_blocked("Cannot verify the project cluster")
        self.live_response("eks-describe-cluster", cluster=self.cluster)
        self.configure(AWS_REGION="us-east-1")
        self.assert_blocked("State belongs to a different account, region, project, repository or account use",
                            EXPECTED_REGION="us-east-1")

    def test_cluster_creation_writes_only_the_project_kubeconfig(self):
        for name in ("cluster.started", "cluster.json"):
            (self.state / name).unlink()
        (self.live / "eks-describe-cluster").unlink()
        self.assertIn("Review the existing project kubeconfig", self.script("create-cluster", ok=False).stderr)
        self.kubeconfig.unlink()
        self.script("create-cluster")
        log = self.log.read_text()
        self.assertRegex(log, r"eksctl create cluster .*--write-kubeconfig=false")
        self.assertIn(f"aws eks update-kubeconfig --name {PROJECT} --region {REGION} --kubeconfig {self.kubeconfig} "
                      f"--alias {CLUSTER_ARN}", log)
        self.assertEqual(len(self.assert_isolated()), 3)

    def test_kubeconfig_is_rewritten_only_for_the_owned_cluster(self):
        self.save("kubeconfig", kubeconfig("unrelated", "https://unrelated.invalid"))
        self.script("write-kubeconfig")
        self.script("kubectl", "get", "pods")
        self.live_response("eks-describe-cluster", cluster={**self.cluster, "tags": {}})
        self.log.write_text("")
        self.assertIn("Cannot verify the project cluster", self.script("write-kubeconfig", ok=False).stderr)
        self.assertNotIn("update-kubeconfig", self.log.read_text())
        self.assertTrue(self.kubeconfig.exists())

    def test_addon_installation_uses_the_explicit_context(self):
        policy = dict(Arn=f"arn:aws:iam::{ACCOUNT}:policy/{PROJECT}-kyverno-read", PolicyId="original")
        self.save("kyverno-iam.json", {"Policy": policy})
        self.live_response("iam-get-policy", Policy=policy)
        self.live_response("iam-list-policy-tags", Tags=TAGS)
        (self.state / "cosign.pub").write_text("-----BEGIN PUBLIC KEY-----\nTEST-ONLY\n-----END PUBLIC KEY-----\n")
        role = f"arn:aws:iam::{ACCOUNT}:role/{PROJECT}-kyverno"
        self.kubectl(f"""*"get sa"*) echo '{{"metadata":{{"annotations":{{"eks.amazonaws.com/role-arn":"{role}"}}}}}}';;
          apply*|wait*|*validatingadmissionpolicybinding*|*"create configmap grafana-dashboards"*) :;;""")
        self.script("install-addons")
        calls = self.assert_isolated()
        charts = [call for call in calls if call.startswith("helm")]
        self.assertEqual([re.search(r" upgrade --install (\S+)", call)[1] for call in charts],
                         ["kyverno", "argocd", "prometheus", "grafana"])
        for call in charts:
            # A registered repository or a floating version would change what the installer runs.
            self.assertRegex(call, r" --repo https://\S+ --version 1\.0\.0 .* --wait ")
        self.assertIn(f"eksctl create iamserviceaccount --cluster {PROJECT} --region {REGION} ", self.log.read_text())
        self.assertIn(f"--role-name {PROJECT}-kyverno ", self.log.read_text())
        self.assertIn(f" --tags Project={PROJECT},ProjectOwner={OWNER} ", self.log.read_text())
        kyverno = next(call for call in calls if "upgrade --install kyverno" in call)
        self.assertIn(f"-f {self.root}/platform/kyverno-values.yaml", kyverno)
        self.assertIn(f"admissionController.rbac.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn={role}", kyverno)
        login, read = json.loads((self.state / "kyverno-policy.json").read_text())["Statement"]
        self.assertEqual((login["Action"], login["Resource"]), ("ecr:GetAuthorizationToken", "*"))
        self.assertEqual(read["Action"], ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"])
        self.assertEqual(read["Resource"], f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{PROJECT}/app")
        waits = [call for call in calls if " wait " in call]
        self.assertEqual(len(waits), 1)
        for policy in ("validatingpolicies.policies.kyverno.io/devsecops-approved-images",
                       "imagevalidatingpolicies.policies.kyverno.io/devsecops-release-evidence"):
            self.assertIn(policy, waits[0])

    def bootstrap(self, image, source="d" * 40, released=True, **opts):
        manifest = re.sub(r"(source-commit: ).*", rf'\g<1>"{source}"',
                          re.sub(r"( image: ).*", rf"\g<1>{image}", (ROOT / "gitops/app/deployment.yaml").read_text()))
        (self.root / "published.yaml").write_text(manifest)
        self.stub("git", 'case "$3" in fetch) :;; show) cat published.yaml;; *) exit 98;; esac')
        self.kubectl('"apply -f -") cat >applied.yaml;; wait*|*validatingadmissionpolicybinding*) :;;')
        if released:
            self.live_response("ecr-describe-images", imageDetails=[{"imageDigest": DIGEST}])
        else:
            (self.live / "ecr-describe-images").unlink()
        return self.script("bootstrap-gitops", GITOPS_REPO_URL="https://github.com/org/demo.git", **opts)

    def test_argo_cd_receives_the_registry_address_that_git_omits(self):
        self.bootstrap(f"{GITOPS_IMAGE}@{DIGEST}")
        project, application = (self.root / "applied.yaml").read_text().split("\n---\n")
        self.assertIn(f'    kustomize:\n      images: ["{GITOPS_IMAGE}={REPO}"]\n', application)
        self.assertIn('sourceRepos: ["https://github.com/org/demo.git"]', project)
        self.assert_isolated()

    def test_bootstrap_requires_a_release_without_a_registry_address(self):
        for image, source in ((IMAGE, "d" * 40), (f"{GITOPS_IMAGE}:latest", "d" * 40), (f"{GITOPS_IMAGE}@{DIGEST}", "UNDEPLOYED")):
            with self.subTest(image=image, source=source):
                self.assertIn("Merge the first verified release", self.bootstrap(image, source, ok=False).stderr)
        # After a full cleanup, Git still names a release that the new repository does not contain.
        result = self.bootstrap(f"{GITOPS_IMAGE}@{DIGEST}", released=False, ok=False)
        self.assertIn(f"The ECR repository does not contain the release {DIGEST}", result.stderr)
        self.assertFalse((self.root / "applied.yaml").exists())

    def test_admission_test_requires_the_expected_policy_to_deny(self):
        denied = """*apply*)
          image="$(jq -r '.spec.containers[0].image')"
          if [[ "$image" == "$IMAGE" ]]; then exit 0; fi
          policy=devsecops-approved-images
          if [[ "$image" == *@sha256:* ]]; then policy=devsecops-release-evidence; fi
          echo "${DENIAL:-Policy $policy failed: reason}" >&2; exit 1;;"""
        self.kubectl(denied)
        self.script("test-admission", DIGEST, UNSIGNED, UNSIGNED.replace("c", "d"))
        self.assertEqual(self.log.read_text().count(" apply --dry-run=server "), 5)
        self.assertIn("differ from the signed release", self.script("test-admission", DIGEST, UNSIGNED, DIGEST, ok=False).stderr)
        for denial in ("connection refused", "Policy devsecops-release-evidence failed", "Policy devsecops-release-evidence error"):
            with self.subTest(denial=denial):
                result = self.script("test-admission", DIGEST, UNSIGNED, ok=False, DENIAL=denial)
                self.assertIn("Failed for unexpected reason", result.stderr)
        self.kubectl("*apply*) cat >/dev/null;;")
        self.assertIn("Unexpectedly allowed", self.script("test-admission", DIGEST, UNSIGNED, ok=False).stderr)

    def test_kubectl_wrapper_rejects_connection_overrides(self):
        self.script("kubectl", "-n", "devsecops", "get", "pods", "--server-side=false")
        self.assertTrue(self.assert_isolated()[-1].endswith("-n devsecops get pods --server-side=false"))
        for option in ("--context=other", "--context", "--kubeconfig", "--server=" + ENDPOINT, "-s", "--cluster=other",
                       "--user=other", "--kuberc=other", "--insecure-skip-tls-verify", "--tls-server-name=other"):
            with self.subTest(option=option):
                self.assertIn("Remove " + option.split("=")[0], self.script("kubectl", "get", "pods", option, ok=False).stderr)

    def test_cleanup_removes_only_the_project_kubeconfig(self):
        # Without this variable, eksctl edits the default kubeconfig.
        del self.env["KUBECONFIG"]
        plan = self.plan()
        self.kubeconfig.unlink()
        self.delete(plan)
        self.assertIn(f"eksctl delete cluster --name {PROJECT} --region {REGION} --wait\n", self.log.read_text())
        self.assertFalse(self.kubeconfig.exists())

    def test_scripts_and_guides_avoid_the_current_context(self):
        for path in (ROOT / "scripts").glob("*.sh"):
            script = "\n".join(line for line in path.read_text().splitlines() if not line.startswith("#"))
            with self.subTest(path=path.name):
                if path.name != "common.sh":
                    self.assertNotRegex(script, r"(?m)(^|[|;(!&]|\b(if|then|do|exec|command))\s*(kubectl|helm)\s")
                    self.assertNotIn("update-kubeconfig", script)
                use = re.search(r'"\$\{(KUBECTL|HELM)\[@\]\}"', script)
                # The local admission test connects only to the cluster that it creates.
                if use and path.name not in ("common.sh", "test-local-admission.sh"):
                    order = [script.index(step) for step in ("load_config", "aws_guard", "cluster_guard")]
                    self.assertEqual(order, sorted(order))
                    self.assertLess(order[-1], use.start())
        for path in (ROOT / "README.md", *(ROOT / "docs").glob("*.md")):
            with self.subTest(path=path.name):
                self.assertNotRegex(path.read_text(), r"(?m)(^|`)(kubectl|helm) ")
