"""Isolated script fixtures. External commands fail unless explicitly simulated."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "123456789012"
REGION = "eu-central-1"
PROJECT = "devsecops-eks"
PROFILE = "project-profile"
REPO = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{PROJECT}/app"
SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
IMAGE = f"{REPO}@{DIGEST}"
GITOPS_IMAGE = "registry.invalid/devsecops"
TAG = f"sha-{SHA}-42-2"
OWNER = "a" * 32
CLUSTER_ARN = f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/{PROJECT}"
ENDPOINT = "https://fixture.invalid"
# The receipt contains the network and the token issuer, because a verification needs both after the deletion.
CLUSTER = dict(arn=CLUSTER_ARN, createdAt="2026-01-01T00:00:00Z", endpoint=ENDPOINT, vpc="vpc-0example",
               issuer=f"https://oidc.eks.{REGION}.amazonaws.com/id/EXAMPLE")
TAGS = [{"Key": "Project", "Value": PROJECT}, {"Key": "ProjectOwner", "Value": OWNER}]
LOCKS = "".join(f"{k}={v}@{DIGEST}\n" for k, v in {
    "BASE_IMAGE": "python", "TRIVY_IMAGE": "ghcr.io/aquasecurity/trivy",
    "SEMGREP_IMAGE": "semgrep/semgrep", "GITLEAKS_IMAGE": "ghcr.io/gitleaks/gitleaks",
    "COSIGN_IMAGE": "ghcr.io/sigstore/cosign/cosign",
    "REGISTRY_IMAGE": "ghcr.io/project-zot/zot-minimal-linux-amd64", "KIND_IMAGE": "kindest/node",
}.items())


class ScriptTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls"
        self.log.touch()
        self.env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.root),
            "PYTHONDONTWRITEBYTECODE": "1", "AWS_EC2_METADATA_DISABLED": "true",
            "GIT_CONFIG_NOSYSTEM": "1", "LOG": str(self.log),
        }
        if sys.prefix != sys.base_prefix:
            self.env["VIRTUAL_ENV"] = sys.prefix
        for command in ("aws", "docker", "kubectl", "gh", "eksctl", "helm", "cosign", "curl", "git"):
            self.stub(command, 'echo "Unexpected external command" >&2; exit 98')
        shutil.copytree(ROOT / "scripts", self.root / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.workflow = self.workflows / "test.yml"
        self.workflow.write_text(f"jobs:\n  test:\n    steps:\n      - uses: actions/checkout@{SHA}\n")
        (self.root / "tool-images.env").write_text(LOCKS)
        for filename in ("requirements.txt", "requirements-dev.txt"):
            shutil.copyfile(ROOT / filename, self.root / filename)
        self.configure()

    def configure(self, **settings):
        settings = {"AWS_ACCOUNT_ID": ACCOUNT, "AWS_PROFILE": PROFILE, "AWS_REGION": REGION, "PROJECT_NAME": PROJECT,
                    "ACCOUNT_USE": "dedicated", "GITHUB_REPOSITORY": "org/demo", **settings}
        (self.root / ".env").write_text("".join(f'{key}="{value}"\n' for key, value in settings.items()
                                                if value is not None))

    def stub(self, command, script):
        executable = self.bin / command
        executable.write_text('#!/bin/bash\nset -eu\necho "' + command + ' $*" >>"$LOG"\n' + script + '\n')
        executable.chmod(0o700)

    def execute(self, *cmd, ok=True, **env):
        result = subprocess.run(cmd, cwd=self.root, env={**self.env, **env}, text=True,
                                capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode == 0, ok,
                         f"{cmd} returned {result.returncode}\n{result.stdout}\n{result.stderr}\n{self.log.read_text()}")
        return result

    def script(self, name, *args, **opts):
        return self.execute(f"scripts/{name}.sh", *args, **opts)


def kubeconfig(name=CLUSTER_ARN, server=ENDPOINT, authority="fixture-ca", **settings):
    """Return the content that the AWS CLI writes for one cluster."""
    return {"apiVersion": "v1", "kind": "Config", "current-context": name,
            "clusters": [{"name": name, "cluster": {"server": server, "certificate-authority-data": authority,
                                                    **settings}}],
            "contexts": [{"name": name, "context": {"cluster": name, "user": name}}],
            "users": [{"name": name, "user": {"exec": {"command": "aws"}}}]}


class ProjectTest(ScriptTest):
    """Simulate the project account and cluster. The simulated tools share the unsafe defaults of the real ones."""

    def setUp(self):
        super().setUp()
        self.state = self.root / ".state"
        self.state.mkdir()
        self.kubeconfig = self.state / "kubeconfig"
        self.identity = dict(account=ACCOUNT, region=REGION, project=PROJECT, repository="org/demo", use="dedicated", owner=OWNER)
        self.save("identity.json", self.identity)
        # The operator's own configuration must remain unused and unchanged.
        self.operator_files = [self.root / ".kube/config", self.root / "operator-kubeconfig"]
        self.operator_files[0].parent.mkdir()
        for path in self.operator_files:
            path.write_text(json.dumps(kubeconfig("unrelated", "https://unrelated.invalid")))
        self.addCleanup(self.check_operator_files, self.operator_files[0].read_text())
        self.env.update(CONFIRM_ACCOUNT=ACCOUNT, EKS_VERSION="1.37", ADMIN_CIDR="192.0.2.1/32",
                        NODE_TYPE="t3.medium", ACCOUNT=ACCOUNT, IMAGE=IMAGE, CLUSTER_ARN=CLUSTER_ARN,
                        KUBECONFIG=str(self.operator_files[1]), KUBERC=str(self.root / "kuberc"),
                        HELM_KUBEAPISERVER="https://unrelated.invalid", HELM_KUBECONTEXT="unrelated",
                        AWS_PROFILE="unrelated", AWS_DEFAULT_PROFILE="unrelated", AWS_REGION="eu-west-1",
                        AWS_DEFAULT_REGION="eu-west-1", AWS_ACCESS_KEY_ID="unrelated", AWS_SECRET_ACCESS_KEY="unrelated",
                        AWS_SESSION_TOKEN="unrelated", ACCOUNT_USE="unrelated")
        # Keep simulated AWS responses separate from local receipts.
        self.live = self.root / "live"
        self.live.mkdir()
        for name, field in {"cloudformation-list-stacks": "StackSummaries", "ecr-describe-images": "imageDetails",
                            "ec2-describe-instances": "Reservations", "ec2-describe-volumes": "Volumes",
                            "ec2-describe-vpcs": "Vpcs", "logs-describe-log-groups": "logGroups",
                            "iam-list-open-id-connect-providers": "OpenIDConnectProviderList",
                            "resourcegroupstaggingapi-get-resources": "ResourceTagMappingList"}.items():
            self.live_response(name, **{field: []})
        self.stub("aws", r"""
        case "$1 $2" in
          "sts get-caller-identity") echo "${CALLER:-$ACCOUNT}";;
          "eks describe-cluster-versions") echo STANDARD_SUPPORT;;
          "eks update-kubeconfig")
            file="${KUBECONFIG:-$HOME/.kube/config}"
            while (($#)); do if [[ $1 == --kubeconfig ]]; then file=$2; fi; shift; done
            cp fake-kubeconfig "$file";;
          "eks describe-cluster")
            if [[ ! -f live/eks-describe-cluster ]]; then
              echo "An error occurred (${ERROR_CODE:-ResourceNotFoundException})" >&2
              exit 254
            fi
            cat live/eks-describe-cluster;;
          "ecr delete-repository"|"kms delete-alias"|"kms schedule-key-deletion") :;;
          *) cat "live/$1-$2";;
        esac""")
        self.stub("eksctl", """case "$1 $2" in
          "create cluster") [[ "${FAIL_CREATE:-no}" != yes ]] || exit 1
            if [[ "$*" != *--write-kubeconfig=false* ]]; then echo changed >>"${KUBECONFIG:-$HOME/.kube/config}"; fi
            cp fake-created live/eks-describe-cluster;;
          "create iamserviceaccount") :;;
          "delete cluster") rm -f live/eks-describe-cluster; echo changed >>"${KUBECONFIG:-$HOME/.kube/config}";;
          *) exit 98;;
        esac""")
        self.kubectl("*) :;;")
        self.cluster = dict(arn=CLUSTER_ARN, createdAt=CLUSTER["createdAt"], endpoint=ENDPOINT, name=PROJECT, status="ACTIVE",
                            tags={"Project": PROJECT, "ProjectOwner": OWNER}, certificateAuthority={"data": "fixture-ca"},
                            resourcesVpcConfig={"vpcId": CLUSTER["vpc"]}, identity={"oidc": {"issuer": CLUSTER["issuer"]}})
        (self.root / "fake-created").write_text(json.dumps({"cluster": self.cluster}))
        (self.root / "fake-kubeconfig").write_text(json.dumps(kubeconfig()))

    def stub(self, command, script):
        """Reject AWS calls that do not use the configured profile and region."""
        if command in ("aws", "eksctl"):
            script = f"""
            region="${{EXPECTED_REGION:-{REGION}}}"
            if [[ "$AWS_PROFILE $AWS_REGION $AWS_DEFAULT_REGION" != "{PROFILE} $region $region" ||
                  -n "${{AWS_ACCESS_KEY_ID:-}}${{AWS_SECRET_ACCESS_KEY:-}}${{AWS_SESSION_TOKEN:-}}${{AWS_DEFAULT_PROFILE:-}}" ]]; then
              echo "Unexpected AWS profile, region or credentials" >&2; exit 95
            fi
            """ + script
        super().stub(command, script)

    def kubectl(self, cases):
        """Simulate kubectl and reject calls that could reach a cluster other than the project cluster."""
        self.stub("kubectl", """
        if [[ "$1 $2 $3 $4" != "--kubeconfig $PWD/.state/kubeconfig --context $CLUSTER_ARN" || $KUBERC != off ]]; then
          echo "Missing cluster isolation" >&2; exit 96
        fi
        shift 4
        case "$*" in
          "config view --raw -o json") cat .state/kubeconfig;;
        """ + cases + """
          *) exit 97;;
        esac""")

    def check_operator_files(self, original):
        for path in self.operator_files:
            self.assertEqual(path.read_text(), original, f"{path.name} changed")

    def save(self, name, data):
        (self.state / name).write_text(json.dumps(data))

    def live_response(self, name, **data):
        (self.live / name).write_text(json.dumps(data))

    def cleanup(self, *args, scope="full", **opts):
        return self.script("cleanup", "--scope", scope, *args, **opts)

    def plan(self, **opts):
        """Return the digest that approves the current plan."""
        return re.search(r"CONFIRM_PLAN (\w+)", self.cleanup(**opts).stdout)[1]

    def delete(self, plan=None, scope="full", **opts):
        return self.cleanup("--delete", scope=scope, CONFIRM_DELETE=PROJECT, CONFIRM_PLAN=plan or self.plan(scope=scope), **opts)

    def owned_cluster(self):
        (self.state / "cluster.started").touch()
        self.save("cluster.json", CLUSTER)
        self.save("kubeconfig", kubeconfig())
        self.live_response("eks-describe-cluster", cluster=self.cluster)
