"""Check the cleanup, its verification, the evidence export and a new setup with a simulated account."""
import base64
import hashlib
import json
import re

from helpers import ACCOUNT, CLUSTER, OWNER, PROJECT, REGION, ROOT, SHA, ScriptTest
from test_aws import KEY_ARN, KEY_ID, ROLE_ARN, AwsTest

ALIAS = {"Aliases": [{"AliasName": f"alias/{PROJECT}-sign", "TargetKeyId": KEY_ID}]}
POLICY = {"Policy": {"Arn": f"arn:aws:iam::{ACCOUNT}:policy/{PROJECT}-kyverno-read", "PolicyId": "ANPAEXAMPLE"}}
ROLE = {"Role": {"Arn": ROLE_ARN, "RoleId": "AROAEXAMPLE"}}
RULE = f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{PROJECT}-inspector"
TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:{PROJECT}-findings"
REPOSITORY = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{PROJECT}/app"
CHANGES = r"eksctl delete|aws \S+ (delete-|remove-|put-registry|schedule-|unsubscribe|batch-delete)"
TYPES = {"signature": "https://sigstore.dev/cosign/sign/v1", "sbom": "https://cyclonedx.org/bom",
         "release": "https://example.org/devsecops/release/v1"}


class CleanupTest(AwsTest):
    def setUp(self):
        super().setUp()
        self.env["ALERT_EMAIL"] = "ops@example.com"

    def receipts(self):
        """Write the receipts of a completed setup without running it."""
        repository = dict(repositoryName=PROJECT + "/app", repositoryArn=REPOSITORY, createdAt="2026-01-01T00:00:00Z")
        for name, data in {
            "cluster.json": CLUSTER, "kyverno-iam.json": POLICY, "app-repo.json": {"repository": repository}, "github-role.json": ROLE,
            "key.json": {"KeyMetadata": {"KeyId": KEY_ID, "Arn": KEY_ARN}}, "previous-scanning.json": {"scanType": "BASIC"},
            "previous-inspector.json": {"accounts": [{"resourceState": {"ecr": {"status": "ENABLED"}}}]}, "scan-rules.json": [],
            "scanning-set.json": {"registryScanningConfiguration": {"scanType": "ENHANCED", "rules": []}},
        }.items():
            self.save(name, data)
        for name in ("cluster.started", "key-alias-created", "aws.started", "inspector.started"):
            (self.state / name).touch()
        (self.state / "topic-arn").write_text(TOPIC)
        (self.state / "rule-arn").write_text(RULE)
        return {"repository": repository}

    def provision(self):
        """Create the receipts and the matching resources of the simulated account."""
        repository = self.receipts()
        for name, data in {"eks-describe-cluster": {"cluster": self.cluster}, "policy": POLICY, "role": ROLE, "aliases": ALIAS,
                           f"{PROJECT}_app": repository, "scanning": {"scanType": "ENHANCED", "rules": []}}.items():
            self.live_response(name, **data)
        for name in ("topic", "rule"):
            (self.live / name).touch()

    def confirm_subscription(self):
        self.live_response("subscriptions", Subscriptions=[
            {"TopicArn": TOPIC, "Protocol": "email", "SubscriptionArn": TOPIC + ":confirmed"},
            {"TopicArn": TOPIC + "-other", "Protocol": "email", "SubscriptionArn": TOPIC + "-other:unrelated"}])

    def verify(self, scope="full", *args, **opts):
        return self.script("verify-cleanup", "--scope", scope, *args, **opts)

    def publish(self, commit=SHA, statements=tuple(TYPES)):
        """Store an image and its signed statements in the simulated registry and return the digest."""
        def store(content):
            data = json.dumps(content).encode()
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            (self.live / digest).write_bytes(data)
            return digest
        config = store({"config": {"Labels": {"org.opencontainers.image.revision": commit}}})
        digest = store({"config": {"digest": config}})
        referrers = []
        for name in statements:
            gates = dict(digest=digest, commit=commit, qualityGate="PASS", imageScan="PASS", advisoryCheck="PASS")
            statement = dict(predicateType=TYPES[name], subject=[{"digest": {"sha256": digest.removeprefix("sha256:")}}],
                             predicate=gates if name == "release" else {})
            bundle = store({"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}})
            referrers.append({"digest": store({"layers": [{"digest": bundle}]}),
                              "annotations": {"dev.sigstore.bundle.predicateType": TYPES[name]}})
        self.live_response("referrers-" + digest, referrers=referrers)
        images = json.loads((self.live / "ecr-describe-images").read_text())["imageDetails"]
        self.live_response("ecr-describe-images", imageDetails=images + [
            {"imageDigest": digest, "imageTags": [f"sha-{commit}-42-1"], "imagePushedAt": f"2026-01-0{len(images) + 1}"}])
        return digest

    def simulate_registry(self):
        """Serve the stored content through the AWS CLI, curl and Cosign."""
        (self.bin / "aws").rename(self.bin / "account-aws")
        super().stub("aws", """
        case "$1 $2" in
          "ecr batch-get-image") args="$*"; digest="${args#*imageDigest=}"; jq -Rs '{images:[{imageManifest:.}]}' "live/${digest%% *}";;
          "ecr get-download-url-for-layer") echo "https://registry.invalid/${6}?credential=secret";;
          "ecr list-image-referrers") args="$*"; digest="${args#*imageDigest=}"; cat "live/referrers-${digest%% *}";;
          *) LOG=/dev/null exec bin/account-aws "$@";;
        esac""")
        super().stub("curl", """
        address="$(cat)"; address="${address#*registry.invalid/}"
        while (($#)); do if [[ $1 == -o ]]; then cp "live/${address%%\\?*}" "$2"; fi; shift; done""")
        super().stub("cosign", """
        [[ $1 == verify-blob-attestation ]] || exit 98
        while (($#)); do case "$1" in --bundle) bundle=$2;; --digest) digest=$2;; esac; shift; done
        jq -e --arg digest "$digest" '.dsseEnvelope.payload | @base64d | fromjson | .subject[0].digest.sha256 == $digest' "$bundle" >/dev/null""")


class ScopeTests(CleanupTest):
    def test_scope_is_an_explicit_part_of_the_approval(self):
        for args in ((), ("--preview",), ("--scope",), ("--scope", "everything"), ("--scope", "full", "--force"), ("full",)):
            with self.subTest(args=args):
                # An exported variable of an earlier command must not select the scope.
                self.assertIn("Usage", self.script("cleanup", *args, ok=False, CLEANUP_SCOPE="cluster").stderr)
        self.assertEqual(self.log.read_text(), "")
        self.provision()
        full, cluster = self.plan(), self.plan(scope="cluster")
        self.assertNotEqual(full, cluster)
        self.assertNotIn(REPOSITORY, self.cleanup(scope="cluster").stdout)
        self.assertIn("Cleanup plan changed", self.delete(cluster, ok=False).stderr)
        self.assertIn("Cleanup plan changed", self.delete(full, scope="cluster", ok=False).stderr)
        self.assertNotRegex(self.log.read_text(), CHANGES)
        self.delete(cluster, scope="cluster")
        changes = [call for call in self.log.read_text().splitlines() if call.startswith(("eksctl delete", "aws iam delete", "aws ecr delete"))]
        self.assertEqual([" ".join(call.split()[:3]) for call in changes], ["eksctl delete cluster", "aws iam delete-policy"])
        # The remaining resources stay under the control of the full cleanup.
        self.assertIn(REPOSITORY, self.cleanup().stdout)

    def test_documented_record_continues_an_interrupted_deletion(self):
        guide = (ROOT / "docs/CLEANUP.md").read_text()
        documented = dict(re.findall(r"(?m)^\| `([a-z-]+)` \| `([a-z-]+\.[a-z-]+)`", guide))
        self.assertIn("| Every other target | `<target>.deleted` |", guide)
        records = dict(re.findall(r'"([a-z-]+)": \("[^"]+", "([^"]+)"\)', (ROOT / "scripts/aws_ownership.py").read_text()))
        self.assertEqual(len(records), 10)
        self.assertEqual(records, {kind: documented.get(kind, f"{kind}.deleted") for kind in records})
        # The deletion succeeded, but the script stopped before it recorded the target.
        self.provision()
        (self.live / "eks-describe-cluster").unlink()
        self.assertIn("ResourceNotFoundException", self.cleanup(scope="cluster", ok=False).stderr)
        (self.state / documented["cluster"]).touch()
        output = self.cleanup(scope="cluster").stdout
        self.assertNotIn(CLUSTER["arn"], output)
        self.assertIn(POLICY["Policy"]["Arn"], output)
        self.assertIn(REPOSITORY, self.cleanup().stdout)

    def test_only_receipts_and_saved_settings_change_the_approval(self):
        self.provision()
        plan = self.plan()
        for name in ("expected-pods.json", "panel-queries.json", "evidence.json"):
            self.save(name, ["working file of another script"])
        self.assertEqual(self.plan(), plan)
        for name in ("previous-scanning.json", "key.json"):
            path = self.state / name
            original = path.read_text()
            path.write_text(original + " ")
            self.assertNotEqual(self.plan(), plan)
            path.write_text(original)
        self.assertEqual(self.plan(), plan)

    def test_confirmed_subscriptions_are_removed_before_the_topic(self):
        self.provision()
        self.confirm_subscription()
        self.delete()
        calls = [call for call in self.log.read_text().splitlines() if call.startswith(("aws sns unsubscribe", "aws sns delete-topic"))]
        self.assertEqual(calls, [f"aws sns unsubscribe --subscription-arn {TOPIC}:confirmed", f"aws sns delete-topic --topic-arn {TOPIC}"])


class EvidenceTests(CleanupTest):
    def setUp(self):
        super().setUp()
        self.script("aws-prerequisites")
        self.first = self.publish()
        self.simulate_registry()
        self.target = self.root.parent / (self.root.name + "-evidence")
        self.addCleanup(lambda: self.execute("rm", "-rf", str(self.target)))

    def export(self, **opts):
        return self.script("export-release-evidence", str(self.target), **opts)

    def test_full_cleanup_needs_an_intact_and_complete_export(self):
        plan = self.plan()
        self.assertIn("No export contains the evidence of the 1 published releases", self.cleanup().stderr)
        self.assertIn("Run scripts/export-release-evidence.sh first", self.delete(plan, ok=False).stderr)
        self.assertIn("Verified the signed evidence of 1 of 1 images", self.export().stdout)
        # The export changes no target, so an earlier approval stays valid.
        self.assertIn("covers all 1 published releases", self.cleanup().stdout)
        config = next(self.target.glob("sha-*/config.json"))
        original = config.read_text()
        config.write_text(original + " ")
        self.assertIn("has changed", self.delete(plan, ok=False).stderr)
        config.write_text(original)
        self.publish("b" * 40)
        self.assertIn("older than the latest release", self.delete(plan, ok=False).stderr)
        self.assertNotRegex(self.log.read_text(), CHANGES)
        self.delete(plan, DISCARD_RELEASE_EVIDENCE="yes")
        self.assertIn("aws ecr delete-repository", self.log.read_text())

    def test_export_contains_every_statement_and_no_visible_credential(self):
        second = self.publish("b" * 40)
        self.export()
        for commit, digest in ((SHA, self.first), ("b" * 40, second)):
            folder = self.target / f"sha-{commit}-42-1"
            self.assertEqual("sha256:" + hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest(), digest)
            for name in TYPES:
                self.assertEqual(len(list(folder.glob(f"{name}-*.sigstore.json"))), 1)
        self.assertEqual(json.loads((self.state / "evidence.json").read_text())["releases"], [self.first, second])
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o700)
        self.assertNotIn("credential=secret", self.log.read_text())
        self.assertNotRegex(self.log.read_text(), CHANGES)

    def test_altered_or_foreign_content_leaves_no_receipt(self):
        blob = next(path for path in self.live.glob("sha256:*") if b"dsseEnvelope" in path.read_bytes())
        original = blob.read_bytes()
        blob.write_bytes(original + b" ")
        self.assertIn("differs from its digest", self.export(ok=False).stderr)
        blob.write_bytes(original)
        self.execute("rm", "-rf", str(self.target))
        (self.state / "cosign.pub").write_text("another key")
        self.assertIn("The saved public key differs", self.export(ok=False).stderr)
        self.assertFalse((self.state / "evidence.json").exists())
        self.assertIn("Run scripts/export-release-evidence.sh first", self.delete(ok=False).stderr)

    def test_unsigned_release_is_reported_and_does_not_block_the_export(self):
        self.publish("b" * 40, statements=("signature",))
        result = self.export()
        self.assertIn("no complete signed evidence for sha-" + "b" * 40, result.stderr)
        self.assertIn("Verified the signed evidence of 1 of 2 images", result.stdout)
        # A file that disappears after the export is an error.
        statement = next(self.target.glob(f"sha-{SHA}-42-1/sbom-*.sigstore.json"))
        statement.unlink()
        self.assertIn("The export has changed",
                      self.script("verify-evidence-export", str(self.target), str(self.state / "cosign.pub"), ok=False).stderr)
        sums = self.target / "SHA256SUMS"
        sums.write_text("".join(line for line in sums.read_text().splitlines(True) if statement.name not in line))
        self.assertIn("contains 0 of 1 statements",
                      self.script("verify-evidence-export", str(self.target), str(self.state / "cosign.pub"), ok=False).stderr)

    def test_private_directories_are_new_and_outside_the_repository(self):
        self.log.write_text("")
        for path, reason in ((self.root / "reports", "outside the repository"), (self.root.parent, "already exists"),
                             (self.root.parent / "missing/export", "parent directory")):
            for script, args in (("export-release-evidence", ()), ("verify-cleanup", ("--scope", "full", "--archive"))):
                with self.subTest(script=script, reason=reason):
                    self.assertIn(reason, self.script(script, *args, str(path), ok=False).stderr)
        self.assertEqual(self.log.read_text(), "")


class VerificationTests(CleanupTest):
    # One lookup can cover several resources, so each round leaves another one of them.
    LEFTOVERS = (
        {"EKS cluster and CloudFormation stacks": ("eks-describe-cluster", {}), "EC2 instances": ("ec2-describe-instances", {"Reservations": [{}]}),
         "EBS volumes": ("ec2-describe-volumes", {"Volumes": [{}]}), "VPC and its network resources": ("ec2-describe-vpcs", {"Vpcs": [{}]}),
         "CloudWatch log groups of the cluster": ("logs-describe-log-groups", {"logGroups": [{}]}), "Kyverno role and policy": ("policy", {}),
         "ECR repository, publishing role and key alias": (f"{PROJECT}_app", {}), "EventBridge rule and SNS topic": ("rule", {}),
         "SNS subscriptions": ("subscriptions", {"Subscriptions": [{"TopicArn": TOPIC, "SubscriptionArn": TOPIC + ":confirmed"}]}),
         "Registry scan settings": ("scanning", {"scanType": "ENHANCED", "rules": []})},
        {"EKS cluster and CloudFormation stacks": ("cloudformation-list-stacks", {"StackSummaries": [
            {"StackName": f"eksctl-{PROJECT}-cluster", "StackStatus": "DELETE_FAILED"}]}),
         "IAM OIDC provider of the cluster": ("iam-list-open-id-connect-providers", {"OpenIDConnectProviderList": [
             {"Arn": f"arn:aws:iam::{ACCOUNT}:oidc-provider/" + CLUSTER["issuer"].removeprefix("https://")}]}),
         "Kyverno role and policy": ("kyverno-role", {}), "ECR repository, publishing role and key alias": ("role", {}),
         "EventBridge rule and SNS topic": ("topic", {})},
        {"ECR repository, publishing role and key alias": ("aliases", ALIAS)},
    )

    def setUp(self):
        super().setUp()
        self.archive = self.root.parent / (self.root.name + "-receipts")
        self.addCleanup(lambda: self.execute("rm", "-rf", str(self.archive)))

    def cleaned(self):
        self.receipts()
        (self.live / "key-state").write_text("PendingDeletion")

    def test_complete_cycle_from_setup_to_a_new_setup(self):
        for script in ("aws-prerequisites", "inspector-alerts", "create-cluster"):
            self.script(script)
        self.confirm_subscription()
        self.delete()
        self.log.write_text("")
        result = self.verify("full", "--archive", str(self.archive))
        self.assertIn("All 13 cleanup checks passed for the scope full", result.stdout)
        self.assertIn("PASS  Signing key: pending deletion until 2026-01-08", result.stdout)
        self.assertNotRegex(self.log.read_text(), CHANGES)
        self.assertEqual(json.loads((self.archive / "identity.json").read_text())["owner"], OWNER)
        self.assertFalse(self.state.exists())
        # The new setup has its own identity, so the old receipts cannot select its resources.
        self.script("aws-prerequisites")
        owner = json.loads((self.state / "identity.json").read_text())["owner"]
        self.assertNotEqual(owner, OWNER)
        self.env["OWNER"] = self.cluster["tags"]["ProjectOwner"] = owner
        (self.root / "fake-created").write_text(json.dumps({"cluster": self.cluster}))
        self.script("create-cluster")
        self.assertIn(REPOSITORY, self.cleanup().stdout)

    def test_each_remaining_resource_fails_its_check(self):
        self.cleaned()
        self.assertNotIn("FAIL", self.verify().stdout)
        for leftovers in self.LEFTOVERS:
            for name, response in leftovers.values():
                self.live_response(name, **response)
            result = self.verify(ok=False)
            self.assertEqual({line.split("  ")[1].split(": ")[0] for line in result.stdout.splitlines() if line.startswith("FAIL")}, set(leftovers))
            self.assertIn(f"{len(leftovers)} of 13 cleanup checks failed", result.stderr)
            for name, response in leftovers.values():
                if name.partition("-")[0] in ("ec2", "logs", "iam", "cloudformation"):
                    self.live_response(name, **{field: [] for field in response})
                else:
                    (self.live / name).unlink()

    def test_failed_lookups_and_unconfirmed_creations_fail(self):
        self.cleaned()
        for lookup in ("ec2 describe-instances", "eks describe-cluster", "sns list-subscriptions", "kms describe-key"):
            with self.subTest(lookup=lookup):
                self.assertIn("AccessDeniedException", self.verify(ok=False, DENY=lookup).stdout)
        (self.state / "github-role.json.unconfirmed").touch()
        (self.live / "key-state").write_text("Enabled")
        output = self.verify("full", "--archive", str(self.archive), ok=False).stdout
        self.assertIn("FAIL  Unconfirmed creations: github-role.json", output)
        self.assertIn("FAIL  Signing key: The key is not scheduled for deletion", output)
        self.assertFalse(self.archive.exists())

    def test_tag_index_only_warns_because_it_lists_deleted_resources(self):
        self.cleaned()
        listed = [f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc/vpc-0example", KEY_ARN, ROLE_ARN]
        self.live_response("resourcegroupstaggingapi-get-resources", ResourceTagMappingList=[{"ResourceARN": arn} for arn in listed])
        for scope, expected in (("full", [listed[0], ROLE_ARN]), ("cluster", listed[:1])):
            warnings = [line for line in self.verify(scope).stdout.splitlines() if line.startswith("WARNING")]
            self.assertEqual(warnings, [f"WARNING: The tag index still lists {arn}" for arn in expected])

    def test_unconfirmed_subscriptions_and_kept_settings_pass(self):
        self.configure(ACCOUNT_USE="shared")
        self.save("identity.json", {**self.identity, "use": "shared"})
        self.cleaned()
        self.live_response("subscriptions", Subscriptions=[{"TopicArn": TOPIC, "SubscriptionArn": "PendingConfirmation"}])
        self.live_response("scanning", scanType="ENHANCED", rules=[])
        output = self.verify(OTHER_REPOSITORIES="other/api").stdout
        self.assertIn("PASS  SNS subscriptions: SNS removes the remaining unconfirmed entry by itself", output)
        self.assertIn("PASS  Registry scan settings: kept for the other repositories", output)
        self.assertIn("The GitHub OIDC provider can remain in the account", output)
        (self.state / "scanning-set.json").unlink()
        self.assertIn("PASS  Registry scan settings: this project did not change them", self.verify().stdout)

    def test_new_cluster_needs_the_archive_of_the_earlier_receipts(self):
        self.provision()
        self.assertIn(f"FAIL  EKS cluster and CloudFormation stacks: {PROJECT} exists in AWS", self.verify("cluster", ok=False).stdout)
        self.delete(scope="cluster")
        # A remaining deletion marker would exclude a new cluster from every later cleanup.
        for name in ("cluster.started", "cluster.json"):
            (self.state / name).rename(self.root / name)
        self.assertIn("Receipts of a cluster exist", self.script("create-cluster", ok=False).stderr)
        for name in ("cluster.started", "cluster.json"):
            (self.root / name).rename(self.state / name)
        result = self.verify("cluster", "--archive", str(self.archive))
        self.assertIn("All 7 cleanup checks passed for the scope cluster", result.stdout)
        self.assertEqual(sorted(path.name for path in self.archive.iterdir()),
                         ["cluster.deleted", "cluster.json", "cluster.started", "kyverno-iam.deleted", "kyverno-iam.json"])
        for name in ("identity.json", "app-repo.json", "key.json", "github-role.json", "topic-arn", "rule-arn"):
            self.assertTrue((self.state / name).exists(), name)
        self.script("create-cluster")
        self.assertIn(CLUSTER["arn"], self.cleanup(scope="cluster").stdout)

    def test_interrupted_cluster_creation_can_be_verified_and_archived(self):
        self.assertIn("this project created no cluster", self.verify("cluster").stdout)
        self.script("create-cluster", ok=False, FAIL_CREATE="yes")
        self.assertIn("Unconfirmed cluster creation", self.cleanup(scope="cluster", ok=False).stderr)
        self.live_response("iam-list-open-id-connect-providers", OpenIDConnectProviderList=[
            {"Arn": f"arn:aws:iam::{ACCOUNT}:oidc-provider/oidc.eks.{REGION}.amazonaws.com/id/EXAMPLE"}])
        for name, ok in ((PROJECT, False), ("unrelated", True)):
            self.live_response("iam-list-open-id-connect-provider-tags", Tags=[{"Key": "alpha.eksctl.io/cluster-name", "Value": name}])
            output = self.verify("cluster", "--archive", str(self.archive), ok=ok).stdout
            self.assertEqual("FAIL  IAM OIDC provider of the cluster" in output, not ok)
        self.assertEqual([path.name for path in self.archive.iterdir()], ["cluster.started"])
        self.script("create-cluster")

    def test_archive_without_receipts_or_with_a_failed_check_moves_nothing(self):
        self.assertIn("No cluster receipts", self.verify("cluster", "--archive", str(self.archive), ok=False).stderr)
        self.provision()
        self.verify("full", "--archive", str(self.archive), ok=False)
        self.assertFalse(self.archive.exists())
        self.assertTrue((self.state / "cluster.json").exists())


class LocalCleanupTests(ScriptTest):
    def setUp(self):
        super().setUp()
        self.temporary = self.root / "tmp"
        self.cache = self.root / "cache"
        self.kept = [self.temporary / "devsecops-host.short", self.temporary / "other.12345678", self.cache / "other"]
        self.removed = [self.temporary / "devsecops-host.a1B2c3D4", self.temporary / "devsecops-admission.a1B2c3D4", self.cache / "devsecops-trivy"]
        for path in (*self.kept, *self.removed):
            path.mkdir(parents=True)
            (path / "file").touch()
        self.link = self.temporary / "devsecops-host.linked00"
        self.link.symlink_to(self.kept[1])
        self.env.update(TMPDIR=str(self.temporary), XDG_CACHE_HOME=str(self.cache))
        self.stub("docker", r"""
        case "$*" in
          "image ls --filter reference=devsecops-local --format "*) printf 'devsecops-local:sha-1\ndevsecops-local:sha-2\n';;
          "ps -a --filter name=devsecops-eks-admission- --format "*) printf 'devsecops-eks-admission-0a1b2c3d-control-plane\ndevsecops-eks-admission-0a1b2c3d-registry\nmy-devsecops-eks-admission-other\n';;
          "network ls --filter name=devsecops-eks-admission- --format "*) printf 'devsecops-eks-admission-0a1b2c3d\ndevsecops-eks-admission-0a1b2c3d-signing\n';;
          "image inspect ghcr.io/aquasecurity/trivy@"*) :;;
          "image inspect "*) exit 1;;
          "image rm devsecops-local:sha-"[12]) :;;
          *) exit 98;;
        esac""")

    def test_preview_changes_nothing_and_unknown_options_stop(self):
        output = self.script("clean-local").stdout
        for text in ("Image devsecops-local:sha-1", *map(str, self.removed), "kind delete cluster --name devsecops-eks-admission-0a1b2c3d\n",
                     "docker rm -f devsecops-eks-admission-0a1b2c3d-registry\n", "docker network rm devsecops-eks-admission-0a1b2c3d-signing\n",
                     "docker image rm ghcr.io/aquasecurity/trivy@"):
            self.assertIn(text, output)
        for path in (*self.kept, self.link):
            self.assertNotIn(str(path), output)
        self.assertNotIn("my-devsecops", output)
        self.assertTrue(all(path.exists() for path in self.removed))
        self.assertNotIn("image rm", self.log.read_text())
        for args in (("--force",), ("--delete", "all")):
            self.assertIn("Usage", self.script("clean-local", *args, ok=False).stderr)

    def test_deletion_selects_exact_project_names(self):
        self.script("clean-local", "--delete")
        self.assertFalse(any(path.exists() for path in self.removed))
        self.assertTrue(all((path / "file").exists() for path in self.kept))
        self.assertTrue(self.link.is_symlink())
        calls = self.log.read_text()
        self.assertEqual(calls.count("docker image rm devsecops-local:sha-"), 2)
        self.assertNotRegex(calls, r"prune|docker rm|network rm|kind |rm -f|--force")
