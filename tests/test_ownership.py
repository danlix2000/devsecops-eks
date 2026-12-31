import json
from helpers import ACCOUNT, CLUSTER, CLUSTER_ARN, DIGEST, IMAGE, PROJECT, OWNER, REGION, TAGS, ProjectTest

DEPLOYED = r"""
  *jsonpath*) echo "$IMAGE";;
  *"rollout status"*) :;;
  *"get deploy"*) echo '{"spec":{"replicas":2},"status":{"readyReplicas":2,"updatedReplicas":2}}';;
  *"get application"*) echo '{"status":{"sync":{"status":"Synced"},"health":{"status":"Healthy"}}}';;
  *"get pods"*) jq -n --arg image "$IMAGE" '{items:[range(2)|{spec:{containers:[{image:$image}]},status:{containerStatuses:[{ready:true}]}}]}';;
  *port-forward*) exec /bin/sleep 10;;
"""


class OwnershipTests(ProjectTest):
    def assert_no_mutation(self):
        self.assertNotRegex(self.log.read_text(), r"eksctl delete|aws \w+ (delete-|remove-|put-|schedule-)")

    def test_cluster_preflight_blocks_existing_denied_and_orphan_stacks(self):
        self.script("create-cluster", ok=False, ERROR_CODE="AccessDeniedException")
        self.live_response("cloudformation-list-stacks", StackSummaries=[
            {"StackName": f"eksctl-{PROJECT}-cluster", "StackStatus": "CREATE_FAILED"}])
        self.script("create-cluster", ok=False)
        self.live_response("eks-describe-cluster", cluster=self.cluster)
        self.script("create-cluster", ok=False)
        self.assertFalse((self.state / "cluster.started").exists())
        self.assertNotIn("eksctl create", self.log.read_text())

    def test_failed_creation_cannot_authorise_deletion(self):
        self.script("create-cluster", ok=False, FAIL_CREATE="yes")
        self.assertTrue((self.state / "cluster.started").exists())
        self.assertFalse((self.state / "cluster.json").exists())
        self.live_response("eks-describe-cluster", cluster=self.cluster)
        result = self.delete("0"*64, ok=False)
        self.assertIn("Unconfirmed cluster creation", result.stderr)
        self.assert_no_mutation()

    def test_successful_creation_preview_confirmation_and_replay(self):
        self.script("create-cluster")
        self.assertEqual(json.loads((self.state / "cluster.json").read_text()), CLUSTER)
        self.assertIn(OWNER, (self.state / "eksctl.yaml").read_text())
        plan = self.plan()
        self.assertIn("cluster " + CLUSTER_ARN, self.cleanup().stdout)
        self.cleanup("--delete", ok=False)
        self.delete(plan, ok=False, CONFIRM_ACCOUNT="other")
        self.delete("0"*64, ok=False)
        self.assert_no_mutation()
        self.delete(plan)
        self.assertTrue((self.state / "cluster.deleted").exists())
        self.delete(plan, ok=False)
        self.assertEqual(self.log.read_text().count("eksctl delete"), 1)

    def test_replaced_cluster_account_and_ownership_drift(self):
        self.owned_cluster()
        plan = self.plan()
        self.delete(plan, ok=False, CALLER="999999999999")
        for key, value in [("arn", "foreign"), ("createdAt", "2026-01-01T00:00:01Z"), ("createdAt", "later"), ("endpoint", "different"),
                           ("resourcesVpcConfig", {"vpcId": "vpc-0other"}),
                           ("tags", {"Project": PROJECT}), ("tags", {"ProjectOwner": OWNER, "Project": "other"})]:
            self.live_response("eks-describe-cluster", cluster={**self.cluster, key: value})
            self.delete(plan, ok=False)
        self.assert_no_mutation()

    def test_state_cannot_move_or_be_silently_adopted(self):
        self.owned_cluster()
        for field in ["account", "region", "project", "repository"]:
            self.save("identity.json", {**self.identity, field: "wrong"})
            self.cleanup("--preview", ok=False)
        (self.state / "identity.json").rename(self.state / "old-identity.json")
        self.execute("bash", "-c", "source scripts/common.sh; load_config; ownership init", ok=False)
        self.assert_no_mutation()

    def test_full_preflight_stops_before_cluster_on_ecr_drift(self):
        self.owned_cluster()
        repo = dict(repositoryArn=f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{PROJECT}/app",
                    repositoryName=PROJECT+"/app", createdAt="2026-01-01T00:00:00+00:00")
        self.save("app-repo.json", {"repository": repo})
        self.live_response("ecr-describe-repositories", repositories=[repo])
        self.live_response("ecr-list-tags-for-resource", tags=TAGS)
        plan = self.plan()
        self.live_response("ecr-list-tags-for-resource", tags=[])
        self.delete(plan, ok=False)
        self.live_response("ecr-list-tags-for-resource", tags=TAGS)
        self.live_response("ecr-describe-repositories", repositories=[{**repo, "createdAt": "2026-01-01T00:00:01+00:00"}])
        self.delete(plan, ok=False)
        self.assert_no_mutation()
        # An operator in another time zone sees the same moment with another offset.
        self.live_response("ecr-describe-repositories", repositories=[{**repo, "createdAt": "2026-01-01T13:00:00+13:00"}])
        self.live_response("eks-describe-cluster", cluster={**self.cluster, "createdAt": "2025-12-31T19:00:00-05:00"})
        self.delete(plan)
        self.assertIn(f"delete-repository --repository-name {PROJECT}/app --force", self.log.read_text())

    def test_alias_reassignment_and_changed_scan_configuration(self):
        key = "12345678-1234-1234-1234-123456789abc"
        self.save("key.json", {"KeyMetadata": {"KeyId": key, "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key}"}})
        (self.state / "key-alias-created").touch()
        self.live_response("kms-list-resource-tags", Tags=[dict(TagKey=t["Key"], TagValue=t["Value"]) for t in TAGS])
        alias = dict(AliasName=f"alias/{PROJECT}-sign", TargetKeyId=key)
        self.live_response("kms-list-aliases", Aliases=[alias])
        after = {"scanType": "ENHANCED", "rules": []}
        self.save("scan-rules.json", [])
        self.save("previous-scanning.json", {"scanType": "BASIC"})
        self.save("scanning-set.json", {"registryScanningConfiguration": after})
        self.live_response("ecr-get-registry-scanning-configuration", scanningConfiguration=after)
        plan = self.plan()
        self.live_response("kms-list-aliases", Aliases=[{**alias, "TargetKeyId": "other"}])
        self.delete(plan, ok=False)
        self.live_response("kms-list-aliases", Aliases=[alias])
        self.live_response("ecr-get-registry-scanning-configuration", scanningConfiguration={"scanType": "BASIC"})
        self.delete(plan, ok=False)
        self.assert_no_mutation()

    def test_replaced_role_is_rejected_by_its_unique_id(self):
        role = dict(Arn=f"arn:aws:iam::{ACCOUNT}:role/{PROJECT}-github-publisher", RoleId="first")
        self.save("github-role.json", {"Role": role})
        self.live_response("iam-get-role", Role=role)
        self.live_response("iam-list-role-tags", Tags=TAGS)
        self.plan()
        self.live_response("iam-get-role", Role={**role, "RoleId": "replacement"})
        self.cleanup(ok=False)
        self.assert_no_mutation()

    def test_deployment_readiness_timeout_stops_smoke_test(self):
        self.owned_cluster()
        self.stub("sleep", ":")
        self.stub("curl", "exit 22")
        self.kubectl(DEPLOYED)
        result = self.script("validate-deployment", DIGEST, ok=False)
        self.assertIn("Readiness failed after 20", result.stderr)
        self.assertNotIn("/metrics", self.log.read_text())

    def test_alerts_and_policy_receipts_require_correct_arns_and_live_tags(self):
        rule = f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{PROJECT}-inspector"
        topic = f"arn:aws:sns:{REGION}:{ACCOUNT}:{PROJECT}-findings"
        (self.state / "rule-arn").write_text(rule)
        (self.state / "topic-arn").write_text(topic)
        policy = dict(Arn=f"arn:aws:iam::{ACCOUNT}:policy/{PROJECT}-kyverno-read", PolicyId="original")
        self.save("kyverno-iam.json", {"Policy": policy})
        self.live_response("iam-get-policy", Policy=policy)
        for name in ("events-list-tags-for-resource", "sns-list-tags-for-resource", "iam-list-policy-tags"):
            self.live_response(name, Tags=TAGS)
        plan = self.plan()
        (self.state / "topic-arn").write_text(topic + "-other")
        self.delete(plan, ok=False)
        (self.state / "topic-arn").write_text(topic)
        self.live_response("events-list-tags-for-resource", Tags=[])
        self.delete(plan, ok=False)
        self.assert_no_mutation()

    def test_fresh_state_gets_a_stable_unique_owner(self):
        (self.state / "identity.json").rename(self.root / "fixture-identity")
        cmd = "source scripts/common.sh; load_config; ownership init"
        owner = self.execute("bash", "-c", cmd).stdout.strip()
        self.assertRegex(owner, r"^[0-9a-f]{32}$")
        self.assertEqual(self.execute("bash", "-c", cmd).stdout.strip(), owner)
        self.assertEqual(json.loads((self.state / "identity.json").read_text()), {**self.identity, "owner": owner})
