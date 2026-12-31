"""Check that a shared account keeps its settings and the resources of other projects."""
import json
import re

from helpers import ACCOUNT, PROJECT, REGION, ProjectTest
from test_aws import KEY_ID, PROVIDER, AwsTest

MUTATION = re.compile(r"aws \S+ (?!get-|list-|describe-|batch-get-).*|eksctl .*")


class ConfigurationTests(ProjectTest):
    def rejected(self, reason, **settings):
        self.configure(**settings)
        self.assertIn(reason, self.script("show-account", ok=False).stderr)
        self.assertEqual(self.log.read_text(), "")

    def test_account_use_profile_and_region_must_be_explicit(self):
        # The test environment also sets these variables, so a missing entry must not fall back to the shell.
        for use in (None, "", "yes", "Shared"):
            self.rejected("set ACCOUNT_USE to dedicated or shared", ACCOUNT_USE=use)
        for value in (None, ""):
            self.rejected("Select the AWS CLI profile in .env", AWS_PROFILE=value)
            self.rejected("AWS_REGION", AWS_REGION=value)

    def test_protected_regions_are_refused_before_any_aws_call(self):
        for regions in (REGION, f"eu-west-1 {REGION}", f"{REGION} us-west-2"):
            self.rejected(f"{REGION} is a protected region", ACCOUNT_USE="shared", PROTECTED_REGIONS=regions)
        for regions in (f"{REGION},eu-west-1", f"eu-west-1  {REGION}", REGION.upper(), "Frankfurt"):
            self.rejected("Separate the PROTECTED_REGIONS", ACCOUNT_USE="shared", PROTECTED_REGIONS=regions)
        self.configure(ACCOUNT_USE="shared", PROTECTED_REGIONS="eu-west-1 us-gov-west-1")
        self.assertIn(f"{ACCOUNT} (shared)", self.script("show-account").stdout)

    def test_state_is_bound_to_the_account_use(self):
        self.cleanup()
        self.configure(ACCOUNT_USE="shared")
        self.assertIn("different account", self.cleanup(ok=False).stderr)


class SharedAccountTests(AwsTest):
    def setUp(self):
        super().setUp()
        self.configure(ACCOUNT_USE="shared")
        self.save("identity.json", {**self.identity, "use": "shared"})
        self.provider = self.live / "provider"
        self.provider.write_text(json.dumps({"ClientIDList": ["sts.amazonaws.com"],
                                             "Tags": [{"Key": "Project", "Value": "other"}]}))
        self.scanning([{"scanFrequency": "CONTINUOUS_SCAN", "repositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}]}])
        self.env["ALERT_EMAIL"] = "ops@example.com"
        self.shared_settings = {path: path.read_text() for path in (self.provider, self.live / "scanning")}

    def scanning(self, rules, scan_type="ENHANCED"):
        (self.live / "scanning").write_text(json.dumps({"scanType": scan_type, "rules": rules}))

    def changes(self):
        """Return the calls that change AWS."""
        return [call for call in self.log.read_text().splitlines() if MUTATION.fullmatch(call)]

    def provision(self):
        self.script("aws-prerequisites")
        self.script("inspector-alerts")

    def test_shared_settings_are_never_changed(self):
        self.provision()
        plan = self.cleanup(DELETE_OIDC_PROVIDER="yes")
        self.assertNotRegex(plan.stdout, r"(?m)^(oidc-provider|scanning) ")
        self.assertIn("Cleanup never changes the GitHub OIDC provider", plan.stdout)
        self.delete()
        log = self.log.read_text()
        self.assertNotIn("put-registry-scanning-configuration", log)
        self.assertNotRegex(log, r"aws inspector2 (?!batch-get-account-status)")
        self.assertEqual(set(re.findall(r"aws iam (\S*open-id\S*)", log)), {"get-open-id-connect-provider"})
        self.assertNotIn("aws iam list-roles", log)
        self.assertNotRegex(log, r"aws eks |eksctl ")
        for path, content in self.shared_settings.items():
            self.assertEqual(path.read_text(), content)

    def test_every_change_names_a_project_resource(self):
        self.provision()
        self.delete()
        changes = self.changes()
        self.assertGreater(len(changes), 15)
        for call in changes:
            with self.subTest(call=call):
                self.assertRegex(call, rf"{PROJECT}[-/ ]|{KEY_ID}")
        for call in changes:
            if re.match(r"aws (\S+) (create-(?!alias)|put-rule)", call):
                with self.subTest(call=call):
                    self.assertRegex(call, r"Project.*ProjectOwner")

    def test_cleanup_rejects_each_resource_with_the_tags_of_another_project(self):
        self.provision()
        plan = self.plan()
        before = len(self.changes())
        for lookup in ("ecr list-tags-for-resource", "iam list-role-tags", "kms list-resource-tags",
                       "sns list-tags-for-resource", "events list-tags-for-resource"):
            with self.subTest(lookup=lookup):
                result = self.delete(plan, ok=False, FOREIGN=lookup)
                self.assertIn("Live project or owner tag mismatch", result.stderr)
        self.assertEqual(len(self.changes()), before)

    def test_receipts_cannot_select_unrelated_or_account_level_resources(self):
        self.script("aws-prerequisites")
        unrelated = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/other/app"
        for name, receipt in {
            "app-repo.json": {"repository": {"repositoryName": "other/app", "repositoryArn": unrelated, "createdAt": "2026-01-01T00:00:00Z"}},
            "github-role.json": {"Role": {"Arn": f"arn:aws:iam::{ACCOUNT}:role/other", "RoleId": "AROAOTHER"}},
            "key.json": {"KeyMetadata": {"KeyId": "0" * 36, "Arn": f"arn:aws:kms:eu-west-1:{ACCOUNT}:key/{'0' * 36}"}},
            "provider-created.json": {"OpenIDConnectProviderArn": PROVIDER},
            "scanning-set.json": {"registryScanningConfiguration": {"scanType": "ENHANCED", "rules": []}},
        }.items():
            with self.subTest(receipt=name):
                path = self.state / name
                original = path.read_text() if path.exists() else None
                self.save(name, receipt)
                result = self.cleanup(ok=False, DELETE_OIDC_PROVIDER="yes")
                self.assertIn("Ownership check failed", result.stderr)
                if original is None:
                    self.assertRegex(result.stderr, "in a shared account|previous-scanning.json")
                    path.unlink()
                else:
                    path.write_text(original)
        self.assertNotRegex(self.log.read_text(), r"aws \S+ (delete|schedule|remove)-")

    def test_unsuitable_provider_stops_the_setup_before_any_change(self):
        for content, reason in ((None, "no GitHub OIDC provider"), ({"ClientIDList": ["other"]}, "lacks the STS audience")):
            with self.subTest(reason=reason):
                if content is None:
                    self.provider.unlink()
                else:
                    self.provider.write_text(json.dumps(content))
                self.assertIn(reason, self.script("aws-prerequisites", ok=False).stderr)
        self.assertEqual(self.created(), [])
        self.assertFalse((self.state / "aws.started").exists())

    def test_missing_provider_is_created_on_request_and_never_removed(self):
        self.provider.unlink()
        self.script("aws-prerequisites", CREATE_OIDC_PROVIDER="yes")
        call = re.search(r"aws iam create-open-id-connect-provider.*", self.log.read_text())[0]
        self.assertNotIn("--tags", call)
        self.assertFalse((self.state / "provider-created.json").exists())
        self.assertNotIn("oidc-provider", self.cleanup(DELETE_OIDC_PROVIDER="yes").stdout)
        self.delete(DELETE_OIDC_PROVIDER="yes")
        self.assertNotIn("delete-open-id-connect-provider", self.log.read_text())
        self.assertTrue(self.provider.exists())

    def test_request_to_create_a_provider_keeps_an_existing_one(self):
        self.script("aws-prerequisites", CREATE_OIDC_PROVIDER="yes")
        self.assertNotIn("create-open-id-connect-provider", self.log.read_text())
        self.assertEqual(self.provider.read_text(), self.shared_settings[self.provider])

    def test_existing_rules_must_cover_the_application_repository(self):
        self.script("aws-prerequisites")
        started = self.state / "inspector.started"
        rule = {"scanFrequency": "CONTINUOUS_SCAN", "repositoryFilters": [{"filter": "other/*", "filterType": "WILDCARD"}]}

        def filters(*names):
            return {**rule, "repositoryFilters": [{"filter": name, "filterType": "WILDCARD"} for name in names]}
        for rules, scan_type in (
            ([], "ENHANCED"), ([rule], "ENHANCED"), ([filters("eks/*")], "ENHANCED"),
            ([filters("devsecops.eks/app")], "ENHANCED"),
            ([{**filters("*"), "scanFrequency": "SCAN_ON_PUSH"}], "ENHANCED"), ([filters("other/*")], "BASIC"),
        ):
            with self.subTest(rejected=rules, scan_type=scan_type):
                self.scanning(rules, scan_type)
                self.assertIn("do not scan", self.script("inspector-alerts", ok=False).stderr)
        self.scanning([filters("*")])
        self.assertIn("does not report active", self.script("inspector-alerts", ok=False, INSPECTOR="DISABLED").stderr)
        self.assertFalse(started.exists())
        self.assertNotRegex(self.log.read_text(), r"sns create-topic|events put-rule")
        for names in (["*"], [f"{PROJECT}/*"], [f"{PROJECT}/app"], ["eks/ap"], ["*eks*"], ["other/*", "*/app"]):
            with self.subTest(accepted=names):
                self.scanning([rule, filters(*names)])
                self.assertIn("remain unchanged", self.script("inspector-alerts").stdout)
                for path in (started, self.state / "topic-arn", self.state / "rule-arn", self.live / "topic", self.live / "rule"):
                    path.unlink()
        self.assertNotIn("put-registry-scanning-configuration", self.log.read_text())

    def basic_scanning(self):
        self.script("aws-prerequisites")
        self.scanning([{"scanFrequency": "CONTINUOUS_SCAN", "repositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}]}], "BASIC")
        (self.live / "inspector").write_text("DISABLED")
        return (self.live / "scanning").read_text()

    def test_activation_needs_consent_and_no_other_repository(self):
        before = self.basic_scanning()
        for message, env in (
            ("Set ENABLE_INSPECTOR_ECR=yes", {}),
            ("Other repositories use the registry scan settings: other/api",
             {"ENABLE_INSPECTOR_ECR": "yes", "OTHER_REPOSITORIES": "other/api"}),
        ):
            with self.subTest(message=message):
                self.assertIn(message, self.script("inspector-alerts", ok=False, **env).stderr)
                self.assertFalse((self.state / "inspector.started").exists())
        self.assertNotRegex(self.log.read_text(), r"inspector2 enable|put-registry|sns create-topic|events put-rule")
        self.assertEqual((self.live / "scanning").read_text(), before)

    def test_activation_that_changes_the_rules_stops_the_setup(self):
        self.basic_scanning()
        result = self.script("inspector-alerts", ok=False, ENABLE_INSPECTOR_ECR="yes", ACTIVATION_RULES="[]")
        self.assertIn("The activation changed the registry rules", result.stderr)
        self.assertNotIn("sns create-topic", self.log.read_text())

    def test_activation_covers_ecr_only_and_cleanup_restores_the_scan_type(self):
        before = json.loads(self.basic_scanning())
        self.script("inspector-alerts", ENABLE_INSPECTOR_ECR="yes")
        self.assertEqual(json.loads((self.live / "scanning").read_text()), {**before, "scanType": "ENHANCED"})
        kept = self.cleanup(OTHER_REPOSITORIES="other/api")
        self.assertIn("cleanup keeps them", kept.stderr)
        self.assertNotRegex(kept.stdout, r"(?m)^scanning ")
        preview = self.cleanup().stdout
        self.assertRegex(preview, r"(?m)^scanning \S+restore-BASIC$")
        plan = re.search(r"CONFIRM_PLAN (\w+)", preview).group(1)
        # A repository created after the approval changes the plan.
        self.delete(plan, ok=False, OTHER_REPOSITORIES="other/api")
        self.assertNotIn("inspector2 disable", self.log.read_text())
        self.delete(plan)
        self.assertEqual(json.loads((self.live / "scanning").read_text()), before)
        calls = re.findall(r"aws (inspector2 (?!batch-get)\S+.*|ecr put-registry\S+)", self.log.read_text())
        self.assertEqual(calls, ["inspector2 enable --resource-types ECR", "inspector2 disable --resource-types ECR"])

