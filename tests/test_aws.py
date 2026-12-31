"""Check AWS provisioning, the GitHub dependency and the rendered policies with simulated services."""
import json
import re
import shutil

from helpers import ACCOUNT, DIGEST, PROJECT, OWNER, REGION, ROOT, TAG, ProjectTest

PUBLIC_KEY = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEub23uPy4o+tJyuT5JufoAHemKoSEES7cI7D+21NQ7AzvxgHz4aYPzpBytTlYye6p6AVG8Pa8"
              "gHk0/RAMaTeNTg==")
KEY_ID = "12345678-1234-1234-1234-123456789abc"
KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{PROJECT}-github-publisher"
PROVIDER = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
ISSUER = "token.actions.githubusercontent.com:"
# Create each resource in the simulated account and let the ownership checks read it back.
AWS = r"""
fail(){ echo "An error occurred ($1) when calling the operation" >&2; exit 254; }
option(){ local name=$1; shift; while (($#)); do if [[ $1 == "$name" ]]; then echo "$2"; return; fi; shift; done; }
saved(){ if [[ -f "live/$1" ]]; then cat "live/$1"; else fail "$2"; fi; }
tags(){ jq -nc --arg project "$project" --arg owner "$OWNER" --arg field "$1" --arg prefix "${2:-}" \
  '{($field):[{($prefix+"Key"):"Project",($prefix+"Value"):$project},{($prefix+"Key"):"ProjectOwner",($prefix+"Value"):$owner}]}'; }
[[ "$1 $2" != "${DENY:-}" ]] || fail AccessDeniedException
project="$PROJECT"; if [[ "$1 $2" == "${FOREIGN:-}" ]]; then project=other; fi
case "$1 $2" in
  "ecr create-repository")
    name="$(option --repository-name "$@")"
    jq -n --arg name "$name" --arg arn "arn:aws:ecr:$REGION:$ACCOUNT:repository/$name" \
      '{repository:{repositoryName:$name,repositoryArn:$arn,createdAt:"2026-01-01T00:00:00Z"}}' >"live/${name//\//_}"
    cat "live/${name//\//_}";;
  "ecr describe-repositories") if [[ "$*" != *--repository-names* ]]; then
      jq -n --arg names "$PROJECT/app ${OTHER_REPOSITORIES:-}" '{repositories:[$names | splits(" +") | select(. != "") | {repositoryName:.}]}'; exit; fi
    name="$(option --repository-names "$@")"
    data="$(saved "${name//\//_}" RepositoryNotFoundException)"
    jq '{repositories:[.repository]}' <<<"$data";;
  "ecr list-tags-for-resource") tags tags;;
  "ecr put-lifecycle-policy"|"iam put-role-policy"|"iam delete-open-id-connect-provider") :;;
  "kms list-aliases") if [[ -f live/aliases ]]; then cat live/aliases; else echo '{"Aliases":[]}'; fi;;
  "kms create-alias") jq -n --arg id "$KEY_ID" --arg name "$(option --alias-name "$@")" \
    '{Aliases:[{AliasName:$name,TargetKeyId:$id}]}' >live/aliases;;
  "kms create-key") jq -n --arg id "$KEY_ID" --arg arn "$KEY_ARN" '{KeyMetadata:{KeyId:$id,Arn:$arn}}';;
  "kms get-public-key") echo "$PUBLIC_KEY";;
  "kms describe-key") jq -n --arg state "$(cat live/key-state 2>/dev/null || echo Enabled)" \
    '{KeyMetadata:{KeyState:$state,DeletionDate:"2026-01-08T00:00:00Z"}}';;
  "kms delete-alias") rm live/aliases;;
  "kms schedule-key-deletion") echo PendingDeletion >live/key-state;;
  "kms list-resource-tags") tags Tags Tag;;
  "iam get-role") if [[ "$*" == *"$PROJECT-kyverno"* ]]; then saved kyverno-role NoSuchEntity; else saved role NoSuchEntity; fi;;
  "iam list-role-tags") tags Tags;;
  "iam list-roles") saved roles NoSuchEntity;;
  "iam create-role") jq -n --arg arn "$ROLE_ARN" '{Role:{Arn:$arn,RoleId:"AROAEXAMPLE"}}' | tee live/role;;
  "iam get-open-id-connect-provider") saved provider NoSuchEntity;;
  "iam create-open-id-connect-provider")
    tags Tags | jq '. + {ClientIDList:["sts.amazonaws.com"]}' >live/provider
    jq -n --arg arn "$PROVIDER" '{OpenIDConnectProviderArn:$arn}';;
  "inspector2 batch-get-account-status") if [[ -f live/inspector ]]; then INSPECTOR="$(cat live/inspector)"; fi
    echo "{\"accounts\":[{\"resourceState\":{\"ecr\":{\"status\":\"${INSPECTOR:-ENABLED}\"}}}]}";;
  "inspector2 enable"|"inspector2 disable") status=DISABLED type=BASIC
    if [[ "$2" == enable ]]; then status=ENABLED type=ENHANCED; fi
    echo "$status" >live/inspector
    jq --arg type "$type" --argjson rules "${ACTIVATION_RULES:-null}" '.scanType=$type | if $rules then .rules=$rules else . end' live/scanning >live/changed
    mv live/changed live/scanning; echo '{}';;
  "ecr get-registry-scanning-configuration") data='{"scanType":"BASIC"}'; if [[ -f live/scanning ]]; then data="$(cat live/scanning)"; fi
    if [[ "$*" == *--query* ]]; then echo "$data"; else jq '{scanningConfiguration:.}' <<<"$data"; fi;;
  "ecr put-registry-scanning-configuration") rules="$(option --rules "$@")"
    if [[ "$rules" == file://* ]]; then rules="$(cat "${rules#file://}")"; fi
    jq -n --arg type "$(option --scan-type "$@")" --argjson rules "$rules" '{scanType:$type,rules:$rules}' >live/scanning
    jq '{registryScanningConfiguration:.}' live/scanning;;
  "sns set-topic-attributes") echo '{}';;
  "ecr delete-repository") name="$(option --repository-name "$@")"; rm "live/${name//\//_}";;
  "iam delete-role-policy") :;;
  "iam delete-role") rm live/role;;
  "iam create-policy") jq -n --arg arn "arn:aws:iam::$ACCOUNT:policy/$PROJECT-kyverno-read" '{Policy:{Arn:$arn,PolicyId:"ANPAEXAMPLE"}}' |
    tee live/policy;;
  "iam get-policy") saved policy NoSuchEntity;;
  "iam list-policy-tags") tags Tags;;
  "iam delete-policy") rm live/policy;;
  "sns delete-topic") rm live/topic;;
  "sns subscribe") jq -n --arg topic "$(option --topic-arn "$@")" \
    '{Subscriptions:[{TopicArn:$topic,Protocol:"email",SubscriptionArn:"PendingConfirmation"}]}' | tee live/subscriptions;;
  "sns unsubscribe") jq --arg arn "$(option --subscription-arn "$@")" '.Subscriptions |= map(select(.SubscriptionArn != $arn))' \
    live/subscriptions >live/changed; mv live/changed live/subscriptions;;
  "sns list-subscriptions"|"sns list-subscriptions-by-topic")
    if [[ -f live/subscriptions ]]; then cat live/subscriptions; else echo '{"Subscriptions":[]}'; fi;;
  "events delete-rule") rm live/rule;;
  "events remove-targets") echo '{"FailedEntryCount":0}';;
  "sns get-topic-attributes") saved topic NotFound;;
  "sns create-topic") echo "arn:aws:sns:$REGION:$ACCOUNT:$(option --name "$@")" | tee live/topic;;
  "events describe-rule") saved rule ResourceNotFoundException;;
  "events put-rule") echo "arn:aws:events:$REGION:$ACCOUNT:rule/$(option --name "$@")" | tee live/rule;;
  "events put-targets") echo '{"FailedEntryCount":0}';;
  "sns list-tags-for-resource"|"events list-tags-for-resource") tags Tags;;
  *) LOG=/dev/null exec bin/project-aws "$@";;
esac"""


def subject(prefix="repo:org@11/demo@22"):
    return {"use_default": True, "use_immutable_subject": "@" in prefix, "sub_claim_prefix": prefix}


class AwsTest(ProjectTest):
    def setUp(self):
        super().setUp()
        shutil.copytree(ROOT / "platform", self.root / "platform")
        (self.bin / "aws").rename(self.bin / "project-aws")
        self.stub("aws", AWS)
        self.stub("gh", """
        case "$1" in
          api)
            name="${2#repos/org/demo}"; name="${name:-/repository}"
            cat "github/${name//\\//.}" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; };;
          secret|variable) [[ "$3" != "${DENY_SETTING:-}" ]];;
          *) exit 97;;
        esac""")
        self.env.update(REGION=REGION, PROJECT=PROJECT, OWNER=OWNER, KEY_ID=KEY_ID, KEY_ARN=KEY_ARN, ROLE_ARN=ROLE_ARN,
                        PROVIDER=PROVIDER, PUBLIC_KEY=PUBLIC_KEY, OIDC_SUBJECT_MODE="immutable")
        (self.root / "github").mkdir()
        self.environment = {
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
            "protection_rules": [{"type": "required_reviewers"}, {"type": "branch_policy"}]}
        self.github("", {"id": 22, "owner": {"id": 11}})
        self.github("/environments/release", self.environment)
        self.github("/environments/release/deployment-branch-policies",
                    {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]})
        self.github("/actions/oidc/customization/sub", subject())

    def github(self, path, data):
        (self.root / "github" / (path or "/repository").replace("/", ".")).write_text(json.dumps(data))

    def rendered(self, name):
        return json.loads((self.state / name).read_text())

    def created(self):
        return re.findall(r"^aws (\w+ create-[\w-]+)", self.log.read_text(), re.M)


class PrerequisiteTests(AwsTest):
    def allowed(self, **changes):
        """Evaluate the rendered trust policy. StringEquals requires every key and compares exact values."""
        claims = {"aud": "sts.amazonaws.com", "sub": "repo:org@11/demo@22:environment:release", "ref": "refs/heads/main",
                  "repository_id": "22", "repository_owner_id": "11", **changes}
        statement, = self.rendered("github-trust.json")["Statement"]
        self.assertEqual((statement["Effect"], statement["Action"], statement["Principal"]),
                         ("Allow", "sts:AssumeRoleWithWebIdentity", {"Federated": PROVIDER}))
        self.assertEqual(list(statement["Condition"]), ["StringEquals"])
        conditions = statement["Condition"]["StringEquals"]
        self.assertTrue({ISSUER + "aud", ISSUER + "sub"} <= conditions.keys())
        return all(claims.get(key.removeprefix(ISSUER)) == value for key, value in conditions.items())

    def test_only_the_release_job_on_main_can_assume_the_role(self):
        self.script("aws-prerequisites")
        self.assertTrue(self.allowed())
        self.assertNotRegex((self.state / "github-trust.json").read_text(), r"[*?]")
        prefix = "repo:org@11/demo@22:"
        for changes in (
            {"aud": "https://github.com/org"}, {"aud": None}, {"sub": None},
            {"sub": prefix + "environment:gitops-promotion"}, {"sub": prefix + "environment:release2"},
            {"sub": prefix + "environment:Release"}, {"sub": prefix + "ref:refs/heads/main"}, {"sub": prefix + "pull_request"},
            {"sub": "repo:org/demo:environment:release"}, {"sub": "repo:org@11/demo@23:environment:release"},
            {"ref": "refs/heads/feature"}, {"ref": "refs/tags/main"}, {"ref": "refs/pull/1/merge"}, {"ref": None},
            {"repository_id": "23"}, {"repository_owner_id": "12"},
        ):
            with self.subTest(changes=changes):
                self.assertFalse(self.allowed(**changes))

    def test_name_based_subjects_still_require_the_repository_ids(self):
        self.github("/actions/oidc/customization/sub", subject("repo:org/demo"))
        self.script("aws-prerequisites", OIDC_SUBJECT_MODE="legacy")
        sub = "repo:org/demo:environment:release"
        self.assertTrue(self.allowed(sub=sub))
        # Another owner could register the same names after a rename or deletion.
        self.assertFalse(self.allowed(sub=sub, repository_id="99"))
        self.assertFalse(self.allowed(sub=sub, repository_owner_id="99"))

    def test_unready_github_repository_stops_before_any_aws_resource(self):
        policies = "/environments/release/deployment-branch-policies"
        rule = {"name": "main", "type": "branch"}
        cases = [
            ("/environments/release", {**self.environment, "deployment_branch_policy": None}, "custom branch policy"),
            ("/environments/release", {**self.environment, "deployment_branch_policy": {
                "protected_branches": True, "custom_branch_policies": False}}, "custom branch policy"),
            (policies, {"total_count": 0, "branch_policies": []}, "main branch only"),
            (policies, {"total_count": 2, "branch_policies": [rule, {"name": "dev", "type": "branch"}]}, "main branch only"),
            (policies, {"total_count": 1, "branch_policies": [{**rule, "type": "tag"}]}, "main branch only"),
            (policies, {"total_count": 1, "branch_policies": [{**rule, "name": "*"}]}, "main branch only"),
            ("/actions/oidc/customization/sub", subject("repo:org/demo"), "GitHub reports the subject prefix repo:org/demo."),
            ("/actions/oidc/customization/sub", subject("repo:Org@11/demo@22"), "GitHub reports the subject prefix"),
            ("/actions/oidc/customization/sub", {"use_default": True}, "GitHub reports the subject prefix null"),
            ("/actions/oidc/customization/sub", {"use_default": False}, "Set OIDC_SUBJECT_OVERRIDE"),
        ]
        for path, response, reason in cases:
            with self.subTest(path=path, response=response):
                file = self.root / "github" / path.replace("/", ".")
                original = file.read_text()
                file.write_text(json.dumps(response))
                self.assertIn(reason, self.script("aws-prerequisites", ok=False).stderr)
                file.write_text(original)
        for name, reason in ((".repository", "Create the repository before"), (".environments.release", "GitHub plan")):
            with self.subTest(missing=name):
                file = self.root / "github" / name
                file.rename(self.root / "hidden")
                self.assertIn(reason, self.script("aws-prerequisites", ok=False).stderr)
                (self.root / "hidden").rename(file)
        for override in ("repo:org@11/demo@22:*", "repo:org@11/demo@22:environment:other"):
            self.script("aws-prerequisites", ok=False, OIDC_SUBJECT_OVERRIDE=override)
        self.assertEqual(self.created(), [])
        self.assertFalse((self.state / "aws.started").exists())

    def test_customised_subject_needs_an_exact_override(self):
        self.github("/actions/oidc/customization/sub", {"use_default": False, "include_claim_keys": ["repo", "context"]})
        for override in ("repo:org@11/demo@22:*", "repo:org@11/demo@2?:environment:release", "environment:release"):
            self.assertIn("exact OIDC subject", self.script("github-claims", ok=False, OIDC_SUBJECT_OVERRIDE=override).stderr)
        exact = "repo:org@11/demo@22:environment:release"
        self.assertEqual(json.loads(self.script("github-claims", OIDC_SUBJECT_OVERRIDE=exact).stdout)["sub"], exact)

    def test_missing_reviewer_is_reported(self):
        self.assertNotIn("WARNING", self.script("github-claims").stderr)
        self.github("/environments/release", {**self.environment, "protection_rules": [{"type": "branch_policy"}]})
        self.assertIn("no required reviewer", self.script("github-claims").stderr)
        self.assertNotIn("aws ", self.log.read_text())

    def test_publishing_role_has_only_the_required_permissions(self):
        self.script("aws-prerequisites")
        release = {"BatchCheckLayerAvailability", "InitiateLayerUpload", "UploadLayerPart", "CompleteLayerUpload",
                   "PutImage", "BatchGetImage", "GetDownloadUrlForLayer", "DescribeImages"}
        granted = {}
        for statement in self.rendered("publish-policy.json")["Statement"]:
            self.assertEqual(statement["Effect"], "Allow")
            actions = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
            granted.setdefault(statement["Resource"], set()).update(actions)
        self.assertEqual(granted, {
            "*": {"ecr:GetAuthorizationToken"},
            f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{PROJECT}/app": {f"ecr:{action}" for action in release},
            KEY_ARN: {"kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"}})

    def test_key_policy_reserves_signing_for_the_publishing_role(self):
        self.script("aws-prerequisites")
        administer, sign = self.rendered("key-policy.json")["Statement"]
        self.assertEqual((sign["Action"], sign["Condition"]), ("kms:Sign", {"ArnEquals": {"aws:PrincipalArn": ROLE_ARN}}))
        # A grant or a wildcard would allow another principal to sign without a change to the key policy.
        self.assertNotIn("kms:Sign", administer["Action"])
        self.assertNotIn("kms:CreateGrant", administer["Action"])
        self.assertFalse(any("*" in action for action in administer["Action"]))
        # KMS rejects a key whose creator cannot change the policy. Cleanup needs the deletion permissions.
        self.assertTrue({"kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:DeleteAlias", "kms:ListResourceTags",
                         "kms:DescribeKey", "kms:GetPublicKey"} <= set(administer["Action"]))
        self.assertIn(f"--key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --description {PROJECT} signing key --policy file://",
                      self.log.read_text())

    def test_repository_protects_tags_and_evidence(self):
        self.script("aws-prerequisites")
        log = self.log.read_text()
        self.assertEqual(re.findall(r"create-repository --repository-name (\S+) --image-tag-mutability (\S+)", log), [(f"{PROJECT}/app", "IMMUTABLE")])
        self.assertEqual(re.findall(r"put-lifecycle-policy --repository-name (\S+)", log), [f"{PROJECT}/app"])
        for call in log.splitlines():
            if re.match(r"aws (ecr create-repository|iam create-)", call):
                self.assertIn(f"--tags Key=Project,Value={PROJECT} Key=ProjectOwner,Value={OWNER}", call)

    def test_lifecycle_policy_expires_only_unsigned_test_images(self):
        rule, = json.loads((ROOT / "platform/ecr-lifecycle.json").read_text())["rules"]
        self.assertEqual(rule["action"], {"type": "expire"})
        self.assertEqual(rule["selection"]["tagStatus"], "tagged")
        prefix, = rule["selection"]["tagPrefixList"]
        self.assertFalse(TAG.startswith(prefix))
        self.assertIn(f'tag="{prefix}$(date', (ROOT / "scripts/unsigned-candidate.sh").read_text())

    def test_github_settings_are_a_separate_repeatable_step(self):
        settings = r"gh (?:secret|variable) set"
        self.script("aws-prerequisites")
        self.script("github-variables", ok=False)
        self.script("github-variables", ok=False, CONFIRM_REPOSITORY="org/other")
        self.assertNotRegex(self.log.read_text(), settings)
        for name in ("KMS_KEY_ARN", "ECR_REPOSITORY"):
            self.script("github-variables", ok=False, CONFIRM_REPOSITORY="org/demo", DENY_SETTING=name)
        self.log.write_text("")
        self.script("github-variables", CONFIRM_REPOSITORY="org/demo")
        saved = {kind: dict(re.findall(rf"gh {kind} set (\S+) --body (\S+) --repo org/demo", self.log.read_text()))
                 for kind in ("secret", "variable")}
        self.assertEqual(saved, {
            "secret": {"AWS_ACCOUNT_ID": ACCOUNT, "KMS_KEY_ARN": KEY_ARN, "AWS_PUBLISH_ROLE_ARN": ROLE_ARN,
                       "AWS_PUBLISH_ROLE_ID": "AROAEXAMPLE"},
            "variable": {"AWS_REGION": REGION, "ECR_REPOSITORY": PROJECT + "/app"}})
        # GitHub masks a value in public logs only if the workflow reads it as a secret.
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        for kind, context in (("secret", "secrets"), ("variable", "vars")):
            for name in saved[kind]:
                self.assertEqual(set(re.findall(rf"(\w+)\.{name}\b", workflow)), {context})
        self.assertEqual(self.created().count("iam create-role"), 0)
        (self.live / "role").write_text(json.dumps({"Role": {"Arn": ROLE_ARN, "RoleId": "replaced"}}))
        self.log.write_text("")
        self.assertIn("Cannot verify role", self.script("github-variables", ok=False, CONFIRM_REPOSITORY="org/demo").stderr)
        self.assertNotRegex(self.log.read_text(), settings)

    def test_failed_creation_leaves_no_receipt_and_does_not_block_cleanup(self):
        self.script("aws-prerequisites", ok=False, DENY="ecr create-repository")
        self.assertIn("WARNING: AWS did not confirm app-repo.json", self.cleanup().stderr)
        for path in (*self.state.glob("*.unconfirmed"), self.state / "aws.started"):
            path.unlink()
        self.script("aws-prerequisites", ok=False, DENY="iam create-role")
        self.assertFalse((self.state / "github-role.json").exists())
        preview = self.cleanup()
        self.assertIn(f"AWS did not confirm github-role.json. Search the account for tag ProjectOwner={OWNER}", preview.stderr)
        self.assertNotIn(ROLE_ARN, preview.stdout)
        for target in (f"repository/{PROJECT}/app", KEY_ARN):
            self.assertIn(target, preview.stdout)
        self.assertIn("already started", self.script("aws-prerequisites", ok=False).stderr)

    def test_oidc_provider_is_deleted_only_on_request_and_without_other_users(self):
        self.script("aws-prerequisites")
        self.assertNotIn(PROVIDER, self.cleanup().stdout)
        trust = {"Statement": [{"Principal": {"Federated": PROVIDER}}]}
        project = {"RoleName": PROJECT + "-github-publisher", "AssumeRolePolicyDocument": trust}
        roles = self.live / "roles"
        roles.write_text(json.dumps({"Roles": [project, {"RoleName": "other", "AssumeRolePolicyDocument": trust}]}))
        self.assertIn("Other roles trust the GitHub OIDC provider: other",
                      self.cleanup(ok=False, DELETE_OIDC_PROVIDER="yes").stderr)
        roles.write_text(json.dumps({"Roles": [project]}))
        self.assertIn("oidc-provider " + PROVIDER, self.cleanup(DELETE_OIDC_PROVIDER="yes").stdout)

    def test_existing_provider_is_reused_and_never_listed_for_deletion(self):
        (self.live / "provider").write_text(json.dumps({"ClientIDList": ["sts.amazonaws.com"]}))
        self.script("aws-prerequisites")
        self.assertNotIn("iam create-open-id-connect-provider", self.created())
        self.assertNotIn("oidc-provider", self.cleanup(DELETE_OIDC_PROVIDER="yes").stdout)


class AlertTests(AwsTest):
    def test_topic_policy_uses_valid_actions_for_the_project_topic(self):
        self.script("aws-prerequisites")
        self.script("inspector-alerts", ALERT_EMAIL="ops@example.com")
        topic = f"arn:aws:sns:{REGION}:{ACCOUNT}:{PROJECT}-findings"
        policy = self.rendered("topic-policy.json")
        self.assertTrue(policy["Id"])
        owner, events = policy["Statement"]
        self.assertEqual({owner["Resource"], events["Resource"]}, {topic})
        # SNS rejects a topic policy that contains an action outside its documented list.
        self.assertTrue(set(owner["Action"]) <= {f"sns:{action}" for action in (
            "AddPermission", "DeleteTopic", "GetDataProtectionPolicy", "GetTopicAttributes", "ListSubscriptionsByTopic",
            "ListTagsForResource", "Publish", "PutDataProtectionPolicy", "RemovePermission", "SetTopicAttributes",
            "Subscribe")})
        self.assertEqual((events["Principal"], events["Action"]), ({"Service": "events.amazonaws.com"}, "sns:Publish"))
        target, = self.rendered("targets.json")
        message = target["InputTransformer"]
        # EventBridge requires quotes around each line of a text and leaves out a variable without a path.
        self.assertTrue(all(line[0] == line[-1] == '"' for line in message["InputTemplate"].splitlines()))
        self.assertEqual(set(re.findall(r"<(\w+)>", message["InputTemplate"])), set(message["InputPathsMap"]))

    def test_alert_check_deletes_its_image_with_and_without_findings(self):
        self.script("aws-prerequisites")
        self.script("inspector-alerts", ALERT_EMAIL="ops@example.com")
        self.stub("docker", 'if [[ $1 == login ]]; then cat >/dev/null; fi')
        (self.live / "ecr-get-login-password").write_text("fixture")
        (self.live / "ecr-describe-images").write_text(DIGEST)
        self.live_response("ecr-batch-delete-image", failures=[])
        subscription = {"Protocol": "email", "SubscriptionArn": "PendingConfirmation"}
        finding = {"severity": "HIGH", "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2022-23491"}}
        for confirmed, findings, output in ((False, [finding], "Confirm the SNS email subscription"),
                                            (True, [], "reported no HIGH or CRITICAL finding"), (True, [finding], "HIGH CVE-2022-23491")):
            with self.subTest(output=output):
                self.log.write_text("")
                self.live_response("subscriptions", Subscriptions=[
                    {**subscription, "SubscriptionArn": "arn:aws:sns:example"} if confirmed else subscription])
                self.live_response("inspector2-list-findings", findings=findings)
                result = self.script("test-inspector-alert", "sha256:" + "c" * 64, ok=confirmed and bool(findings),
                                     CONFIRM_NEGATIVE_TEST=PROJECT, POLL_SECONDS="0")
                self.assertIn(output, result.stdout + result.stderr)
                calls = self.log.read_text()
                self.assertEqual(calls.count(f"aws ecr batch-delete-image --repository-name {PROJECT}/app --image-ids imageDigest={DIGEST}\n"),
                                 int(confirmed))
                self.assertEqual("docker push" in calls, confirmed)


class PermissionTests(ProjectTest):
    ACTIONS = {
        "ecr get-login-password": "ecr:GetAuthorizationToken",
        "eks update-kubeconfig": "eks:DescribeCluster", "resourcegroupstaggingapi get-resources": "tag:GetResources",
    }

    def test_every_aws_call_has_a_documented_permission(self):
        guide = (ROOT / "docs/AWS-PERMISSIONS.md").read_text()
        calls = set()
        for path in (ROOT / "scripts").glob("*.sh"):
            calls.update(re.findall(r"\baws ([a-z0-9]+ [a-z][a-z0-9-]+)", path.read_text()))
        calls.update(" ".join(filter(None, call)) for call in re.findall(
            r'(?:aws|require_absent)\("([a-z0-9]+)", "([a-z0-9-]+)"|require_none\(\s*"\w+", "([a-z0-9]+)", "([a-z0-9-]+)"',
            (ROOT / "scripts/aws_ownership.py").read_text()))
        self.assertGreater(len(calls), 50)
        for call in sorted(calls):
            service, operation = call.split()
            name = "".join(part.capitalize() for part in operation.split("-"))
            action = self.ACTIONS.get(call, f"{service}:{name}".replace("OpenIdConnect", "OpenIDConnect"))
            with self.subTest(call=call):
                self.assertIn(f"`{action}`", guide)
