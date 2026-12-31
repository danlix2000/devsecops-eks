"""Check the GitHub and SonarQube setup with simulated services."""
import json

from helpers import ProjectTest

REPOSITORY = "org/demo"
TOKEN = "fixture-token-value"
# Store every request body so that the tests can compare it with the documented protection.
GH = r"""
case "$*" in
  "api repos/org/demo --jq .visibility") echo "${VISIBILITY:-public}";;
  "api repos/org/demo"|"api repos/org/demo/branches/main") echo '{}';;
  *"--method PUT repos/org/demo/actions/permissions/workflow"*) :;;
  "api --method PATCH repos/org/demo --input -") cat >live/security;;
  "api repos/org/demo/environments/release") if [[ -f live/environment ]]; then cat live/environment; else exit 1; fi;;
  "api --method PUT repos/org/demo/environments/release --input -") cat >live/environment-request;;
  "api repos/org/demo/environments/release/deployment-branch-policies --jq "*) echo "${BRANCHES:-}";;
  "api --method POST repos/org/demo/environments/release/deployment-branch-policies -f name=main -f type=branch") :;;
  "api --method PUT repos/org/demo/branches/main/protection --input -") cat >live/protection;;
  "api repos/org/demo/branches/main/protection") jq '{required_status_checks, enforce_admins:{enabled:.enforce_admins},
    required_pull_request_reviews, allow_force_pushes:{enabled:.allow_force_pushes}, allow_deletions:{enabled:.allow_deletions}}' live/protection;;
  "secret set SONAR_TOKEN --repo org/demo") cat >live/secret;;
  "variable set "*" --repo org/demo") echo "$3=$5" >>live/variables;;
  *) echo "Unexpected gh call: $*" >&2; exit 97;;
esac"""


class RepositoryProtectionTests(ProjectTest):
    def setUp(self):
        super().setUp()
        self.stub("gh", GH)
        self.env.update(CONFIRM_REPOSITORY=REPOSITORY, REVIEWS="0")

    def request(self, name):
        return json.loads((self.live / name).read_text())

    def test_protection_covers_main_and_the_release_environment(self):
        self.script("github-repository")
        self.assertEqual(self.request("protection"), {
            "required_status_checks": {"strict": True, "checks": [{"context": "checks", "app_id": 15368}]},
            "enforce_admins": True, "restrictions": None, "allow_force_pushes": False, "allow_deletions": False,
            "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": True}})
        policy = {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
        self.assertEqual(self.request("environment-request"), policy)
        calls = self.log.read_text()
        self.assertIn("deployment-branch-policies -f name=main -f type=branch", calls)
        self.assertIn("default_workflow_permissions=read", calls)
        self.script("github-repository", REVIEWER_ID="42", BRANCHES="branch:main")
        self.assertEqual(self.request("environment-request"),
                         {**policy, "prevent_self_review": True, "reviewers": [{"type": "User", "id": 42}]})

    def test_unsafe_requests_stop_before_a_change(self):
        (self.live / "environment").write_text('{"protection_rules":[{"type":"required_reviewers"}]}')
        for reason, env in (("Set CONFIRM_REPOSITORY", {"CONFIRM_REPOSITORY": "org/other"}), ("REVIEWS must be", {"REVIEWS": "none"}),
                            ("numeric GitHub account ID", {"REVIEWER_ID": "someone"}), ("has a required reviewer", {})):
            with self.subTest(reason=reason):
                self.assertIn(reason, self.script("github-repository", ok=False, **env).stderr)
                self.assertFalse((self.live / "environment-request").exists())
                self.assertFalse((self.live / "protection").exists())

    def test_other_references_in_the_environment_stop_the_setup(self):
        result = self.script("github-repository", ok=False, BRANCHES="branch:main tag:v*")
        self.assertIn("allows other references", result.stderr)


class SonarProjectTests(ProjectTest):
    def setUp(self):
        super().setUp()
        self.configure(SONAR_HOST_URL="https://sonarcloud.io", SONAR_ORGANIZATION="team")
        self.stub("gh", GH)
        self.stub("curl", r"""
        [[ "$(cat)" == "Authorization: Bearer $EXPECTED_TOKEN" ]] || { echo '{"valid":false}'; exit; }
        case "${*: -1}" in
          */authentication/validate) echo '{"valid":true}';;
          */projects/search*) echo "{\"components\":[${PROJECT:-}]}";;
          */projects/create|*/project_branches/rename) echo '{}';;
          */project_branches/list*) echo "{\"branches\":[{\"name\":\"${BRANCH:-master}\",\"isMain\":true}]}";;
          *) exit 97;;
        esac""")
        self.env.update(CONFIRM_REPOSITORY=REPOSITORY, EXPECTED_TOKEN=TOKEN)

    def setup_project(self, token=TOKEN, **opts):
        return self.execute("bash", "-c", 'printf "%s\\n" "$0" | scripts/sonar-project.sh', token, **opts)

    def test_project_and_settings_without_exposing_the_token(self):
        result = self.setup_project()
        self.assertIn("projects/create", self.log.read_text())
        self.assertIn("project_branches/rename", self.log.read_text())
        self.assertEqual((self.live / "secret").read_text().strip(), TOKEN)
        self.assertEqual((self.live / "variables").read_text().split(), [
            "SONAR_HOST_URL=https://sonarcloud.io", "SONAR_ORGANIZATION=team", "SONAR_PROJECT_KEY=team_demo"])
        self.assertNotIn(TOKEN, self.log.read_text() + result.stdout + result.stderr)

    def test_existing_project_remains_unchanged(self):
        self.setup_project(PROJECT="{}", BRANCH="main")
        self.assertNotRegex(self.log.read_text(), "projects/create|project_branches/rename")

    def test_rejected_token_changes_nothing(self):
        for token, reason in (("other-token", "SonarQube rejected the token"), ("two words", "Enter the token as one line")):
            with self.subTest(token=token):
                self.assertIn(reason, self.setup_project(token, ok=False).stderr)
        self.assertNotIn("gh ", self.log.read_text())
