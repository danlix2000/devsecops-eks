import json
import re
import shutil
from helpers import ACCOUNT, DIGEST, GITOPS_IMAGE, IMAGE, ROOT, ScriptTest


def released(manifest, image, source):
    """Return the manifest with another image and source commit."""
    manifest, images = re.subn(r"(?m)^(          image: ).*", rf"\g<1>{image}", manifest)
    manifest, sources = re.subn(r"(source-commit: ).*", rf'\g<1>"{source}"', manifest)
    assert (images, sources) == (1, 1)
    return manifest


class GitOpsTests(ScriptTest):
    def setUp(self):
        super().setUp()
        # Use local Git commits and intercept every network operation.
        self.git = shutil.which("git")
        self.env.update(GIT_ALLOW_PROTOCOL="", REAL_GIT=self.git)
        self.stub("git", r"""
          args=("$@")
          while [[ "$1" == -c ]]; do shift 2; done
          case "$1" in
            fetch|push|ls-remote)
              [[ "${args[*]}" == *"credential.https://github.com.helper=!gh auth git-credential"* ]] || exit 93
              if [[ "$1" == ls-remote ]]; then echo "${TIP_OVERRIDE:-$TIP}"; fi
              exit 0;;
            *) exec "$REAL_GIT" "${args[@]}";;
          esac""")
        self.stub("gh", '[[ "$1 $2" == "pr create" ]]')
        self.local("init", "-b", "main")
        self.local("config", "user.name", "reviewer")
        self.local("config", "user.email", "reviewer@example.invalid")
        self.local("remote", "add", "origin", "https://github.com/org/demo.git")
        (self.root / ".gitignore").write_text("/*\n!/gitops/\n!/app/\n!/docs/\n")
        self.manifest = self.root / "gitops/app/deployment.yaml"
        self.manifest.parent.mkdir(parents=True)
        self.manifest.write_text((ROOT / "gitops/app/deployment.yaml").read_text())
        self.source = self.commit()
        self.release = self.root / "release.json"
        self.release.write_text(json.dumps(dict(digest=DIGEST, commit=self.source, tag=f"sha-{self.source}-42-2",
                                                runId="42", runAttempt="2")))
        self.ci = dict(GITHUB_ACTIONS="true", GH_TOKEN="test-only", GITHUB_REPOSITORY="org/demo", GITHUB_SHA=self.source, GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="2", PUBLISHED_DIGEST=DIGEST)

    def local(self, *args):
        return self.execute(self.git, *args).stdout.strip()

    def commit(self):
        self.local("add", ".")
        self.local("commit", "-m", "Record the GitOps test state")
        self.env["TIP"] = self.local("rev-parse", "HEAD")
        self.local("update-ref", "refs/remotes/origin/main", self.env["TIP"])
        return self.env["TIP"]

    def test_promotion_auth_is_scoped_before_fetch(self):
        self.script("promote", "release.json", **self.ci)
        log = self.log.read_text()
        self.assertLess(log.index("auth git-credential"), log.index("fetch"))
        self.assertLess(log.index("ls-remote"), log.index("push -u"))
        self.assertIn("gh pr create --repo org/demo", log)
        self.assertNotIn("test-only", log)
        self.assertEqual(self.local("config", "user.name"), "reviewer")
        self.assertIn(f"image: {GITOPS_IMAGE}@{DIGEST}\n", self.manifest.read_text())

    def test_promotion_publishes_no_account_details(self):
        # The branch, commit and pull request of a public repository are public.
        self.script("promote", "release.json")
        published = self.local("show", "--format=fuller", "HEAD") + re.search(r"push -u.*|$", self.log.read_text())[0]
        published += re.search(r"gh pr create (?s:.*)", self.log.read_text())[0]
        self.assertIn(DIGEST, published)
        self.assertNotIn(ACCOUNT, published)
        self.assertNotIn("amazonaws", published)

    def test_refuses_stale_release_and_wrong_run_or_digest(self):
        self.script("promote", "release.json", ok=False, **{**self.ci, "GITHUB_RUN_ID": "44"})
        self.script("promote", "release.json", ok=False, **{**self.ci, "PUBLISHED_DIGEST": "sha256:" + "c"*64})
        self.release.write_text(self.release.read_text().replace(DIGEST, "latest"))
        self.assertIn("Invalid release digest", self.script("promote", "release.json", ok=False).stderr)
        self.release.write_text(self.release.read_text().replace("latest", DIGEST))
        (self.root / "app").mkdir()
        (self.root / "app/server.py").write_text("VERSION = 'updated'\n")
        self.commit()
        result = self.script("promote", "release.json", ok=False)
        self.assertIn("superseded", result.stderr)
        self.assertNotIn("push -u", self.log.read_text())

    def test_no_push_after_main_moves(self):
        self.script("promote", "release.json", ok=False, TIP_OVERRIDE="b"*40)
        self.assertIn("ls-remote", self.log.read_text())
        self.assertNotIn("push -u", self.log.read_text())

    def test_rollback_only_changes_image_and_source(self):
        old = released(self.manifest.read_text(), f"{GITOPS_IMAGE}@{DIGEST}", self.source)
        self.manifest.write_text(old)
        target = self.commit()
        protected = old.replace("replicas: 2", "replicas: 4").replace("memory: 128Mi", "memory: 256Mi")
        self.manifest.write_text(protected.replace(DIGEST, "sha256:"+"d"*64).replace(self.source, target))
        self.commit()
        # Git still names the releases that a full cleanup deleted.
        self.stub("aws", 'case "$1" in sts) echo "$ACCOUNT";; *) echo "ImageNotFoundException" >&2; exit 254;; esac')
        result = self.script("rollback", target[:12], ok=False, ACCOUNT=ACCOUNT)
        self.assertIn(f"The ECR repository does not contain the release {DIGEST}", result.stderr)
        self.assertNotIn("push -u", self.log.read_text())
        self.stub("aws", 'case "$1" in sts) echo "$ACCOUNT";; ecr) echo "{}";; *) exit 98;; esac')
        self.script("rollback", target[:12], ACCOUNT=ACCOUNT)
        self.assertEqual(self.manifest.read_text(), protected)
        self.assertIn("gh pr create", self.log.read_text())

    def test_rollback_refuses_unknown_sources_and_registry_addresses(self):
        # The source commit of the initial manifest is not part of this test repository.
        self.script("rollback", self.source, ok=False)
        manifest = self.manifest.read_text()
        for image, source in ((f"{GITOPS_IMAGE}@{DIGEST}", "UNDEPLOYED"), (IMAGE, self.source),
                              (f"{GITOPS_IMAGE}:latest", self.source)):
            with self.subTest(image=image, source=source):
                self.manifest.write_text(released(manifest, image, source))
                self.assertIn("Invalid GitOps release", self.script("rollback", self.commit(), ok=False).stderr)
        self.assertNotIn("push -u", self.log.read_text())

    def test_mismatched_release_tag_and_untrusted_remote(self):
        data = json.loads(self.release.read_text())
        data["tag"] = "sha-" + "f"*40 + "-42-2"
        self.release.write_text(json.dumps(data))
        result = self.script("promote", "release.json", ok=False)
        self.assertIn("Invalid release metadata", result.stderr)
        self.local("remote", "set-url", "--push", "origin", "https://github.com/other/demo")
        result = self.script("promote", "release.json", ok=False, **self.ci)
        self.assertIn("Unexpected GitOps remote", result.stderr)
        self.assertNotIn("push -u", self.log.read_text())
