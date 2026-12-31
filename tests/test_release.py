import base64
import hashlib
import io
import json
import re
import shutil
import tarfile

from helpers import ACCOUNT, DIGEST, IMAGE, PROJECT, REGION, ROOT, SHA, TAG, ScriptTest

PURL = "pkg:apk/alpine/musl@1.2.6-r7"
PACKAGE = {"Identifier": {"PURL": PURL}, "SrcName": "musl", "SrcVersion": "1.2.6-r7"}
FIX = {"component": "musl", "version": "1.2.6-r7", "references": ["https://example.org/patch"]}
EVIDENCE = ("image.tar", "image-scan.json", "sbom.cdx.json", "build.json", "advisories.json")
# Replace the advisory sources with a fixed result. The matching rules have separate tests.
ADVISORY_CHECK = """import json, os, pathlib, sys
build = json.loads(pathlib.Path(sys.argv[1], "build.json").read_text())
fixes = json.loads(pathlib.Path("platform/reviewed-fixes.json").read_text())
print(json.dumps({"localImageId": build["localImageId"], "pythonVersion": build["pythonVersion"], "result": "PASS",
                  "packages": {"musl": "1.2.6-r7"}, "dataOnlyPackages": {}, "advisories": [],
                  "reviewedFixes": [{"advisory": advisory, "severity": "HIGH", "reasons": ["unfixed"], **fix}
                                    for advisory, fix in fixes.items()]}))
sys.exit(os.environ.get("FAULT") == "advisory")
"""
# Store statements without signatures. Only the local admission test covers the cryptographic checks.
COSIGN = r"""
if [[ $1 == public-key ]]; then echo "public key"; exit; fi
mkdir -p evidence
command=$1 digest="${*: -1}" type="" predicate=""
digest="${digest##*@}"
while (($#)); do case "$1" in --type) type=$2;; --predicate) predicate=$2;; esac; shift; done
case "$type" in cyclonedx) name=sbom type=https://cyclonedx.org/bom;; *) name=release;; esac
case "$command" in
  sign) jq -n --arg digest "$digest" '[{critical:{type:"https://sigstore.dev/cosign/sign/v1",
    image:{"docker-manifest-digest":$digest}}}]' >evidence/signature;;
  attest) jq -n --arg type "$type" --arg digest "${digest#sha256:}" --slurpfile predicate "$predicate" '
    {predicateType:$type,subject:[{digest:{sha256:$digest}}],predicate:$predicate[0]}' | base64 -w0 |
    jq -cR '{payload:.}' >>"evidence/$name";;
  verify) cat evidence/signature;;
  verify-attestation) cat "evidence/$name";;
esac"""


def image_fixture(destination, store="classic"):
    entries = {}

    def blob(data):
        sha = hashlib.sha256(data).hexdigest()
        entries["blobs/sha256/" + sha] = data
        return "sha256:" + sha

    layer = blob(b"fixture layer")
    config = {
        "os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": [layer]},
        "config": {"User": "10001:10001", "Env": ["APP_VERSION=" + SHA],
                   "Labels": {"org.opencontainers.image.revision": SHA, "org.opencontainers.image.version": TAG}},
    }
    config_id = blob(json.dumps(config).encode())
    local_id = config_id
    if store != "classic":
        manifest = {"config": {"digest": config_id}, "layers": [{"digest": layer}]}
        local_id = blob(json.dumps(manifest).encode())
        if store == "index":
            target = {"digest": local_id, "platform": {"os": "linux", "architecture": "amd64"}}
            local_id = blob(json.dumps({"manifests": [target]}).encode())
        entries["index.json"] = json.dumps({"manifests": [{"digest": local_id}]}).encode()
    entries["manifest.json"] = json.dumps([{
        "Config": "blobs/sha256/" + config_id[7:], "RepoTags": ["devsecops-local:" + TAG],
        "Layers": ["blobs/sha256/" + layer[7:]],
    }]).encode()
    with tarfile.open(destination, "w") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return local_id, config_id, layer


def file_system(destination, *entries):
    """Write a tar archive from (name, mode, contents) entries. Directories have no contents."""
    with tarfile.open(destination, "w") as archive:
        for name, mode, data in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            info.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
            info.size = len(data or b"")
            archive.addfile(info, io.BytesIO(data or b""))


class ReleaseTests(ScriptTest):
    def setUp(self):
        super().setUp()
        (self.root / "scripts/check_advisories.py").write_text(ADVISORY_CHECK)
        (self.root / "platform").mkdir()
        (self.root / "platform/reviewed-fixes.json").write_text(json.dumps({"CVE-2026-0002": FIX}))
        shutil.copytree(ROOT / "app", self.root / "app", ignore=shutil.ignore_patterns("__pycache__"))
        self.stage = [("usr", 0o755, None), ("usr/python", 0o755, b"interpreter")]
        self.application = [("app", 0o755, None), *(
            (f"app/{path.name}", 0o444, path.read_bytes()) for path in (self.root / "app").glob("*.py"))]
        file_system(self.root / "stage.tar", *self.stage)
        file_system(self.root / "image-contents.tar", *self.stage, *self.application)
        self.reports = self.root / "reports"
        self.output = self.root / "outputs"
        local_id, self.config_id, layer = image_fixture(self.root / "fixture.tar")
        scan = {
            "SchemaVersion": 2, "ArtifactType": "container_image",
            "Metadata": {"ImageID": self.config_id, "DiffIDs": [layer], "OS": {"Family": "alpine", "Name": "3.25.1"}},
            "Results": [{"Class": "os-pkgs", "Packages": [PACKAGE]}],
        }
        sbom = {
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {"type": "container", "name": "fixture", "bom-ref": "root",
                                       "properties": [{"name": "aquasecurity:trivy:ImageID", "value": self.config_id}]}},
            "components": [{"type": "library", "name": "musl", "bom-ref": PURL, "purl": PURL}],
        }
        (self.root / "scan.json").write_text(json.dumps(scan))
        (self.root / "sbom.json").write_text(json.dumps(sbom))
        self.env.update(GITHUB_SHA=SHA, GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="2",
                        GITHUB_OUTPUT=str(self.output), AWS_ACCOUNT_ID=ACCOUNT, AWS_REGION=REGION,
                        ECR_REPOSITORY=PROJECT + "/app", KMS_KEY_ARN="test-key", ID=local_id, DIGEST=DIGEST, TAG=TAG)
        self.stub("sleep", ":")
        self.stub("curl", """case "$*" in
          */readyz|*/healthz) echo '{"status":"ok"}';;
          */metrics) printf 'sample_http_requests_total{code="200"} 3\nsample_build_info{version="%s"} 1\n' "$GITHUB_SHA";;
          *) echo '{"service":"sample","version":"'"$GITHUB_SHA"'"}';;
        esac""")
        self.stub("docker", r"""
        case "$1 $2" in
          "run -d") echo cid;;
          "container inspect")
            if [[ "$*" == *ExitCode* ]]; then
              if [[ ${FAULT:-} == sigterm ]]; then echo 137; else echo 0; fi
              exit 0
            fi
            if [[ ${3:-} == --format ]]; then
              if [[ ${FAULT:-} == health ]]; then echo unhealthy; else echo healthy; fi
              exit 0
            fi
            jq -n --arg id "$ID" --arg fault "${FAULT:-}" '[{
              Image:$id,State:{Running:true},Config:{User:"10001:10001"},Mounts:[],
              HostConfig:{ReadonlyRootfs:($fault!="writable"),Privileged:false,CapDrop:["ALL"],
                          SecurityOpt:["no-new-privileges"]}}]';;
          "exec cid")
            [[ ${FAULT:-} != process ]]
            if [[ "$*" == *python_version* ]]; then
              if [[ ${FAULT:-} == python ]]; then echo 3.12.1; else echo 3.13.18; fi
            fi;;
          "create --network") echo stage;;
          "export stage") cat stage.tar;;
          "export cid") if [[ ${FAULT:-} == contents ]]; then cat stage.tar; else cat image-contents.tar; fi;;
          "port cid") echo 127.0.0.1:30001;;
          "save "*) cp fixture.tar "$4";;
          "cp -q") [[ $3 == cid:/lib/ld-musl-x86_64.so.1 ]]; echo library >"$4/ld-musl-x86_64.so.1";;
          "run --rm")
            if [[ "$*" == *check_regcomp.py* ]]; then
              [[ "$*" == *"--network none"*"/ld-musl-x86_64.so.1:/lib/ld-musl-x86_64.so.1:ro"*python@* ]]
              [[ ${FAULT:-} != library ]]
              exit
            fi
            [[ "$*" == *"image.tar:/image.tar:ro"* && "$*" == *"image --input /image.tar"* ]]
            if [[ "$*" == *cyclonedx* ]]; then
              cat sbom.json
            else
              cat scan.json
              [[ ${FAULT:-} != scanner ]] || exit 1
              if [[ ${FAULT:-} == changed ]]; then
                for arg in "$@"; do
                  if [[ $arg == *:/image.tar:ro ]]; then echo changed >>"${arg%:/image.tar:ro}"; fi
                done
              fi
            fi;;
          "image inspect")
            if [[ $3 == python@* ]]; then
              echo '[{"Os":"linux","Architecture":"amd64","RootFS":{"Layers":["base"]}}]'
            elif [[ $3 == *-runtime ]]; then
              if [[ ${FAULT:-} == base ]]; then echo '[{"RootFS":{"Layers":["other","reduced"]}}]'
              else echo '[{"RootFS":{"Layers":["base","reduced"]}}]'; fi
            else
              jq -n --arg id "$ID" --arg sha "$GITHUB_SHA" --arg tag "$TAG" --arg fault "${FAULT:-}" '[{
                Id:$id,Os:"linux",Architecture:"amd64",
                RootFS:{Layers:[(if $fault=="inherited" then "base" else "copied" end),"app"]},
                Config:{User:(if $fault=="root" then "0" else "10001:10001" end),
                  Labels:{"org.opencontainers.image.revision":$sha,"org.opencontainers.image.version":$tag}}}]'
            fi;;
          "push "*) echo "$TAG: digest: $DIGEST size: 100";;
          "login "*) cat >/dev/null;;
          "build "*|"tag "*|"load "*|"rm "*|"stop "*|"image rm"|"logout "*) :;;
          *) exit 97;;
        esac""")
        self.stub("aws", """case "$1 $2" in
          "sts get-caller-identity") echo "$AWS_ACCOUNT_ID";;
          "ecr get-login-password") echo fake;;
          "ecr describe-images") echo "${REGISTRY_DIGEST:-$DIGEST}";;
          *) exit 97;;
        esac""")
        self.stub("cosign", COSIGN)

    def build(self):
        self.script("build-scan")
        self.env["BUILD_MANIFEST_SHA256"] = self.output.read_text().strip().split("=")[1]

    def sha256(self, name):
        return hashlib.sha256((self.reports / name).read_bytes()).hexdigest()

    def rehash(self, changed, content):
        (self.reports / changed).write_text(json.dumps(content))
        data = "".join(f"{self.sha256(name)}  {name}\n" for name in EVIDENCE)
        (self.reports / "SHA256SUMS").write_text(data)
        self.env["BUILD_MANIFEST_SHA256"] = hashlib.sha256(data.encode()).hexdigest()

    def test_archive_only_and_verified_publish_sequence(self):
        self.build()
        self.script("publish-sign")
        log = self.log.read_text()
        self.assertNotIn("docker.sock", log)
        self.assertIn("--build-arg BASE_IMAGE=python@" + DIGEST, log)
        self.assertIn("--platform linux/amd64 --load --network=none", log)
        self.assertIn("--read-only --cap-drop ALL --security-opt no-new-privileges", log)
        self.assertIn("--publish 127.0.0.1::8080 " + self.config_id, log)
        self.assertIn("docker exec cid python -I", log)
        self.assertLess(log.index("--target runtime"), log.index("--no-cache-filter release"))
        self.assertLess(log.index("--no-cache-filter release"), log.index("docker run -d"))
        self.assertLess(log.index("docker stop -t 20 cid"), log.index("docker save"))
        self.assertIn(f"docker image rm devsecops-local:{TAG}-runtime", log)
        self.assertIn("/proc/1/status", log)
        for removed in ('"pip"', '"ensurepip"', '"_sqlite3"', '"_ssl"', '"pyexpat"', "/bin/sh", "/sbin/apk"):
            self.assertIn(removed, log)
        for path in ("/readyz", "/healthz", "/metrics"):
            self.assertIn("http://127.0.0.1:30001" + path, log)
        self.assertIn("--scanners vuln --severity HIGH,CRITICAL --exit-code 1", log)
        self.assertNotIn("--ignore-unfixed", log)
        self.assertEqual(log.count("image.tar:/image.tar:ro"), 2)
        self.assertEqual(log.count("--input /image.tar"), 2)
        self.assertEqual(log.count("docker save"), 1)
        self.assertLess(log.index("docker save"), log.index("--input"))
        self.assertLess(log.index("docker push"), log.index("cosign sign"))
        self.assertEqual(log.count("cosign verify-attestation"), 2)
        release = json.loads((self.reports / "release.json").read_text())
        self.assertEqual(release, {"digest": DIGEST, "tag": TAG, "commit": SHA, "runId": "42", "runAttempt": "2"})

    def test_public_evidence_omits_the_account(self):
        self.build()
        self.script("publish-sign")
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        uploaded = re.findall(r"^ +reports/(\S+)$", workflow[workflow.index("name: release-evidence"):], re.M)
        self.assertIn("release.json", uploaded)
        for name in uploaded:
            with self.subTest(name=name):
                self.assertNotIn(ACCOUNT, (self.reports / name).read_text())
        self.assertIn(f"digest={DIGEST}\n", self.output.read_text())
        self.assertNotIn(ACCOUNT, self.output.read_text())

    def test_evidence_always_stays_beside_the_image(self):
        self.stub("cosign", '[[ $1 == public-key || -z "${COSIGN_REPOSITORY:-}" ]] || exit 96\n' + COSIGN)
        self.build()
        self.script("publish-sign", COSIGN_REPOSITORY="registry.invalid/other")
        self.verify_release(ok=True, COSIGN_REPOSITORY="registry.invalid/other")

    def test_release_attestation_binds_each_report(self):
        self.build()
        self.assertEqual([line.split()[1] for line in (self.reports / "SHA256SUMS").read_text().splitlines()],
                         list(EVIDENCE))
        self.script("publish-sign")
        predicate = json.loads((self.reports / "release-predicate.json").read_text())
        for field, name in (("scanSha256", "image-scan.json"), ("sbomSha256", "sbom.cdx.json"),
                            ("advisorySha256", "advisories.json"), ("buildSha256", "build.json"),
                            ("archiveSha256", "image.tar"), ("manifestSha256", "SHA256SUMS")):
            self.assertEqual(predicate[field], self.sha256(name))
        self.assertEqual((predicate["commit"], predicate["digest"], predicate["runId"], predicate["runAttempt"]),
                         (SHA, DIGEST, "42", "2"))
        for claim in ("qualityGate", "imageScan", "advisoryCheck"):
            self.assertEqual(predicate[claim], "PASS")
        self.assertIn("--type https://example.org/devsecops/release/v1 --predicate reports/release-predicate.json "
                      + IMAGE, self.log.read_text())

    def publish(self):
        self.build()
        self.script("publish-sign")

    def verify_release(self, ok=False, image=IMAGE, **env):
        return self.script("verify-release", "trusted.pub", image, "reports", ok=ok, **env)

    def statement(self, name, **changes):
        path = self.root / "evidence" / name
        statement = json.loads(base64.b64decode(json.loads(path.read_text())["payload"]))
        payload = base64.b64encode(json.dumps({**statement, **changes}).encode()).decode()
        return statement, json.dumps({"payload": payload}) + "\n"

    def test_signing_uses_the_kms_key_without_public_services(self):
        self.publish()
        calls = [call for call in self.log.read_text().splitlines() if call.startswith("cosign ")]
        self.assertEqual([call.split()[1] for call in calls],
                         ["public-key", "sign", "attest", "attest", "verify", "verify-attestation", "verify-attestation"])
        for call in calls[1:4]:
            self.assertIn(f"--signing-config {self.root}/platform/signing-config.json --key awskms:///test-key ", call)
        for call in calls[4:]:
            self.assertIn("--key reports/cosign.pub --rekor-threshold=0 ", call)
        config = json.loads((ROOT / "platform/signing-config.json").read_text())
        self.assertEqual(config.pop("mediaType"), "application/vnd.dev.sigstore.signingconfig.v0.2+json")
        self.assertFalse(any(config.values()))

    def test_only_immutable_digests_are_signed_or_verified(self):
        self.publish()
        self.log.write_text("")
        for image in (IMAGE.replace("@" + DIGEST, ":latest"), IMAGE[:-1], IMAGE + "0"):
            with self.subTest(image=image):
                self.assertIn("immutable digest", self.script("sign-release", "key", image, "reports", ok=False).stderr)
                self.assertIn("immutable image digest", self.verify_release(image=image).stderr)
        self.assertNotIn("cosign sign", self.log.read_text())

    def test_each_changed_report_fails_independent_verification(self):
        self.publish()
        self.verify_release(ok=True)
        for name, field in (("image-scan.json", "scanSha256"), ("advisories.json", "advisorySha256"),
                            ("build.json", "buildSha256"), ("sbom.cdx.json", "sbomSha256")):
            with self.subTest(name=name):
                report = self.reports / name
                original = report.read_bytes()
                report.write_bytes(original + b" ")
                error = self.verify_release().stderr
                self.assertIn(field, error)
                self.assertIn("manifestSha256", error)
                report.write_bytes(original)
        (self.reports / "sbom.cdx.json").write_text("{}")
        self.assertIn("signed SBOM differs", self.verify_release().stderr)

    def test_unexpected_statements_fail_independent_verification(self):
        self.publish()
        path = self.root / "evidence/release"
        original = path.read_text()
        predicate = self.statement("release")[0]["predicate"]
        for reason, content in (
            ("Expected one statement", ""),
            ("Expected one statement", original * 2),
            ("Unexpected predicate type", self.statement("release", predicateType="https://cyclonedx.org/bom")[1]),
            ("Unexpected subject", self.statement("release", subject=[{"digest": {"sha256": "c" * 64}}])[1]),
            ("reports: qualityGate", self.statement("release", predicate={**predicate, "qualityGate": "FAIL"})[1]),
            ("reports: digest", self.statement("release", predicate={**predicate, "digest": "sha256:" + "c" * 64})[1]),
            ("reports: unknown", self.statement("release", predicate={**predicate, "unknown": "PASS"})[1]),
        ):
            with self.subTest(reason=reason):
                path.write_text(content)
                self.assertIn(reason, self.verify_release().stderr)
        path.write_text(original)
        signature = self.root / "evidence/signature"
        # Cosign v2 signatures use this type and an image tag instead of a Sigstore bundle.
        signature.write_text(signature.read_text().replace(
            "https://sigstore.dev/cosign/sign/v1", "cosign container image signature"))
        self.assertIn("Unexpected image signature", self.verify_release().stderr)

    def test_failed_verification_prevents_the_release_record(self):
        self.build()
        self.stub("cosign", COSIGN.replace("verify) cat evidence/signature", "verify) exit 1"))
        self.script("publish-sign", ok=False)
        self.assertFalse((self.reports / "release.json").exists())
        self.assertNotIn("\ndigest=", self.output.read_text())

    def test_advisory_failure_or_unrelated_report_stops_the_release(self):
        self.script("build-scan", str(self.root / "failed"), ok=False, FAULT="advisory")
        self.assertFalse((self.root / "failed/SHA256SUMS").exists())
        self.assertFalse(self.output.exists())
        self.build()
        good = json.loads((self.reports / "advisories.json").read_text())
        finding = {"advisory": "CVE-2026-0001", "severity": "HIGH"}
        fixed, = good["reviewedFixes"]
        for change, reason in (
            ({"result": "FAIL"}, "Advisory gate failed"),
            ({"advisories": [finding]}, "Advisory gate failed"),
            ({"advisories": [{**finding, "severity": "UNRATED"}]}, "Advisory gate failed"),
            ({"localImageId": DIGEST}, "does not describe the scanned image"),
            ({"pythonVersion": "3.13.17"}, "does not describe the scanned image"),
            ({"packages": {"musl": "1.2.6-r8"}}, "does not describe the scanned image"),
            ({"packages": {}, "dataOnlyPackages": {"musl": "1.2.6-r7"}}, "does not describe the scanned image"),
            *(({"reviewedFixes": fixes}, "Unexpected reviewed fix") for fixes in (
                [], [fixed, fixed], [fixed, {**fixed, **finding}], [{**fixed, **finding}],
                [{**fixed, "version": "1.2.6-r8"}], [{**fixed, "references": []}])),
        ):
            with self.subTest(change=change):
                self.rehash("advisories.json", {**good, **change})
                self.assertIn(reason, self.script("publish-sign", ok=False).stderr)
        self.assertNotIn("docker load", self.log.read_text())

    def test_reviewed_fix_requires_the_recorded_package_in_the_image(self):
        self.build()
        records = self.root / "platform/reviewed-fixes.json"
        report = json.loads((self.reports / "advisories.json").read_text())
        records.write_text(json.dumps({"CVE-2026-0002": {**FIX, "version": "1.2.6-r8"}}))
        report["reviewedFixes"][0]["version"] = "1.2.6-r8"
        self.rehash("advisories.json", report)
        self.assertIn("Unexpected reviewed fix", self.script("publish-sign", ok=False).stderr)

    def test_container_identity_and_security_fail_before_export(self):
        for fault in ("base", "inherited", "root", "writable", "contents", "process", "python", "health", "sigterm",
                      "library"):
            with self.subTest(fault=fault):
                self.script("build-scan", ok=False, FAULT=fault)
        self.assertNotIn("docker save", self.log.read_text())
        self.assertFalse(self.output.exists())

    def test_image_contents_must_match_the_build_stage_and_source(self):
        name, mode, data = self.stage[1]
        compare = ("python3", "-I", "scripts/compare_filesystems.py", "stage.tar", "image-contents.tar", "app")
        self.execute(*compare)
        for reason, stage, application in (
            ("altered file", [self.stage[0], (name, mode, b"altered")], self.application),
            ("altered mode", [self.stage[0], (name, 0o4755, data)], self.application),
            ("missing file", self.stage[:1], self.application),
            ("additional file", [*self.stage, ("usr/extra", 0o755, b"")], self.application),
            ("altered application", self.stage, [*self.application[:-1], (*self.application[-1][:2], b"altered")]),
        ):
            with self.subTest(reason=reason):
                file_system(self.root / "image-contents.tar", *stage, *application)
                self.assertIn("differ from the build stage", self.execute(*compare, ok=False).stderr)

    def test_scanner_failure_and_archive_change_prevent_sbom(self):
        for fault in ("scanner", "changed"):
            with self.subTest(fault=fault):
                result = self.script("build-scan", str(self.root / fault), ok=False, FAULT=fault)
                if fault == "changed":
                    self.assertIn("Archive changed during scanning", result.stderr)
        self.assertNotIn("--format cyclonedx", self.log.read_text())
        self.assertFalse(self.output.exists())

    def test_build_rejects_findings_even_after_scanner_success(self):
        scan_file = self.root / "scan.json"
        scan = json.loads(scan_file.read_text())
        for severity in ("HIGH", "CRITICAL"):
            with self.subTest(severity=severity):
                scan["Results"][0]["Vulnerabilities"] = [{"Severity": severity}]
                scan_file.write_text(json.dumps(scan))
                result = self.script("build-scan", str(self.root / severity), ok=False)
                self.assertIn("Vulnerability gate failed", result.stderr)
        self.assertFalse(self.output.exists())

    def test_unsupported_release_or_embedded_inventory_is_rejected(self):
        self.build()
        good = json.loads((self.reports / "image-scan.json").read_text())
        os_packages = good["Results"][0]
        python_packages = {**os_packages, "Class": "lang-pkgs", "Type": "python-pkg"}
        for metadata, results, reason in (
            ({"OS": {"Family": "alpine", "Name": "3.17.0", "EOSL": True}}, [os_packages], "no longer supported"),
            ({}, [os_packages, python_packages], "Unexpected application packages"),
            ({}, [{**os_packages, "Packages": []}], "Missing operating system package inventory"),
        ):
            with self.subTest(reason=reason):
                scan = {**good, "Metadata": {**good["Metadata"], **metadata}, "Results": results}
                self.rehash("image-scan.json", scan)
                self.assertIn(reason, self.script("verify-build", ok=False).stderr)

    def test_docker_manifest_and_index_link_to_the_scanned_config(self):
        for store in ("manifest", "index"):
            with self.subTest(store=store):
                local_id, config_id, _ = image_fixture(self.root / "fixture.tar", store)
                self.assertNotEqual(local_id, config_id)
                self.script("build-scan", str(self.root / store), ID=local_id)
        self.script("build-scan", str(self.root / "wrong-id"), ID=DIGEST, ok=False)

    def test_tampered_copies_are_rejected_without_changing_originals(self):
        self.build()
        result = self.script("test-build-integrity")
        self.assertEqual(result.stdout.count("Rejected an altered"), 6)
        self.script("verify-build")
        self.assertNotIn("docker load", self.log.read_text())
        self.assertNotIn("aws ", self.log.read_text())

    def test_changed_layer_fails_even_with_recomputed_transfer_checksums(self):
        self.build()
        archive = self.reports / "image.tar"
        original = archive.read_bytes()
        altered = original.replace(b"fixture layer", b"altered layer")
        self.assertNotEqual(original, altered)
        archive.write_bytes(altered)
        build = json.loads((self.reports / "build.json").read_text())
        self.rehash("build.json", {**build, "archiveSha256": hashlib.sha256(altered).hexdigest()})
        result = self.script("verify-build", ok=False)
        self.assertIn("layer digest mismatch", result.stderr)

    def test_rehashed_sbom_must_identify_the_image_and_scanned_packages(self):
        self.build()
        good = json.loads((self.reports / "sbom.cdx.json").read_text())
        for field, value in (("bomFormat", "unknown"), ("specVersion", "invalid"), ("components", []),
                             ("components", [{**good["components"][0], "purl": "pkg:deb/other@1"}])):
            with self.subTest(field=field, value=value):
                self.rehash("sbom.cdx.json", {**good, field: value})
                self.script("verify-build", ok=False)
        good["metadata"]["component"]["properties"][0]["value"] = DIGEST
        self.rehash("sbom.cdx.json", good)
        self.script("verify-build", ok=False)

    def test_duplicate_or_untrusted_evidence_is_rejected(self):
        self.build()
        metadata = self.reports / "build.json"
        link_target = metadata.rename(self.root / "metadata")
        metadata.symlink_to(link_target)
        self.script("verify-build", ok=False)
        metadata.unlink()
        link_target.rename(metadata)
        manifest = self.reports / "SHA256SUMS"
        manifest.write_text(manifest.read_text() + manifest.read_text().splitlines()[0] + "\n")
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        self.script("verify-build", ok=False, BUILD_MANIFEST_SHA256=digest)

    def test_timeout_aborts_before_scanning_and_cleans_up(self):
        self.stub("curl", "exit 22")
        result = self.script("build-scan", ok=False)
        self.assertIn("Readiness failed after 30", result.stderr)
        self.assertIn("docker rm -f cid", self.log.read_text())
        self.assertNotIn("docker save", self.log.read_text())

    def test_wrong_ready_body_and_transient_error(self):
        self.stub("curl", """echo '{"status":"starting"}'""")
        self.execute("bash", "-c", "source scripts/common.sh; wait_ready url 2", ok=False)
        self.stub("curl", """if [[ ! -f attempt ]]; then touch attempt; exit 7; fi
          echo '{"status":"ok"}'""")
        self.execute("bash", "-c", "source scripts/common.sh; wait_ready url 2")
        self.assertEqual(self.log.read_text().count("--max-time 2"), 4)

    def test_missing_or_tampered_checksums_and_archive(self):
        self.build()
        self.script("publish-sign", ok=False, BUILD_MANIFEST_SHA256="")
        (self.reports / "image.tar").write_text("different")
        self.script("publish-sign", ok=False)
        (self.reports / "SHA256SUMS").write_text("incomplete")
        self.script("publish-sign", ok=False)
        self.assertNotIn("docker load", self.log.read_text())

    def test_cross_run_and_inconsistent_metadata_rejected(self):
        self.build()
        for key, value in (("GITHUB_RUN_ATTEMPT", "3"), ("GITHUB_RUN_ID", "99"), ("GITHUB_SHA", "f"*40)):
            self.script("publish-sign", ok=False, **{key: value})
        data = json.loads((self.reports / "build.json").read_text())
        for key, value in (("tag", TAG.replace(SHA, "f"*40)), ("localImage", "other"), ("localImageId", "invalid"),
                           ("runId", "43"), ("runAttempt", "3"), ("baseImage", "python:latest"),
                           ("trivyImage", "other"), ("pythonVersion", "3.12.1"), ("archiveSha256", "a" * 64)):
            self.rehash("build.json", {**data, key: value})
            self.script("publish-sign", ok=False)
        self.assertNotIn("docker load", self.log.read_text())

    def test_scan_mismatch_and_findings_rejected(self):
        self.build()
        for scan in [{}, {"Metadata": {"ImageID": DIGEST}, "Results": [{}]},
                     {"Metadata": {"ImageID": self.config_id}, "Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}]:
            self.rehash("image-scan.json", scan)
            self.script("publish-sign", ok=False)
        self.assertNotIn("docker load", self.log.read_text())

    def test_inspected_image_and_registry_mismatch_stop_signing(self):
        self.build()
        self.script("publish-sign", ok=False, ID=DIGEST)
        self.script("publish-sign", ok=False, TAG="other")
        self.assertNotIn("docker push", self.log.read_text())
        self.script("publish-sign", ok=False, REGISTRY_DIGEST=self.config_id)
        self.assertNotIn("cosign sign", self.log.read_text())

    def test_app_digest_is_exact(self):
        for value in [IMAGE, IMAGE.replace("sha256:", "sha256:extra:"), IMAGE + "0", IMAGE + ":latest"]:
            self.execute("bash", "-c", 'source scripts/common.sh; is_app_digest "$1" "$2"',
                         "_", IMAGE.split("@")[0], value, ok=value == IMAGE)
