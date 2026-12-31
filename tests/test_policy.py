"""Check the rendered admission policies. The local admission test evaluates them in a cluster."""
import json
import re
import unittest

from helpers import IMAGE, REPO, ScriptTest

KEY = "-----BEGIN PUBLIC KEY-----\nTEST-ONLY\n-----END PUBLIC KEY-----\n"
NAMESPACE = {"matchLabels": {"kubernetes.io/metadata.name": "devsecops"}}


class PolicyTests(ScriptTest):
    def setUp(self):
        super().setUp()
        (self.root / "cosign.pub").write_text(KEY)

    def render(self, app=REPO, ok=True):
        return self.execute("python3", "scripts/render-policy.py", app, "cosign.pub", ok=ok)

    def policies(self):
        return json.loads(self.render().stdout)["items"]

    def test_policies_deny_and_fail_closed_for_pods_and_ephemeral_containers(self):
        images, evidence, guard, binding = self.policies()
        self.assertEqual([item["kind"] for item in (images, evidence)], ["ValidatingPolicy", "ImageValidatingPolicy"])
        for policy in (images, evidence):
            self.assertEqual(policy["apiVersion"], "policies.kyverno.io/v1")
            self.assertEqual(policy["spec"]["validationActions"], ["Deny"])
            self.assertEqual(policy["spec"]["matchConstraints"]["namespaceSelector"], NAMESPACE)
        for policy in (images, evidence, guard):
            self.assertEqual(policy["spec"]["failurePolicy"], "Fail")
            rule, = policy["spec"]["matchConstraints"]["resourceRules"]
            self.assertEqual(rule["operations"], ["CREATE", "UPDATE"])
            self.assertEqual(rule["resources"], ["pods", "pods/ephemeralcontainers"])
        self.assertEqual(binding["spec"]["matchResources"]["namespaceSelector"], NAMESPACE)

    def test_every_container_requires_a_digest_from_the_application_repository(self):
        references, volumes = (rule["expression"] for rule in self.policies()[0]["spec"]["validations"])
        for field in ("containers", "initContainers", "ephemeralContainers"):
            self.assertIn(field, references)
        self.assertIn("!has(volume.image)", volumes)
        pattern = re.search(r"matches\('(.+)'\)", references)[1]
        self.assertRegex(IMAGE, pattern)
        for image in (REPO + ":latest", IMAGE.replace("@", ":latest@"), IMAGE + "0", IMAGE[:-1], IMAGE.upper(),
                      "registry.invalid/" + IMAGE, IMAGE.replace("/app@", "/other@"), IMAGE.replace(".dkr.", "xdkr.")):
            with self.subTest(image=image):
                self.assertNotRegex(image, pattern)

    def test_release_evidence_requires_the_trusted_key_and_each_claim(self):
        spec = self.policies()[1]["spec"]
        attestor, = spec["attestors"]
        self.assertEqual(attestor["cosign"]["key"], {"data": KEY, "hashAlgorithm": "sha256"})
        # Kyverno reads the evidence from the repository of the image unless the policy names another source.
        self.assertNotIn("source", attestor["cosign"])
        self.assertEqual(spec["validationConfigurations"],
                         {"mutateDigest": False, "verifyDigest": True, "required": True})
        self.assertEqual(spec["matchImageReferences"], [{"glob": REPO + "@sha256:*"}])
        self.assertEqual({item["intoto"]["type"] for item in spec["attestations"]}, {
            "https://sigstore.dev/cosign/sign/v1", "https://cyclonedx.org/bom",
            "https://example.org/devsecops/release/v1"})
        rules = [rule["expression"] for rule in spec["validations"]]
        self.assertTrue(all(rule.startswith("variables.images.all(image, ") for rule in rules))
        for name in ("signature", "sbom", "release"):
            self.assertTrue(any(f"verifyAttestationSignatures(image, attestations.{name}, " in rule for rule in rules))
        self.assertTrue(any(all(f"'{claim}'" in rule for claim in ("qualityGate", "imageScan", "advisoryCheck"))
                            and "== 'PASS'" in rule for rule in rules))
        self.assertTrue(any(".digest == image.split('@')[1]" in rule for rule in rules))
        self.assertTrue(any("aquasecurity:trivy:ImageID" in rule for rule in rules))

    def test_guard_denies_pods_when_kyverno_webhooks_are_missing(self):
        images, evidence, guard, binding = self.policies()
        self.assertEqual(guard["apiVersion"], "admissionregistration.k8s.io/v1")
        rule, = guard["spec"]["validations"]
        for policy in (images, evidence):
            self.assertIn(f"'{policy['metadata']['name']}'", rule["expression"])
        self.assertIn("webhook.failurePolicy == 'Fail'", rule["expression"])
        self.assertEqual(binding["spec"]["policyName"], guard["metadata"]["name"])
        self.assertEqual(binding["spec"]["validationActions"], ["Deny"])
        self.assertEqual(binding["spec"]["paramRef"], {"name": "kyverno-resource-validating-webhook-cfg",
                                                       "parameterNotFoundAction": "Deny"})

    def test_untrusted_inputs_are_rejected(self):
        for app in ("untrusted.example/app", REPO + "'"):
            self.assertIn("Invalid ECR repository", self.render(app=app, ok=False).stderr)
        (self.root / "cosign.pub").write_text("-----BEGIN PRIVATE KEY-----")
        self.assertIn("Expected a PEM-encoded public key", self.render(ok=False).stderr)


if __name__ == "__main__":
    unittest.main()
