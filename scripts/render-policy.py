#!/usr/bin/env python3
"""Render the admission policies for one application repository and signing key."""
import json
import pathlib
import re
import sys

NAMESPACE = {"matchLabels": {"kubernetes.io/metadata.name": "devsecops"}}
PODS = {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
        "resources": ["pods", "pods/ephemeralcontainers"]}
IMAGES_POLICY = "devsecops-approved-images"
EVIDENCE_POLICY = "devsecops-release-evidence"
GUARD = "devsecops-require-kyverno"
ATTESTATIONS = {"signature": "https://sigstore.dev/cosign/sign/v1", "sbom": "https://cyclonedx.org/bom",
                "release": "https://example.org/devsecops/release/v1"}


def kyverno_policy(kind, name, **spec):
    return {"apiVersion": "policies.kyverno.io/v1", "kind": kind, "metadata": {"name": name}, "spec": {
        "validationActions": ["Deny"], "failurePolicy": "Fail", "evaluation": {"background": {"enabled": False}},
        "matchConstraints": {"namespaceSelector": NAMESPACE, "resourceRules": [PODS]}, **spec}}


def approved_images(app):
    containers = " + ".join(["object.spec.containers", *(
        f"object.spec.?{field}.orValue([])" for field in ("initContainers", "ephemeralContainers"))])
    pattern = "^" + app.replace(".", "[.]") + "@sha256:[0-9a-f]{64}$"
    return kyverno_policy("ValidatingPolicy", IMAGES_POLICY, validations=[
        {"expression": f"({containers}).all(container, container.image.matches('{pattern}'))",
         "message": "Every workload image must be a digest from the approved immutable repository."},
        {"expression": "object.spec.?volumes.orValue([]).all(volume, !has(volume.image))",
         "message": "Image volumes are not permitted because their content is not verified."}])


def release_evidence(app, key):
    def signed(name):
        return f"verifyAttestationSignatures(image, attestations.{name}, [attestors.release]) > 0"

    def predicate(name):
        return f"extractPayload(image, attestations.{name}).predicate"

    checks = [
        # Any trusted attestation satisfies the signature function, so also require the signature's own predicate.
        ("verifyImageSignatures(image, [attestors.release]) > 0 && " + signed("signature"),
         "The image requires a signature from the trusted release key."),
        (signed("sbom") + f" && {predicate('sbom')}.bomFormat == 'CycloneDX'",
         "The image requires a signed CycloneDX SBOM."),
        (predicate("sbom") + ".metadata.component.properties.exists(property, property.name == "
         "'aquasecurity:trivy:ImageID' && property.value == getImageData(image).manifest.config.digest)",
         "The signed SBOM must describe this image."),
        (signed("release"), "The image requires one signed release attestation."),
        (predicate("release") + ".digest == image.split('@')[1]",
         "The signed release attestation must name this image digest."),
        ("['qualityGate', 'imageScan', 'advisoryCheck'].all(claim, "
         + predicate("release") + "[?claim].orValue('') == 'PASS')",
         "The signed release attestation must report PASS for every gate."),
    ]
    return kyverno_policy(
        "ImageValidatingPolicy", EVIDENCE_POLICY,
        webhookConfiguration={"timeoutSeconds": 30},
        matchImageReferences=[{"glob": app + "@sha256:*"}],
        credentials={"providers": ["amazon"]},
        validationConfigurations={"mutateDigest": False, "verifyDigest": True, "required": True},
        attestors=[{"name": "release", "cosign": {
            "key": {"data": key, "hashAlgorithm": "sha256"},
            "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True}}}],
        attestations=[{"name": name, "intoto": {"type": value}} for name, value in ATTESTATIONS.items()],
        variables=[{"name": "images",
                    "expression": "images.containers + images.initContainers + images.ephemeralContainers"}],
        validations=[{"expression": f"variables.images.all(image, {expression})", "message": message}
                     for expression, message in checks])


def webhook_guard():
    """Deny pods when Kyverno has removed its webhooks, as it does when scaled to zero or uninstalled."""
    api = "admissionregistration.k8s.io/v1"
    return [
        {"apiVersion": api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": GUARD}, "spec": {
            "failurePolicy": "Fail", "paramKind": {"apiVersion": api, "kind": "ValidatingWebhookConfiguration"},
            "matchConstraints": {"resourceRules": [PODS]},
            "validations": [{
                "expression": f"['{IMAGES_POLICY}', '{EVIDENCE_POLICY}'].all(policy, params.webhooks.exists(webhook, "
                              "webhook.failurePolicy == 'Fail' "
                              "&& policy in webhook.clientConfig.service.path.split('/') "
                              "&& webhook.rules.exists(rule, 'pods' in rule.resources && 'CREATE' in rule.operations)))",
                "message": "Kyverno does not currently enforce the release policies."}]}},
        {"apiVersion": api, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": GUARD}, "spec": {
            "policyName": GUARD, "validationActions": ["Deny"], "matchResources": {"namespaceSelector": NAMESPACE},
            "paramRef": {"name": "kyverno-resource-validating-webhook-cfg", "parameterNotFoundAction": "Deny"}}},
    ]


def main():
    app, path = sys.argv[1:]
    if not re.fullmatch(r"[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com/[a-z0-9/-]+", app):
        raise SystemExit("Invalid ECR repository")
    key = pathlib.Path(path).read_text()
    if not key.startswith("-----BEGIN PUBLIC KEY-----") or "-----END PUBLIC KEY-----" not in key:
        raise SystemExit("Expected a PEM-encoded public key")
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        approved_images(app), release_evidence(app, key), *webhook_guard()]}, indent=2))


if __name__ == "__main__":
    main()
