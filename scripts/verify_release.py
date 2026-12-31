"""Compare statements already verified by Cosign with the image digest and the local reports."""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

SIGNATURE_TYPE = "https://sigstore.dev/cosign/sign/v1"
SBOM_TYPE = "https://cyclonedx.org/bom"
REPORTS = {"scanSha256": "image-scan.json", "sbomSha256": "sbom.cdx.json", "buildSha256": "build.json",
           "advisorySha256": "advisories.json"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def predicate(path, predicate_type, digest):
    envelopes = path.read_text().splitlines()
    require(len(envelopes) == 1, f"Expected one statement in {path.name}")
    statement = json.loads(base64.b64decode(json.loads(envelopes[0])["payload"], validate=True))
    require(statement["predicateType"] == predicate_type, f"Unexpected predicate type in {path.name}")
    require(["sha256:" + subject["digest"]["sha256"] for subject in statement["subject"]] == [digest],
            f"Unexpected subject in {path.name}")
    return statement["predicate"]


def verify(image, reports, release_type):
    digest = image.partition("@")[2]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "Expected an immutable image digest")
    signature, = json.loads((reports / "signature-verification.json").read_text())
    require(signature["critical"]["type"] == SIGNATURE_TYPE
            and signature["critical"]["image"]["docker-manifest-digest"] == digest, "Unexpected image signature")
    sbom = predicate(reports / "sbom-verification.json", SBOM_TYPE, digest)
    require(sbom == json.loads((reports / "sbom.cdx.json").read_text()), "The signed SBOM differs from the report")

    build = json.loads((reports / "build.json").read_text())
    hashes = {field: hashlib.sha256((reports / name).read_bytes()).hexdigest() for field, name in REPORTS.items()}
    # Rebuild the checksum manifest because the release evidence omits the image archive.
    entries = [(build["archiveSha256"], "image.tar"), *((hashes[field], name) for field, name in REPORTS.items())]
    manifest = "".join(f"{value}  {name}\n" for value, name in entries)
    expected = {
        "commit": build["commit"], "runId": build["runId"], "runAttempt": build["runAttempt"], "digest": digest,
        "qualityGate": "PASS", "imageScan": "PASS", "advisoryCheck": "PASS", **hashes,
        "archiveSha256": build["archiveSha256"], "manifestSha256": hashlib.sha256(manifest.encode()).hexdigest(),
    }
    release = predicate(reports / "release-verification.json", release_type, digest)
    differences = sorted(key for key in expected.keys() | release.keys() if expected.get(key) != release.get(key))
    require(not differences, "The release statement differs from the reports: " + ", ".join(differences))
    print(f"Verified {image} for commit {build['commit']}, run {build['runId']}, attempt {build['runAttempt']}")


if __name__ == "__main__":
    try:
        verify(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
        raise SystemExit(f"Invalid release evidence: {error}") from error
