"""Verify Docker archive identity and Trivy evidence without loading the image."""
import hashlib
import json
import os
import re
import sys
import tarfile
from pathlib import Path

DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_keys(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "Duplicate JSON key")
    return fields


def decode(data):
    return json.loads(data, object_pairs_hook=unique_keys)


def blob_path(digest):
    require(DIGEST.fullmatch(digest), "Invalid image digest")
    return "blobs/" + digest.replace(":", "/")


def archive_identity(path, image, local_id, tag):
    with tarfile.open(path, "r:") as archive:
        members = {item.name: item for item in archive}
        require(len(members) == len(archive.getmembers()), "Duplicate archive entry")

        def read(name):
            item = members[name]
            require(item.isfile() and 0 < item.size <= 8 * 1024 * 1024, "Invalid archive metadata")
            with archive.extractfile(item) as stream:
                return stream.read()

        def descriptor(digest):
            data = read(blob_path(digest))
            require("sha256:" + hashlib.sha256(data).hexdigest() == digest, "OCI digest mismatch")
            return decode(data)

        manifest, = decode(read("manifest.json"))
        tags = manifest["RepoTags"]
        require(tags in ([image], ["docker.io/library/" + image]), "Unexpected archive tag")
        config_bytes = read(manifest["Config"])
        config_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        config = decode(config_bytes)
        require(config["os"] == "linux" and config["architecture"] == "amd64", "Unexpected platform")
        settings = config["config"]
        labels = settings["Labels"]
        commit = os.environ["GITHUB_SHA"]
        require(labels["org.opencontainers.image.revision"] == commit
                and labels["org.opencontainers.image.version"] == tag
                and settings["User"] == "10001:10001"
                and [v for v in settings["Env"] if v.startswith("APP_VERSION=")] == ["APP_VERSION=" + commit],
                "Unexpected archive labels, user or application version")
        layers = manifest["Layers"]
        diff_ids = config["rootfs"]["diff_ids"]
        require(layers and len(layers) == len(diff_ids)
                and all(members[name].isfile() and members[name].size > 0 for name in layers)
                and all(DIGEST.fullmatch(value) for value in diff_ids), "Invalid archive layers")
        for name, diff_id in zip(layers, diff_ids, strict=True):
            with archive.extractfile(members[name]) as stream:
                digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
            # OCI blobs may be compressed. Classic layer tar files use the uncompressed digest.
            if name.startswith("blobs/"):
                require(name == blob_path(digest), "OCI layer digest mismatch")
            else:
                require(digest == diff_id, "Docker layer digest mismatch")

        # The containerd store can identify an image by its index or manifest instead of its config.
        if local_id != config_id:
            root, = decode(read("index.json"))["manifests"]
            require(root["digest"] == local_id, "Docker ID differs from the OCI descriptor")
            target = descriptor(local_id)
            if "manifests" in target:
                platform, = (entry for entry in target["manifests"]
                             if entry.get("platform", {}).get("os") == "linux"
                             and entry["platform"].get("architecture") == "amd64")
                target = descriptor(platform["digest"])
            require(target["config"]["digest"] == config_id
                    and [blob_path(entry["digest"]) for entry in target["layers"]] == layers,
                    "OCI manifest differs from the Docker archive")
        return config_id, diff_ids


def validate_scan(scan, config_id, diff_ids):
    metadata = scan["Metadata"]
    require(scan["SchemaVersion"] == 2 and scan["ArtifactType"] == "container_image"
            and metadata["ImageID"] == config_id and metadata["DiffIDs"] == diff_ids,
            "Trivy scan does not identify the exported image")
    require(not metadata["OS"].get("EOSL"), "Operating system release is no longer supported")
    results = scan["Results"]
    require(isinstance(results, list) and results, "Missing vulnerability scan results")
    packages = set()
    for result in results:
        require(result.get("Vulnerabilities", []) == [], "Vulnerability gate failed")
        # The application has no third-party packages. An embedded SBOM could introduce others.
        require(result["Class"] == "os-pkgs", "Unexpected application packages")
        packages.update(pkg["Identifier"]["PURL"] for pkg in result["Packages"])
    require(packages and all(isinstance(p, str) and p.startswith("pkg:") for p in packages),
            "Missing operating system package inventory")
    return packages


def validate_sbom(bom, config_id, packages):
    require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.7"
            and type(bom["version"]) is int and bom["version"] > 0, "Invalid CycloneDX header")
    root = bom["metadata"]["component"]
    ids = [p["value"] for p in root["properties"] if p["name"] == "aquasecurity:trivy:ImageID"]
    require(root["type"] == "container" and ids == [config_id], "SBOM image identity mismatch")
    components = bom["components"]
    require(isinstance(components, list) and components, "Missing SBOM components")
    refs = set()
    for component in [root, *components]:
        ref = component["bom-ref"]
        require(isinstance(ref, str) and ref and ref not in refs and component["type"] and component["name"],
                "Invalid or duplicate SBOM component")
        refs.add(ref)
    require(packages <= {item.get("purl") for item in components}, "Incomplete SBOM package inventory")


def validate_advisories(report, build, scan, reviewed):
    inventory = {pkg["SrcName"]: pkg["SrcVersion"] for result in scan["Results"] for pkg in result["Packages"]}
    require(report["localImageId"] == build["localImageId"] and report["pythonVersion"] == build["pythonVersion"]
            and report["packages"] and {**report["packages"], **report["dataOnlyPackages"]} == inventory,
            "Advisory report does not describe the scanned image")
    require(report["result"] == "PASS"
            and all(item["severity"] in ("NONE", "LOW", "MEDIUM") for item in report["advisories"]),
            "Advisory gate failed")
    # The report must contain every reviewed fix unchanged, and the image must contain its exact package version.
    fixes = [(item["advisory"], {key: item[key] for key in item.keys() - {"advisory", "severity", "reasons"}})
             for item in report["reviewedFixes"]]
    require(sorted(advisory for advisory, _ in fixes) == sorted(reviewed) and dict(fixes) == reviewed
            and all(inventory.get(fix["component"]) == fix["version"] for fix in reviewed.values()),
            "Unexpected reviewed fix")


def verify(directory, tag):
    build = decode((directory / "build.json").read_bytes())
    image = "devsecops-local:" + tag
    require(build["localImage"] == image and build["tag"] == tag
            and build["commit"] == os.environ["GITHUB_SHA"]
            and build["runId"] == os.environ["GITHUB_RUN_ID"]
            and build["runAttempt"] == os.environ["GITHUB_RUN_ATTEMPT"]
            and DIGEST.fullmatch(build["localImageId"])
            and re.fullmatch(r"3\.13\.\d+", build["pythonVersion"]), "Unexpected release identity")
    locks = Path("tool-images.env").read_text().splitlines()
    for key, field in (("BASE_IMAGE", "baseImage"), ("TRIVY_IMAGE", "trivyImage")):
        require([line for line in locks if line.startswith(key + "=")] == [key + "=" + build[field]],
                f"Unexpected {key} reference")
    archive_sha = (directory / "SHA256SUMS").read_text().split()[0]
    require(build["archiveSha256"] == archive_sha, "Archive changed after export")
    config_id, diff_ids = archive_identity(directory / "image.tar", image, build["localImageId"], tag)
    scan = decode((directory / "image-scan.json").read_bytes())
    packages = validate_scan(scan, config_id, diff_ids)
    validate_sbom(decode((directory / "sbom.cdx.json").read_bytes()), config_id, packages)
    validate_advisories(decode((directory / "advisories.json").read_bytes()), build, scan,
                        decode(Path("platform/reviewed-fixes.json").read_bytes()))
    print(f"Verified {image} with configuration {config_id} and {len(packages)} OS packages")


if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]), sys.argv[2])
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError) as error:
        raise SystemExit(f"Invalid build evidence: {error}") from error
