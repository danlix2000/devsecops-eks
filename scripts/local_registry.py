"""Prepare image variants and alter stored evidence in the local admission test registry on loopback."""
import base64
import hashlib
import json
import ssl
import sys
import tarfile
import urllib.request

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
RELEASE_TYPE = "https://example.org/devsecops/release/v1"


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Registry:
    def __init__(self, port, certificate, repository):
        self.origin = f"https://127.0.0.1:{int(port)}"
        self.repository = f"{self.origin}/v2/{repository}"
        self.context = ssl.create_default_context(cafile=certificate)

    def request(self, method, url, data=None, media_type="application/octet-stream"):
        request = urllib.request.Request(url, data=data, method=method,
                                         headers={"Accept": MANIFEST, "Content-Type": media_type})
        with urllib.request.urlopen(request, context=self.context, timeout=30) as response:
            return response.read(), response.headers

    def put_blob(self, data):
        location = self.request("POST", f"{self.repository}/blobs/uploads/", b"")[1]["Location"]
        url = location if location.startswith(self.origin) else self.origin + location
        self.request("PUT", f"{url}{'&' if '?' in url else '?'}digest={sha256(data)}", data)
        return {"digest": sha256(data), "size": len(data)}

    def put_manifest(self, data, reference=None, media_type=MANIFEST):
        self.request("PUT", f"{self.repository}/manifests/{reference or sha256(data)}", data, media_type)
        return sha256(data)

    def release_attestation(self, digest):
        referrers = json.loads(self.request("GET", f"{self.repository}/referrers/{digest}")[0])["manifests"]
        found, = (item["digest"] for item in referrers
                  if item["annotations"]["dev.sigstore.bundle.predicateType"] == RELEASE_TYPE)
        return found


def push(registry, archive, tag, *variants):
    """Push the scanned image unchanged, then create variants that differ only by a manifest annotation."""
    with tarfile.open(archive, "r:") as contents:
        def read(name):
            with contents.extractfile(name) as stream:
                return stream.read()

        root, = json.loads(read("index.json"))["manifests"]
        original = read("blobs/" + root["digest"].replace(":", "/"))
        manifest = json.loads(original)
        for item in (manifest["config"], *manifest["layers"]):
            registry.put_blob(read("blobs/" + item["digest"].replace(":", "/")))
    print("valid", registry.put_manifest(original))
    registry.put_manifest(original, tag)
    index = {"schemaVersion": 2, "mediaType": INDEX, "manifests": [{
        "mediaType": MANIFEST, "digest": sha256(original), "size": len(original),
        "platform": {"os": "linux", "architecture": "amd64"}}]}
    print("index", registry.put_manifest(json.dumps(index).encode(), media_type=INDEX))
    for name in variants:
        variant = {**manifest, "annotations": {"devsecops.test/case": name}}
        print(name, registry.put_manifest(json.dumps(variant).encode()))


def withdraw(registry, digest):
    registry.request("DELETE", f"{registry.repository}/manifests/{registry.release_attestation(digest)}")


def alter(registry, digest):
    """Change a signed claim while keeping the original signature."""
    reference = registry.release_attestation(digest)
    manifest = json.loads(registry.request("GET", f"{registry.repository}/manifests/{reference}")[0])
    layer, = manifest["layers"]
    bundle = json.loads(registry.request("GET", f"{registry.repository}/blobs/{layer['digest']}")[0])
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    statement["predicate"]["commit"] = "0" * 40
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    withdraw(registry, digest)
    layer.update(registry.put_blob(json.dumps(bundle).encode()))
    registry.put_manifest(json.dumps(manifest).encode())


if __name__ == "__main__":
    port, certificate, repository, command, *arguments = sys.argv[1:]
    commands = {"push": push, "alter": alter, "withdraw": withdraw}
    commands[command](Registry(port, certificate, repository), *arguments)
