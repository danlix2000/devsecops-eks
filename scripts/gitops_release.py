"""Read or change only the sample container digest and its source annotation."""
from pathlib import Path
import re
import sys

from yaml_tools import parse, replace_scalars, yaml


def fields(text):
    doc = parse(text)
    if (doc["kind"].value, doc["metadata"]["name"].value, doc["metadata"]["namespace"].value) != (
            "Deployment", "sample", "devsecops"):
        raise ValueError("Unexpected workload")
    template = doc["spec"]["template"]
    containers = template["spec"]["containers"]
    sample, = [c for c in containers if c["name"].value == "sample"]
    return sample["image"], template["metadata"]["annotations"]["devsecops.example/source-commit"]


def main():
    mode, repo, *args = sys.argv[1:]
    path = Path("gitops/app/deployment.yaml")
    if mode == "read":
        image, source = (node.value for node in fields(sys.stdin.read()))
    elif mode == "update":
        image, source = args
    else:
        raise ValueError("Unknown GitOps operation")
    if not re.fullmatch(re.escape(repo) + r"@sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected a digest with the neutral image name")
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("Invalid source commit")
    if mode == "read":
        print(image, source)
    else:
        if path.is_symlink():
            raise ValueError("Unexpected manifest symlink")
        text = path.read_text()
        changes = list(zip(fields(text), (image, source)))
        updated = replace_scalars(text, changes)
        if [node.value for node in fields(updated)] != [image, source]:
            raise ValueError("Failed to update release fields")
        path.write_text(updated)


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, KeyError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise SystemExit(f"Invalid GitOps release: {exc}") from exc
