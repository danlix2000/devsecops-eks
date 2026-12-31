"""Check and resolve the same structured dependency inputs. Only --resolve uses the network."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from python_locks import check_python_locks
from yaml_tools import parse, replace_scalars, yaml

IMAGES = {
    "BASE_IMAGE": "python",
    "TRIVY_IMAGE": "ghcr.io/aquasecurity/trivy",
    "SEMGREP_IMAGE": "semgrep/semgrep",
    "GITLEAKS_IMAGE": "ghcr.io/gitleaks/gitleaks",
    "COSIGN_IMAGE": "ghcr.io/sigstore/cosign/cosign",
    "REGISTRY_IMAGE": "ghcr.io/project-zot/zot-minimal-linux-amd64",
    "KIND_IMAGE": "kindest/node",
}
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def canonical(repo):
    for prefix in ("docker.io/", "index.docker.io/"):
        if repo.startswith(prefix):
            name = repo[len(prefix):]
            if name in ("python", "library/python", "semgrep/semgrep", "kindest/node"):
                repo = name
            break
    return "python" if repo == "library/python" else repo


def image_lock(key, value, resolve):
    expected = IMAGES[key]
    repo, _, digest = value.partition("@sha256:")
    if canonical(repo) == expected and DIGEST.fullmatch(digest):
        return value
    name, _, tag = value.partition(":")
    if not resolve or canonical(name) != expected or not re.fullmatch(r"[\w.-]+", tag, re.ASCII):
        raise ValueError(f"{key} must be a digest from {expected}")
    subprocess.run(["docker", "pull", "--platform", "linux/amd64", value], check=True)
    refs = json.loads(subprocess.check_output(
        ["docker", "image", "inspect", value, "--format", "{{json .RepoDigests}}"], text=True))
    matches = {ref.partition("@sha256:")[2] for ref in refs or []
               if canonical(ref.partition("@sha256:")[0]) == expected}
    if len(matches) != 1 or not DIGEST.fullmatch(next(iter(matches))):
        raise ValueError(f"Missing or ambiguous registry digest for {value}")
    return f"{expected}@sha256:{matches.pop()}"


def images(text, resolve):
    values = {}
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.rstrip("\n").partition("=")
        if not sep or key not in IMAGES or key in values:
            raise ValueError(f"Unknown, duplicate or invalid tool-images.env line {i + 1}")
        values[key] = image_lock(key, value, resolve)
        if value != values[key]:
            lines[i] = f"{key}={values[key]}\n"
    if values.keys() != IMAGES.keys():
        raise ValueError("Missing tool image definitions")
    return values, "".join(lines)


def action_lock(value, resolve, cache):
    if value.startswith("./") and re.fullmatch(r"\./[\w./-]+", value) and ".." not in value.split("/"):
        return value
    if re.fullmatch(r"docker://[a-z0-9._:/-]+@sha256:[a-f0-9]{64}", value):
        return value
    path, _, ref = value.partition("@")
    if not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)+", path, re.ASCII) or any(
            part in (".", "..") for part in path.split("/")):
        raise ValueError(f"Invalid action reference {value}")
    if SHA.fullmatch(ref):
        return value
    if not resolve or not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", ref, re.ASCII) or ".." in ref:
        raise ValueError(f"Unpinned action {value}")
    repo = "/".join(path.split("/")[:2])
    if (repo, ref) not in cache:
        result = json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repo}/commits/{quote(ref, safe='')}"], text=True))
        sha = result["sha"]
        if not SHA.fullmatch(sha) or result["html_url"].lower() != f"https://github.com/{repo}/commit/{sha}".lower():
            raise ValueError(f"Unexpected resolver response for {repo}@{ref}")
        print(f"{repo}@{ref} -> {sha}")
        cache[repo, ref] = sha
    return f"{path}@{cache[repo, ref]}"


def uses_nodes(obj):
    if isinstance(obj, dict):
        for key, item in obj.items():
            if key.lower() == "uses":
                if not isinstance(item, yaml.ScalarNode):
                    raise ValueError("Expected a scalar uses reference")
                yield item
            else:
                yield from uses_nodes(item)
    elif isinstance(obj, list):
        for item in obj:
            yield from uses_nodes(item)


def main():
    args = argparse.ArgumentParser()
    mode = args.add_mutually_exclusive_group()
    mode.add_argument("--resolve", action="store_true")
    mode.add_argument("--print-images", action="store_true")
    options = args.parse_args()
    check_python_locks()
    paths = sorted(p for p in Path(".github/workflows").iterdir() if p.suffix.lower() in (".yml", ".yaml"))
    if not paths:
        raise ValueError("No workflow files found")
    pending, cache = {}, {}
    for path in paths:
        if path.is_symlink():
            raise ValueError(f"Unexpected symlink {path}")
        text = path.read_text()
        workflow = parse(text)
        if not isinstance(workflow.get("jobs"), dict) or not workflow["jobs"]:
            raise ValueError(f"No jobs in {path}")
        changes = []
        for node in uses_nodes(workflow):
            try:
                pinned = action_lock(node.value, options.resolve, cache)
            except ValueError as exc:
                raise ValueError(f"{path}:{node.start_mark.line + 1}: {exc}") from exc
            if pinned != node.value:
                changes.append((node, pinned))
        if changes:
            pending[path] = replace_scalars(text, changes)
    env = Path("tool-images.env")
    if env.is_symlink():
        raise ValueError("Unexpected tool-images.env symlink")
    values, updated = images(env.read_text(), options.resolve)
    if updated != env.read_text():
        pending[env] = updated
    # Resolve all dependencies before writing any changes.
    if options.resolve:
        for path, contents in pending.items():
            path.write_text(contents)
    if options.print_images:
        for key, value in values.items():
            print(f"{key}={value}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, yaml.YAMLError) as error:
        raise SystemExit(f"Dependency check failed: {error}") from error
