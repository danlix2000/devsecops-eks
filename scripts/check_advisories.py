"""Check the image's Alpine packages and CPython against advisories outside Trivy's coverage.

Trivy omits unfixed Alpine vulnerabilities and cannot detect an interpreter compiled from source.
Print a JSON report and fail on any HIGH, CRITICAL or unrated advisory, or if a source is unavailable.
A reviewed fix confirms that one exact package version contains a fix that Alpine does not list yet.
"""
import gzip
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ALPINE_FIXES = "https://secdb.alpinelinux.org/v{}/main.json"
ALPINE_RANGES = "https://security.alpinelinux.org/srcpkg/{}"
CVE = "https://cveawg.mitre.org/api/cve/{}"
OSV = "https://api.osv.dev/v1/query"
CPYTHON = "https://github.com/python/cpython.git"
REVIEWED_FIXES = Path(__file__).resolve().parents[1] / "platform/reviewed-fixes.json"
# Alpine source packages and their Debian equivalents. Review the sources before adding a package.
SOURCES = {"musl": "musl", "zlib": "zlib", "xz": "xz-utils", "bzip2": "bzip2"}
DATA_ONLY = {"alpine-base", "alpine-baselayout", "alpine-keys"}
# Each source must report a known advisory for an older release, so a changed format cannot pass silently.
CONTROL_PACKAGE = ("xz", "5.8.0-r0", "CVE-2025-31115")
CONTROL_PYTHON = ("3.13.5", "CVE-2026-15308")
SEVERITIES = ("UNRATED", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def fetch(url, body=None):
    headers = {"User-Agent": "advisory-check/1.0", "Accept": "application/ld+json, application/json",
               "Accept-Encoding": "gzip"}
    data = None if body is None else json.dumps(body).encode()
    for attempt in range(3):
        try:
            with urlopen(Request(url, data, headers), timeout=60) as response:
                content = response.read()
                if response.headers.get("Content-Encoding") == "gzip":
                    content = gzip.decompress(content)
                return json.loads(content)
        except (OSError, ValueError) as error:
            if attempt == 2 or isinstance(error, HTTPError) and error.code == 404:
                raise ValueError(f"Cannot read {url}: {error}") from error
            time.sleep(2 ** attempt)


def cpython_commit(version):
    refs = subprocess.run(["git", "ls-remote", "--exit-code", CPYTHON, f"refs/tags/v{version}^{{}}"],
                          check=True, capture_output=True, text=True, timeout=60).stdout.split()
    if len(refs) != 2 or not re.fullmatch(r"[0-9a-f]{40}", refs[0]):
        raise ValueError(f"Cannot resolve the CPython {version} tag")
    return refs[0]


def upstream(version):
    """Return the numeric upstream release from an Alpine, Debian or CPE version."""
    version = version.partition(":")[2] or version
    match = re.match(r"\d+(?:\.\d+)*", version.rpartition("really")[2])
    if not match:
        raise ValueError(f"Unsupported version {version}")
    parts = [int(part) for part in match[0].split(".")]
    while parts and not parts[-1]:
        parts.pop()
    return tuple(parts)


def alpine_version(version):
    match = re.fullmatch(r"(.+)-r(\d+)", version)
    if not match:
        raise ValueError(f"Unsupported Alpine version {version}")
    return upstream(match[1]), int(match[2])


def debian_matches(entries, installed):
    """Yield advisories that Debian unstable has not fixed, or fixed after the installed upstream release."""
    for advisory, entry in entries.items():
        state = entry["releases"].get("sid")
        if not state:
            continue
        if state["status"] != "resolved":
            yield advisory, "unfixed in Debian unstable"
        elif state["fixed_version"] != "0":
            fixed = upstream(state["fixed_version"])
            if fixed > installed:
                yield advisory, "fixed in a later upstream release"
            elif fixed == installed and not state["fixed_version"].endswith("-1"):
                yield advisory, "patched by Debian in the same upstream release"


def range_matches(matches, installed):
    for match in matches:
        low, high = match["minimumVersion"], match["maximumVersion"]
        if match["maximumVersionOp"] == "==":
            affected = not high or installed == upstream(high)
        else:
            above = not low or installed > upstream(low) or (
                installed == upstream(low) and match["minimumVersionOp"] != ">")
            affected = above and (not high or installed < upstream(high) or (
                installed == upstream(high) and match["maximumVersionOp"] == "<="))
        if affected:
            yield match["vuln"].rpartition("/")[2], "affected version range in the Alpine tracker"


def package_advisories(origin, version, debian, ranges, fixes):
    installed = alpine_version(version)
    found = {}
    for advisory, reason in (*debian_matches(debian[SOURCES[origin]], installed[0]),
                             *range_matches(ranges[origin], installed[0])):
        found.setdefault(advisory, []).append(reason)
    fixed = {advisory.split()[0] for release, advisories in fixes.get(origin, {}).items()
             if release != "0" and alpine_version(release) <= installed for advisory in advisories}
    return {advisory: reasons for advisory, reasons in found.items() if advisory not in fixed}


def python_advisories(version):
    result = fetch(OSV, {"commit": cpython_commit(version)})
    if result.get("next_page_token"):
        raise ValueError("Incomplete OSV response")
    return {next((alias for alias in entry.get("aliases", []) if alias.startswith("CVE-")), entry["id"]):
            ["affected commit range in the Python advisory database"] for entry in result.get("vulns", [])}


def severity(advisory):
    """Return the highest CVSS severity from the CVE record, or None if the CVE was rejected."""
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", advisory):
        return "UNRATED"
    record = fetch(CVE.format(advisory))
    if record["cveMetadata"]["state"] == "REJECTED":
        return None
    containers = [record["containers"]["cna"], *record["containers"].get("adp", [])]
    ratings = [score["baseSeverity"].upper() for container in containers for metric in container.get("metrics", [])
               for name, score in metric.items() if name.startswith("cvss") and score.get("baseSeverity")]
    return max(ratings, key=SEVERITIES.index, default="UNRATED")


def separate_reviewed_fixes(advisories, reviewed):
    """Split off the advisories with a reviewed fix. Reject a record that matches no current advisory."""
    remaining, fixed = [], []
    for item in advisories:
        fix = reviewed.get(item["advisory"])
        if fix and (fix["component"], fix["version"]) == (item["component"], item["version"]):
            fixed.append({**item, **fix})
        else:
            remaining.append(item)
    unused = reviewed.keys() - {item["advisory"] for item in fixed}
    if unused:
        raise ValueError(f"Remove or update the reviewed fixes that match no finding: {', '.join(sorted(unused))}")
    return remaining, fixed


def check(scan, build, reviewed):
    system = scan["Metadata"]["OS"]
    branch = re.fullmatch(r"(\d+\.\d+)\.\d+", system["Name"])
    if system["Family"] != "alpine" or not branch:
        raise ValueError("Expected a released Alpine version")
    packages = {package["SrcName"]: package["SrcVersion"] for result in scan["Results"]
                for package in result["Packages"]}
    if not packages.keys() & SOURCES.keys() or packages.keys() - SOURCES.keys() - DATA_ONLY:
        raise ValueError(f"Review the advisory sources for these packages: {sorted(packages)}")
    data_only = {origin: version for origin, version in packages.items() if origin in DATA_ONLY}
    packages = {origin: version for origin, version in packages.items() if origin in SOURCES}
    python = build["pythonVersion"]

    origins = sorted(packages.keys() | {CONTROL_PACKAGE[0]})
    with ThreadPoolExecutor(8) as pool:
        debian = pool.submit(fetch, DEBIAN)
        fixes = pool.submit(fetch, ALPINE_FIXES.format(branch[1]))
        ranges = {origin: pool.submit(fetch, ALPINE_RANGES.format(origin)) for origin in origins}
        interpreter = pool.submit(python_advisories, python)
        control = pool.submit(python_advisories, CONTROL_PYTHON[0])
        debian = debian.result()
        fixes = {entry["pkg"]["name"]: entry["pkg"]["secfixes"] for entry in fixes.result()["packages"]}
        ranges = {origin: request.result()["cpeMatch"] for origin, request in ranges.items()}

        origin, version, known = CONTROL_PACKAGE
        old = alpine_version(version)[0]
        if (known not in dict(debian_matches(debian[SOURCES[origin]], old))
                or known not in dict(range_matches(ranges[origin], old))
                or CONTROL_PYTHON[1] not in control.result()):
            raise ValueError("An advisory source did not report its control advisory")

        found = [("cpython", python, advisory, reasons) for advisory, reasons in interpreter.result().items()]
        for origin, version in packages.items():
            found += [(origin, version, advisory, reasons) for advisory, reasons in
                      package_advisories(origin, version, debian, ranges, fixes).items()]
        ratings = list(pool.map(severity, [entry[2] for entry in found]))
    advisories = [{"component": component, "version": version, "advisory": advisory, "severity": rating,
                   "reasons": reasons}
                  for (component, version, advisory, reasons), rating in zip(found, ratings, strict=True) if rating]
    advisories.sort(key=lambda item: (-SEVERITIES.index(item["severity"]), item["component"], item["advisory"]))
    advisories, fixed = separate_reviewed_fixes(advisories, reviewed)
    blocking = [item for item in advisories if item["severity"] in ("UNRATED", "HIGH", "CRITICAL")]
    return {"checkedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "localImageId": build["localImageId"], "alpineBranch": branch[1], "pythonVersion": python,
            "packages": packages, "dataOnlyPackages": data_only, "advisories": advisories, "reviewedFixes": fixed,
            "result": "FAIL" if blocking else "PASS"}


def main(directory):
    files = (directory / "image-scan.json", directory / "build.json", REVIEWED_FIXES)
    report = check(*(json.loads(path.read_bytes()) for path in files))
    print(json.dumps(report, indent=2))
    for item in report["reviewedFixes"]:
        print("{severity} {advisory} has a reviewed fix in {component} {version}".format(**item), file=sys.stderr)
    for item in report["advisories"]:
        print("{severity} {advisory} in {component} {version}".format(**item), file=sys.stderr)
    if report["result"] != "PASS":
        raise ValueError("Resolve the HIGH, CRITICAL and unrated advisories")
    print(f"Advisory check passed for CPython and {len(report['packages'])} Alpine packages", file=sys.stderr)


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]))
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Advisory check failed: {error}") from error
