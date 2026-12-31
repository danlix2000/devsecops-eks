"""Validate Python manifests and compare installed packages with their locks."""
import argparse
import re
import sys
from importlib import import_module
from pathlib import Path

# One line per distribution, no includes, URLs, alternate indexes or environment markers.
PIN = re.compile(r"([a-z0-9-]+)==([0-9]+(?:\.[0-9]+)+)((?: --hash=sha256:[0-9a-f]{64})+)")


def check_python_locks():
    versions = {}
    for filename, expected in (("requirements.txt", set()),
                               ("requirements-dev.txt", {"coverage", "pyyaml"})):
        path = Path(filename)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected a regular {path}")
        found = {}
        for number, line in enumerate(path.read_text(encoding="ascii").split("\n"), 1):
            if not line or line.startswith("#"):
                continue
            pin = PIN.fullmatch(line)
            if not pin or pin[1] in found:
                raise ValueError(f"{path}:{number}: expected a unique exact pin with SHA-256 hashes")
            hashes = pin[3].split()
            if len(set(hashes)) != 2 or len(hashes) != 2:
                raise ValueError(f"{path}:{number}: expected distinct CPython 3.12 and 3.13 wheel hashes")
            if pin[1] == "pyyaml" and tuple(map(int, pin[2].split("."))) < (6, 0, 5):
                raise ValueError(f"{path}:{number}: PyYAML 6.0.5 or later is required for CVE-2026-142207")
            found[pin[1]] = pin[2]
        if found.keys() != expected:
            raise ValueError(f"{path}: dependency set changed, review installation and scan coverage")
        versions.update(found)
    return versions


def check_installed(versions):
    if sys.prefix == sys.base_prefix:
        raise ValueError("Use an isolated Python virtual environment")
    prefix = Path(sys.prefix).resolve()
    for package, module in (("coverage", "coverage"), ("pyyaml", "yaml")):
        installed = import_module(module)
        if not Path(installed.__file__).resolve().is_relative_to(prefix):
            raise ValueError(f"{package} was imported from outside the virtual environment")
        if installed.__version__ != versions[package]:
            raise ValueError(f"Expected {package}=={versions[package]}, found {installed.__version__}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-installed", action="store_true",
                        help="Check package versions and import paths in the virtual environment")
    options = parser.parse_args()
    try:
        pins = check_python_locks()
        if options.check_installed:
            check_installed(pins)
            for package, version in pins.items():
                print(f"{package}=={version}")
    except (ImportError, ValueError, OSError) as error:
        raise SystemExit(f"Python lock check failed: {error}") from error
