"""Require an exported image to match its build stage exactly, apart from the application files."""
import hashlib
import sys
import tarfile
from pathlib import Path


def contents(path):
    entries = {}
    with open(path, "rb") as stream, tarfile.open(fileobj=stream, mode="r|") as archive:
        for item in archive:
            digest = hashlib.sha256(archive.extractfile(item).read()).hexdigest() if item.isreg() else None
            attributes = sorted(pair for pair in item.pax_headers.items() if "xattr" in pair[0])
            entries[item.name.strip("/")] = (item.type, item.mode, item.uid, item.gid, item.linkname, digest, attributes)
    return entries


def compare(stage, image, source):
    expected = {"app": (tarfile.DIRTYPE, 0o755, 0, 0, "", None, [])}
    for path in source.glob("*.py"):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        expected[f"app/{path.name}"] = (tarfile.REGTYPE, 0o444, 0, 0, "", digest, [])
    if len(expected) == 1 or not stage or stage.keys() & expected.keys():
        raise ValueError("Unexpected application or build stage contents")
    expected.update(stage)
    changed = sorted(name for name in expected.keys() | image.keys() if expected.get(name) != image.get(name))
    if changed:
        raise ValueError(f"{len(changed)} paths differ from the build stage: {', '.join(changed[:5])}")
    return len(image)


if __name__ == "__main__":
    try:
        count = compare(contents(sys.argv[1]), contents(sys.argv[2]), Path(sys.argv[3]))
    except (ValueError, OSError, tarfile.TarError) as error:
        raise SystemExit(f"Image contents check failed: {error}") from error
    print(f"Verified {count} paths against the build stage and application source")
