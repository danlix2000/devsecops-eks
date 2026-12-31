"""Check advisory matching and failure handling without contacting the advisory sources."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import check_advisories as checker
from scripts.verify_build import validate_advisories


def sid(fixed=None):
    state = {"status": "resolved", "fixed_version": fixed} if fixed else {"status": "open"}
    return {"releases": {"sid": state}}


def cpe(advisory, high, low=None):
    return {"vuln": "https://security.alpinelinux.org/vuln/" + advisory, "minimumVersion": low,
            "minimumVersionOp": ">=", "maximumVersion": high, "maximumVersionOp": "<"}


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.reports = Path(directory.name)
        self.versions = {"musl": "1.2.6-r7", "xz": "5.8.5-r0", "alpine-keys": "2.6-r0"}
        self.system = {"Family": "alpine", "Name": "3.25.1"}
        self.debian = {"musl": {"CVE-2026-0001": sid("1.2.5-1"), "CVE-2026-0002": sid("0")},
                       "xz-utils": {"CVE-2025-31115": sid("5.8.1-1")}}
        self.fixes = {"musl": {}, "xz": {"0": ["CVE-2024-0001"]}}
        self.ranges = {"musl": [], "xz": [cpe("CVE-2025-31115", "5.8.1", "5.3.3alpha")]}
        self.python = {"3.13.18": [], "3.13.5": ["CVE-2026-15308"]}
        self.ratings = {}
        self.reviewed = {}

    def fetch(self, url, body=None):
        if url == checker.DEBIAN:
            return self.debian
        if url == checker.ALPINE_FIXES.format("3.25"):
            return {"packages": [{"pkg": {"name": name, "secfixes": fixes}} for name, fixes in self.fixes.items()]}
        if url == checker.OSV:
            return {"vulns": [{"id": "PSF-1", "aliases": [alias]} for alias in self.python[body["commit"]]]}
        name = url.rpartition("/")[2]
        if url == checker.ALPINE_RANGES.format(name):
            return {"cpeMatch": self.ranges[name]}
        self.assertEqual(url, checker.CVE.format(name))
        rating = self.ratings[name]
        metrics = [{"cvssV3_1": {"baseSeverity": value}} for value in rating.split()]
        return {"cveMetadata": {"state": "REJECTED" if rating == "REJECTED" else "PUBLISHED"},
                "containers": {"cna": {"metrics": metrics[:1]}, "adp": [{"metrics": metrics[1:]}]}}

    def run_check(self, blocked=None):
        packages = [{"SrcName": name, "SrcVersion": version} for name, version in self.versions.items()]
        scan = {"Metadata": {"OS": self.system}, "Results": [{"Packages": packages}]}
        (self.reports / "image-scan.json").write_text(json.dumps(scan))
        build = {"localImageId": "id", "pythonVersion": "3.13.18"}
        (self.reports / "build.json").write_text(json.dumps(build))
        records = self.reports / "reviewed-fixes.json"
        records.write_text(json.dumps(self.reviewed))
        output, errors = io.StringIO(), io.StringIO()
        with (patch.object(checker, "fetch", self.fetch), patch.object(checker, "cpython_commit", str),
              patch.object(checker, "REVIEWED_FIXES", records),
              contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors)):
            if blocked:
                with self.assertRaisesRegex(ValueError, blocked):
                    checker.main(self.reports)
            else:
                checker.main(self.reports)
        report = json.loads(output.getvalue() or "{}")
        self.assertEqual(report.get("result", "FAIL"), "FAIL" if blocked else "PASS")
        if not blocked:
            validate_advisories(report, build, scan, self.reviewed)
        self.fixed = report.get("reviewedFixes")
        return {item["advisory"]: item["severity"] for item in report.get("advisories", [])}

    def test_fixed_and_unaffected_versions_pass(self):
        self.assertEqual(self.run_check(), {})

    def test_unfixed_and_newer_fixes_block_until_alpine_fixes_the_installed_revision(self):
        self.ratings["CVE-2026-0003"] = "HIGH"
        for state in (sid(), sid("1.2.7-1"), sid("1.2.6-2"), sid("1:1.2.9+really1.2.7-1")):
            with self.subTest(state=state):
                self.debian["musl"]["CVE-2026-0003"] = state
                self.fixes["musl"] = {"1.2.6-r8": ["CVE-2026-0003"]}
                self.assertEqual(self.run_check("Resolve"), {"CVE-2026-0003": "HIGH"})
                self.fixes["musl"] = {"1.2.6-r6": ["CVE-2026-0003"]}
                self.assertEqual(self.run_check(), {})

    def test_alpine_version_range_is_an_independent_source(self):
        self.ranges["musl"] = [cpe("CVE-2026-0004", "1.2.7"), cpe("CVE-2026-0005", "1.2.6"),
                               cpe("CVE-2026-0006", "2.0", "1.3")]
        self.ratings["CVE-2026-0004"] = "CRITICAL"
        self.assertEqual(self.run_check("Resolve"), {"CVE-2026-0004": "CRITICAL"})

    def test_highest_rating_decides_and_unrated_advisories_block(self):
        for rating, expected in (("LOW HIGH", "HIGH"), ("MEDIUM LOW", "MEDIUM"), ("", "UNRATED"), ("REJECTED", None)):
            with self.subTest(rating=rating):
                self.python["3.13.18"] = ["CVE-2026-0007"]
                self.ratings["CVE-2026-0007"] = rating
                blocked = "Resolve" if expected in ("HIGH", "UNRATED") else None
                self.assertEqual(self.run_check(blocked), {"CVE-2026-0007": expected} if expected else {})
        self.python["3.13.18"] = []
        self.debian["musl"]["TEMP-0000000-ABCDEF"] = sid()
        self.assertEqual(self.run_check("Resolve"), {"TEMP-0000000-ABCDEF": "UNRATED"})

    def test_reviewed_fix_covers_one_advisory_in_one_exact_version(self):
        fix = {"component": "musl", "version": "1.2.6-r7", "discrepancy": "Not listed", "references": ["source"]}
        self.debian["musl"]["CVE-2026-0008"] = sid()
        self.ratings = {"CVE-2026-0008": "HIGH", "CVE-2026-0009": "HIGH"}
        self.assertEqual(self.run_check("Resolve"), {"CVE-2026-0008": "HIGH"})
        self.reviewed = {"CVE-2026-0008": fix}
        self.assertEqual(self.run_check(), {})
        self.assertEqual(self.fixed, [{"advisory": "CVE-2026-0008", "severity": "HIGH",
                                       "reasons": ["unfixed in Debian unstable"], **fix}])
        self.debian["musl"]["CVE-2026-0009"] = sid()
        self.assertEqual(self.run_check("Resolve"), {"CVE-2026-0009": "HIGH"})
        del self.debian["musl"]["CVE-2026-0009"]
        for change in ({"version": "1.2.6-r6"}, {"version": "1.2.6-r8"}, {"component": "xz"}):
            with self.subTest(change=change):
                self.reviewed = {"CVE-2026-0008": {**fix, **change}}
                self.run_check("Remove or update")

    def test_reviewed_fix_must_be_removed_when_alpine_lists_it(self):
        self.debian["musl"]["CVE-2026-0008"] = sid()
        self.fixes["musl"] = {"1.2.6-r6": ["CVE-2026-0008"]}
        self.reviewed = {"CVE-2026-0008": {"component": "musl", "version": "1.2.6-r7"}}
        self.run_check("Remove or update the reviewed fixes that match no finding: CVE-2026-0008")
        self.reviewed = {}
        self.assertEqual(self.run_check(), {})

    def test_recorded_fixes_name_an_exact_version_and_official_sources(self):
        for advisory, fix in json.loads(checker.REVIEWED_FIXES.read_text()).items():
            with self.subTest(advisory=advisory):
                self.assertRegex(advisory, r"^CVE-\d{4}-\d{4,}$")
                self.assertEqual(fix.keys(), {"component", "version", "discrepancy", "references"})
                self.assertIn(fix["component"], checker.SOURCES)
                self.assertRegex(fix["version"], r"^\d+(\.\d+)+-r\d+$")
                for source in ("https://www.cve.org/CVERecord?id=" + advisory, "https://gitlab.alpinelinux.org/alpine/aports/"):
                    self.assertTrue(any(url.startswith(source) for url in fix["references"]), source)

    def test_unreviewed_packages_and_systems_block(self):
        self.versions["openssl"] = "3.5.10-r0"
        self.run_check("Review the advisory sources")
        del self.versions["openssl"]
        self.system["Family"] = "debian"
        self.run_check("Expected a released Alpine version")

    def test_each_source_must_report_its_control_advisory(self):
        for source, name in ((self.debian["xz-utils"], "CVE-2025-31115"), (self.ranges["xz"], 0),
                             (self.python["3.13.5"], 0)):
            entry = source.pop(name)
            with self.subTest(entry=entry):
                self.run_check("control advisory")
            source.update({name: entry}) if isinstance(source, dict) else source.append(entry)
        self.run_check()

    def test_unavailable_source_fails_after_retries(self):
        with (patch.object(checker, "urlopen", side_effect=OSError("unreachable")) as request,
              patch.object(checker.time, "sleep"), self.assertRaisesRegex(ValueError, "Cannot read")):
            checker.fetch(checker.DEBIAN)
        self.assertEqual(request.call_count, 3)
