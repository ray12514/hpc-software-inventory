import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class FfmpegReviewTest(unittest.TestCase):
    def setUp(self):
        self.catalog = inventory.read_json(inventory.HERE / "catalog.json")
        self.app = dict(self.catalog["applications"]["tecplot"], ffmpeg_policy={
            "source": "HPC maintenance ticket", "affected_sha256": ["a" * 64],
            "approved_sha256": ["B" * 64]})
        self.root = "/site/apps/tecplot"

    def artifact(self, name, digest, **fields):
        path = self.root + "/lib/" + name
        item = {"path": path, "realpath": path, "component": "ffmpeg", "status": "observed", "sha256": digest}
        item.update(fields)
        return item

    def assess(self, files, status="complete", app=None):
        record = {"bundled_libraries": [{"root": self.root, "status": status, "files": files}]}
        maintenance = {"update_evidence": "unknown", "maintenance_status": "target_not_verified"}
        return inventory.security_assessment(record, app or self.app, "older_release", maintenance, "linux")

    def test_same_release_mixed_files_keep_affected_and_unknown_separate(self):
        files = [self.artifact("libavcodec.so.60", "a" * 64), self.artifact("ffmpeg", "b" * 64),
                 self.artifact("libavutil.so", "a" * 64, realpath="/other/libavutil.so"),
                 self.artifact("libavformat.so", "c" * 64), self.artifact("libavfilter.so", "", status="dangling")]
        result = self.assess(files)
        self.assertEqual(result["security_status"], "affected")
        self.assertEqual([f["status"] for f in result["security_findings"]], ["affected", "review_required"])
        assessed = result["ffmpeg_review"]["roots"][0]["files"]
        self.assertEqual([f["hash_assessment"] for f in assessed], ["affected", "approved", "unverified", "unmatched", "unverified"])
        self.assertEqual(result["security_findings"][0]["artifact_examples"], [files[0]["path"]])
        lines = inventory.ffmpeg_report_lines([dict(result, system="test-host", module="tecplot/R1")])
        self.assertTrue(any("test-host" in line and "tecplot/R1" in line for line in lines))
        self.assertTrue(any("All 5 paths" in line for line in lines))

    def test_complete_site_digest_matches_are_specific_to_observed_files(self):
        files = [self.artifact("libavcodec.so.61", "b" * 64)]
        result = self.assess(files)
        self.assertEqual(result["security_findings"], [])
        self.assertEqual(result["ffmpeg_review"]["status"], "approved_files")
        for status in ("partial", "unsafe_root", "unavailable"):
            result = self.assess(files, status)
            self.assertEqual(result["security_status"], "review_required")
        self.assertEqual(self.assess([])["security_status"], "review_required")
        self.assertEqual(inventory.ffmpeg_assessment({}, self.app)[0]["status"], "review_required")
        self.assertEqual(inventory.ffmpeg_assessment({"bundled_libraries": []}, self.app)[0]["status"], "review_required")

    def test_bundled_helper_version_without_hash_policy_in_all_reports(self):
        app = self.catalog["applications"]["tecplot"]
        version = "7.1.99-site.3"
        probe = {"status": "ok", "version": version}
        cli = self.artifact("ffmpeg", "d" * 64, component_name="ffmpeg", version_probe=probe)
        library = self.artifact("libavcodec.so.61", "e" * 64, component_name="libavcodec")
        record = {"module": "tecplot/2025.1", "module_version": "2025.1", "availability": "visible",
                  "show_status": "ok", "bundled_libraries": [{"root": self.root, "status": "complete", "files": [library, cli]}]}
        snap = {"system": "radar", "status": "ok", "applications": {"tecplot": {"discovery_status": "ok", "records": [record]}}}
        release = {"status": "unrecognized_build", "summary": "Verify this vendor build.", "reviewed": "2026-12-07",
                   "source": "https://ffmpeg.org/security.html"}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(inventory, "ffmpeg_release_review", return_value=release) as check:
            out = Path(directory)
            inventory.report([snap], {"tecplot": app}, self.catalog, out)
            for name in ("report.md", "report.txt", "report.html"):
                report = (out / name).read_text()
                for value in (version, cli["path"], release["summary"], release["source"], "No site checksum policy configured"):
                    self.assertIn(value, report)
                self.assertNotIn("absent from", report)
            self.assertTrue(all(c[0][0] == version for c in check.call_args_list))
            assessment, = json.loads((out / "assessment.json").read_text())["records"]
            self.assertEqual(assessment["security_findings"], [])
            self.assertEqual(assessment["security_status"], "inventory_only")
            so, helper = assessment["ffmpeg_review"]["roots"][0]["files"]
            self.assertEqual(helper["release_review"], release)
            self.assertEqual(so["hash_assessment"], "not_configured")
            self.assertNotIn("version_probe", so)
            with (out / "bundled-libraries.csv").open() as csvfile:
                so, helper = list(csv.DictReader(csvfile))
            self.assertEqual(helper["ffmpeg_cli_version"], version)
            self.assertEqual(so["ffmpeg_cli_version"], "")

    def test_version_with_later_fixes_and_affected_hash(self):
        cli = self.artifact("ffmpeg", "a" * 64, version_probe={"status": "ok", "version": "7.1.2"})
        alias = dict(cli, path=self.root + "/bin/ffmpeg", component_name="ffmpeg")
        release = {"status": "later_security_fixes", "summary": "Later branch releases list security fixes.",
                   "source": "https://ffmpeg.org/security.html", "reviewed": "2026-12-07"}
        with patch.object(inventory, "ffmpeg_release_review", return_value=release):
            result = self.assess([cli, alias])
        self.assertEqual(result["security_status"], "affected")
        self.assertEqual(result["ffmpeg_review"]["file_status"], "affected")
        findings = [(f["id"], f["status"]) for f in result["security_findings"]]
        self.assertEqual(findings, [("BUNDLED-FFMPEG", "affected"), ("FFMPEG-RELEASE", "review_required")])
        fields = inventory.ffmpeg_version_fields(result["ffmpeg_review"])
        self.assertEqual(sum(1 for label, value in fields if label == "FFmpeg CLI version"), 1)

    def test_missing_failed_and_historical_version_evidence(self):
        so = self.artifact("libavcodec.so.61", "d" * 64)
        with patch.object(inventory, "ffmpeg_release_review") as check:
            fields = inventory.ffmpeg_version_fields(self.assess([so])["ffmpeg_review"])
            self.assertIn("No bundled ffmpeg executable", fields[0][1])
            old = self.artifact("ffmpeg", "d" * 64, version_hint="4.3.1")
            failed = dict(old, version_probe={"status": "timeout"})
            for helper in (old, failed):
                review = self.assess([helper])["ffmpeg_review"]
                fields = dict(inventory.ffmpeg_version_fields(review))
                self.assertIn("embedded banner hint", fields["FFmpeg CLI version"])
                self.assertNotIn("release_review", review["roots"][0]["files"][0])
            self.assertEqual(fields["Version check"], "timeout")
            self.assertFalse(check.called)

    def test_matlab_advisory_remains_independent_of_bundled_hash_checks(self):
        app = dict(self.catalog["applications"]["matlab"], ffmpeg_policy=self.app["ffmpeg_policy"])
        self.assertIsNone(inventory.ffmpeg_assessment({}, app))
        result = self.assess([self.artifact("libavcodec.so", "a" * 64)], app=app)
        reasons = {(f["id"], f["status"]) for f in result["security_findings"]}
        self.assertIn(("BUNDLED-FFMPEG", "affected"), reasons)
        self.assertIn(("CVE-2026-105043", "review_required"), reasons)

    def test_targeted_report_preserves_file_decision_and_identifies_scope(self):
        item = self.artifact("libavcodec.so.61", "b" * 64)
        scan = {"root": self.root, "status": "complete", "scope": "tecplot_ffmpeg", "files": [item]}
        record = {"module": "tecplot/2025.1", "module_version": "2025.1", "availability": "visible",
                  "show_status": "ok", "bundled_libraries": [scan]}
        snap = {"system": "radar", "status": "ok", "library_scan_scope": "tecplot_ffmpeg",
                "bundled_libraries_requested": True, "component_cves_requested": False,
                "applications": {"tecplot": {"discovery_status": "ok", "records": [record]}}}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            out = Path(directory)
            inventory.report([snap], {"tecplot": self.app}, self.catalog, out)
            for name in ("report.md", "report.txt", "report.html"):
                self.assertIn("selected Tecplot directories", " ".join((out / name).read_text().split()))
            with (out / "bundled-libraries.csv").open() as csvfile:
                row = next(csv.DictReader(csvfile))
                self.assertEqual(row["scan_scope"], "tecplot_ffmpeg")
                self.assertEqual(row["sha256"], item["sha256"])
            assessment, = json.loads((out / "assessment.json").read_text())["records"]
            self.assertEqual(assessment["security_findings"], [])
            self.assertEqual(assessment["ffmpeg_review"]["status"], "approved_files")
            self.assertEqual(assessment["ffmpeg_review"]["roots"][0]["scope"], "tecplot_ffmpeg")
        scan["files"] = []
        review, findings = inventory.ffmpeg_assessment(record, self.app)
        self.assertEqual(review["status"], "review_required")
        self.assertIn("--bundled-libs", findings[0]["action"])

    def test_optional_package_scan_only_counts_requested_hosts(self):
        quick = {"system": "fast", "library_scan_scope": "tecplot_ffmpeg", "component_cves_requested": False}
        failed = {"system": "deep", "component_cves_requested": True}
        summary, details = inventory.component_cve_report_lines([quick, failed], {})
        self.assertIn("1 coverage gap", summary)
        self.assertIn("Package scanning was not requested.", details)

    def test_site_policy_rejects_ambiguous_or_invalid_hashes(self):
        policy = self.app["ffmpeg_policy"]
        inventory.validate_ffmpeg_policy(policy)
        for changes in ({"approved_sha256": ["A" * 64]}, {"affected_sha256": ["5.2.6"]},
                        {"source": ""}, {"approved_sha256": "b" * 64}, {"fixed_in": "R2026b"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                inventory.validate_ffmpeg_policy(dict(policy, **changes))

    def test_approved_file_and_external_or_unresolved_loader_evidence(self):
        target = self.artifact("libavcodec.so.60", "b" * 64)
        consumer = self.root + "/bin/tec360"
        reference = {"consumer": consumer, "needed": "libavcodec.so.60",
                     "candidates": [{"source": "LD_LIBRARY_PATH", "path": "/site/other/libavcodec.so.60",
                                     "realpath": "/site/other/libavcodec.so.60"}]}
        record = {"bundled_libraries": [{"root": self.root, "status": "complete", "files": [target]}],
                  "ffmpeg_loader_evidence": {"references": [reference], "truncated": False}}
        report, findings = inventory.ffmpeg_assessment(record, self.app)
        self.assertEqual((report["status"], report["file_status"]), ("review_required", "approved_files"))
        finding, = findings
        self.assertEqual(finding["id"], "FFMPEG-LOADER")
        self.assertIn("Rerun the fleet command", finding["action"])
        self.assertIn("/site/other/libavcodec.so.60", str(inventory.security_path_fields(finding)))
        record["resolution"] = {"status": "ok", "ld_library_path": []}
        reference["candidates"] = []
        _, findings = inventory.ffmpeg_assessment(record, self.app)
        self.assertEqual(findings[0]["unresolved_references"][0]["consumer"], consumer)
        reference["candidates"].append(dict(target, source="DT_RUNPATH"))
        _, findings = inventory.ffmpeg_assessment(record, self.app)
        self.assertEqual(findings, [])
        record["ffmpeg_loader_evidence"]["truncated"] = True
        record["resolution"]["ld_library_path_omitted"] = True
        _, findings = inventory.ffmpeg_assessment(record, self.app)
        self.assertIn("evidence limit", findings[0]["action"])
        self.assertIn("incomplete", findings[0]["action"])

    def test_normal_report_keeps_site_decisions_and_unscanned_releases(self):
        def record(name):
            return {"module": "tecplot/" + name, "module_version": name, "availability": "visible", "show_status": "ok"}
        scanned, old = record("2025.1"), record("2022.1")
        item = self.artifact("libavcodec.so.61", "a" * 64)
        scanned["bundled_libraries"] = [{"root": self.root, "status": "complete", "files": [item]}]
        snap = {"system": "radar", "status": "ok", "applications": {"tecplot": {
            "discovery_status": "ok", "records": [scanned, old]}}}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            out = Path(directory)
            inventory.report([snap], {"tecplot": self.app}, self.catalog, out)
            text = (out / "report.md").read_text()
            for needle in (item["path"], item["sha256"], old["module"], "fleet command", "HPC maintenance ticket"):
                self.assertIn(needle, text)
            first, second = json.loads((out / "assessment.json").read_text())["records"]
            self.assertEqual((first["security_status"], second["security_status"]), ("affected", "review_required"))
            with (out / "inventory.csv").open(newline="") as csvfile:
                first_row = next(csv.DictReader(csvfile))
            self.assertEqual(json.loads(first_row["ffmpeg_review"]), first["ffmpeg_review"])
