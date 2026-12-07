import csv
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class NativePackageCoverageTest(unittest.TestCase):
    root = "/apps/tecplot/site"

    def setUp(self):
        self.files = []
        for path, target in (("a.so.8", "a.so.8"), ("a.so", "a.so.8"), ("b.so", "b.so")):
            self.files.append({"path": self.root + "/lib/" + path, "realpath": self.root + "/lib/" + target,
                               "status": "observed", "kind": "shared_library"})
        self.report = {"descriptor": {"name": "grype"}, "matches": []}

    def package(self, location, name="identified", version="1.2", kind="library"):
        return {"type": kind, "name": name, "version": version,
                "properties": [{"name": "syft:location:0:path", "value": location}]}

    def snapshot(self, components, walk="complete"):
        result = inventory.parse_grype_report(self.report, {"bomFormat": "CycloneDX", "components": components},
                                              self.root, self.files)
        self.bundle = {"root": self.root, "files": self.files, "status": walk, "component_cves": result}
        return {"component_cves_requested": True, "system": "radar", "applications": {"tecplot": {"records": [
            {"module": m, "bundled_libraries": [self.bundle]} for m in ("tecplot/2023", "tecplot/default")]}}}

    def test_only_direct_versioned_package_evidence_counts(self):
        components = [self.package("/lib/a.so"), self.package("lib/b.so", kind="file"),
                      self.package("lib/b.so", version="NOASSERTION"), self.package("/other/../lib/b.so"),
                      self.package("/python/dist-info/METADATA")]
        snap = self.snapshot(components)
        summary, details = inventory.component_cve_report_lines([snap], ["tecplot"])
        self.assertIn("1 coverage gap", summary)
        self.assertIn("1 of 2", summary)
        self.assertIn("1 of 2", "\n".join(details))
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "files.csv"
            inventory.write_bundled_manifest(manifest, [snap], ["tecplot"])
            with manifest.open() as f:
                rows = list(csv.DictReader(f))
        self.assertEqual([row["package_evidence_status"] for row in rows[:3]],
                         ["direct_versioned_package", "direct_versioned_package", "no_direct_package_evidence"])
        self.assertIn("identified", rows[1]["versioned_packages"])
        self.assertEqual("[]", rows[2]["versioned_packages"])

    def test_unrelated_package_and_legacy_or_missing_scanner(self):
        snap = self.snapshot([self.package("/python/dist-info/METADATA")])
        for status in ("current", "legacy", "unavailable"):
            if status == "legacy":
                self.bundle["component_cves"].pop("native_file_evidence")
            if status == "unavailable":
                self.bundle["component_cves"] = {"status": "scanner_unavailable"}
            summary, _ = inventory.component_cve_report_lines([snap], ["tecplot"], summary_only=True)
            self.assertIn("0 advisory candidates", summary)
            self.assertIn("1 coverage gap", summary)
            self.assertIn("2 of 2", summary)

    def test_partial_walk_still_has_gap_with_all_observed_files_attributed(self):
        binary = self.package("./lib/a.so.8")
        binary["evidence"] = {"occurrences": [{"location": "/lib/b.so"}]}
        snap = self.snapshot([binary], walk="partial")
        summary, details = inventory.component_cve_report_lines([snap], ["tecplot"])
        self.assertIn("1 coverage gap", summary)
        self.assertIn("0 of 2", summary)
        self.assertIn("inventory incomplete", "\n".join(details))

    def test_terminal_details_name_host_root_and_candidate(self):
        self.report["matches"] = [{"artifact": {"name": "codec", "version": "1.2"},
                                   "vulnerability": {"id": "CVE-2026-12345", "severity": "High"}}]
        snap = self.snapshot([self.package("lib/a.so", name="codec")])
        _, details = inventory.component_cve_report_lines([snap], ["tecplot"], summary_only=True)
        self.assertIn("radar | tecplot/2023, tecplot/default | " + self.root, details[0])
        self.assertIn("CVE-2026-12345  codec  1.2  High", details)
