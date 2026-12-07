import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class PackageCveScanTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "site" / "product"
        self.root.mkdir(parents=True)
        self.scanner = self.tmp / "grype"
        self.doc = {"descriptor": {"name": "grype", "version": "1.2.3",
                                   "db": {"status": {"built": "2026-12-01", "schemaVersion": "v6"}}},
                    "matches": []}
        self.bom = {"bomFormat": "CycloneDX", "components": [{"name": "evidence", "type": "file"}]}

    def run_fixture(self, script, timeout=5):
        self.scanner.write_text("#!" + sys.executable + "\nimport os, sys, time, json\nfrom pathlib import Path\n" + script)
        self.scanner.chmod(0o700)
        with patch.dict(os.environ, {"PATH": str(self.tmp) + os.pathsep + os.defpath,
                                     "GRYPE_DB_CACHE_DIR": "/site/grype-db",
                                     "GRYPE_FILE": "/private/unsafe-output", "GRYPE_DB_AUTO_UPDATE": "true"}):
            return inventory.scan_component_cves(str(self.root), timeout)

    def test_offline_flags_curated_report_and_package_count(self):
        self.bom["components"].append({"name": "vendor-lib", "type": "library"})
        self.doc["matches"] = [{
            "vulnerability": {"id": "CVE-2026-12345", "severity": "High", "fix": {"state": "fixed", "versions": ["2"]}},
            "artifact": {"name": "vendor-lib", "version": "1", "locations": [{"path": "/lib/vendor.so"}]},
        }]
        script = """
assert sys.argv[1] == 'dir:' + %r
assert os.getcwd() != %r and Path('config.yaml').read_text() == '{}\\n'
assert 'GRYPE_FILE' not in os.environ and os.environ['GRYPE_DB_CACHE_DIR'] == '/site/grype-db'
assert all(os.environ[k] == 'false' for k in ('GRYPE_DB_AUTO_UPDATE','GRYPE_CHECK_FOR_APP_UPDATE',
    'GRYPE_EXTERNAL_SOURCES_ENABLE','GRYPE_EXTERNAL_SOURCES_MAVEN_SEARCH_MAVEN_UPSTREAM'))
assert '--exclude' in sys.argv
Path('matches.json').write_text(%r)
Path('packages.json').write_text(%r)
""" % (str(self.root.resolve()), str(self.root), json.dumps(self.doc), json.dumps(self.bom))
        scan = self.run_fixture(script)
        self.assertEqual(scan["status"], "candidates")
        self.assertEqual(scan["identified_components"], 1)
        self.assertEqual(scan["match_count"], 1)
        self.assertEqual(scan["database"]["built"], "2026-12-01")
        self.assertEqual(scan["matches"][0]["fix_versions"], ["2"])
        snap = {"system": "test-site", "component_cves_requested": True, "applications": {"tecplot": {"records": [
            {"module": "tecplot/one", "bundled_libraries": [{"root": str(self.root), "component_cves": scan}]}]}}}
        summary, lines = inventory.component_cve_report_lines([snap], {"tecplot": {}})
        self.assertIn("1 advisory candidate across 1 installation root", summary)
        for field in ("CVE-2026-12345", "vendor-lib", "High", "/lib/vendor.so", "2026-12-01"):
            self.assertIn(field, "\n".join(lines))

    def test_coverage_and_limited_evidence(self):
        self.assertEqual(inventory.parse_grype_report(self.doc, self.bom)["status"], "no_packages_identified")
        self.bom["components"].append({"name": "vendor-lib", "type": "library"})
        self.assertEqual(inventory.parse_grype_report(self.doc, self.bom)["status"], "no_matches")
        self.doc["descriptor"]["db"]["providers"] = {}
        scan = inventory.parse_grype_report(self.doc, self.bom)
        self.assertEqual((scan["status"], scan["identified_components"]), ("database_empty", 1))
        self.doc["descriptor"]["db"]["providers"] = {"nvd": {}}
        match = {"vulnerability": {"id": "CVE-2026-12345"}, "artifact": {"name": "vendor-lib"}}
        self.doc["matches"] = [match] * 2
        with patch.object(inventory, "GRYPE_MATCH_LIMIT", 1):
            scan = inventory.parse_grype_report(self.doc, self.bom)
        self.assertEqual((len(scan["matches"]), scan["omitted_matches"], scan["match_count"]), (1, 1, 2))

    def test_distinct_failures_and_safe_scanner_path(self):
        with patch.object(inventory.shutil, "which", return_value=None):
            self.assertEqual(inventory.scan_component_cves(self.root, 5)["status"], "scanner_unavailable")
        with patch.object(inventory.shutil, "which", return_value=str(self.root / "grype")):
            self.assertEqual(inventory.scan_component_cves(self.root, 5)["status"], "scanner_inside_root")
        db_error = "print('unable to load vulnerability database', file=sys.stderr); sys.exit(1)\n"
        self.assertEqual(self.run_fixture(db_error)["status"], "database_unavailable")
        self.assertEqual(self.run_fixture("sys.exit(1)\n")["status"], "scanner_failed")
        self.assertEqual(self.run_fixture("pass\n")["status"], "invalid_output")
        self.assertEqual(self.run_fixture("time.sleep(5)\n", 0.1)["status"], "timeout")
        with patch.object(inventory, "GRYPE_OUTPUT_LIMIT", 256):
            self.assertEqual(self.run_fixture("Path('matches.json').write_bytes(b'x'*256)\n")["status"], "output_limit")
