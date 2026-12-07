import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_inventory as fixtures

inv = fixtures.inv


class BundleWorkflowTest(unittest.TestCase):
    def test_shared_install_scanned_once_and_manifest_maps_files_to_modules(self):
        fixture = fixtures.InventoryTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for root in (fixture.tec, fixture.mat):
            (root / "helpers").mkdir()
            (root / "helpers" / "ffmpeg").write_bytes(b"site build")
        with patch.object(inv, "scan_bundled_libraries", wraps=inv.scan_bundled_libraries) as scan:
            snap = fixture.collect(resolve=True, bundled_libs=True)
        self.assertEqual(scan.call_count, 2)
        fixture.apps["tecplot"]["ffmpeg_policy"] = {"source": "site review",
            "approved_sha256": [hashlib.sha256(b"site build").hexdigest()]}
        dest = fixture.root / "deep-report"
        inv.report([snap], fixture.apps, fixture.catalog, dest)
        with (dest / "bundled-libraries.csv").open() as manifest:
            rows = [r for r in csv.DictReader(manifest) if r["component"] == "ffmpeg"]
        self.assertEqual({r["module"] for r in rows}, {"MATLAB/R2025b", "MATLAB/stable", "tecplot/2026R1"})
        self.assertTrue(all(r["sha256"] == hashlib.sha256(b"site build").hexdigest() for r in rows))
        tec = next(row for row in json.loads((dest / "assessment.json").read_text())["records"]
                   if row.get("application") == "tecplot")
        self.assertEqual(tec["ffmpeg_review"]["status"], "approved_files")

    def test_loader_paths_are_per_consumer_and_remain_candidate_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for dirname in ("bin", "lib", "overrides", "unused"):
                (root / dirname).mkdir()
            soname = "libavcodec.so.62"
            for dirname in ("lib", "overrides", "unused"):
                (root / dirname / soname).touch()
            exe = str(root / "bin" / "movie")
            elf = {"status": "ok", "needed": [soname, "libc.so.6"], "rpath": [str(root / "unused")],
                   "runpath": ["${ORIGIN}/../lib"]}
            scans = [{"files": [{"path": exe, "realpath": exe, "elf": elf}]}]
            refs = inv.ffmpeg_loader_evidence(scans, {"ld_library_path": [str(root / "overrides")]})
            reference, = refs["references"]
            self.assertEqual(reference["needed"], soname)
            self.assertEqual([c["source"] for c in reference["candidates"]], ["LD_LIBRARY_PATH", "DT_RUNPATH"])
            self.assertEqual(reference["candidates"][-1]["realpath"], str((root / "lib" / soname).resolve()))
            self.assertFalse(refs["truncated"])

    def test_unrelated_broad_root_or_preexisting_path_never_authorizes_scan(self):
        record = {"install_roots": [{"realpath": "/shared/site"}],
                  "executables": [{"realpath": "/shared/site/apps/tec/bin/tec360", "executable": "tec360",
                                   "evidence": "module_show_path"}]}
        self.assertEqual(inv.product_bundle_roots(record, {"executables": ["tec360"]}), [])
        record["install_roots"].append({"realpath": "/shared/site/apps/tec"})
        record["executables"][0]["evidence"] = "preexisting_path"
        self.assertEqual(inv.product_bundle_roots(record, {"executables": ["tec360"]}), [])
