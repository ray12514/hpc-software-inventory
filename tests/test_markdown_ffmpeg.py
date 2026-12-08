import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class MarkdownFfmpegTest(unittest.TestCase):
    def module(self, release, observations):
        root = "/site/tecplot/" + release
        files = []
        for filename, version in observations:
            path = root + "/bin/" + filename
            item = {"path": path, "realpath": path, "component": "ffmpeg", "status": "observed",
                    "component_name": "libavcodec" if filename.startswith("lib") else "ffmpeg",
                    "sha256": "1" * 64}
            if version:
                item["version_probe"] = {"status": "ok", "version": version}
            files.append(item)
        return {"module": "tecplot/" + release, "module_version": release,
                "availability": "visible", "show_status": "ok", "bundled_libraries": [
                    {"root": root, "scope": "tecplot_ffmpeg", "status": "complete", "files": files}]}

    def snapshot(self, system, modules):
        return {"schema": 1, "system": system, "status": "ok", "library_scan_scope": "tecplot_ffmpeg",
                "applications": {"tecplot": {"discovery_status": "ok", "records": modules}}}

    def render(self, snapshots, catalog):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            (dest / "catalog.json").write_text(json.dumps(catalog))
            (dest / "snapshot.json").write_text(json.dumps({"snapshots": snapshots}))
            subprocess.run([sys.executable, str(ROOT / "inventory.py"), "report", "--catalog", str(dest / "catalog.json"),
                            "--app", "tecplot", "--no-terminal", "--out", str(dest / "report"), str(dest)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            return (dest / "report" / "report.md").read_text()

    def test_saved_fleet_findings_and_observations_in_manager_markdown(self):
        vendor_old = self.module("2025R2", [("ffmpeg", "4.3.1"), ("ffmpeg-link", "4.3.1")])
        files = vendor_old["bundled_libraries"][0]["files"]
        files[1]["realpath"] = files[0]["path"]
        updated_bundle = self.module("2026R1", [("ffmpeg", "8.1.1")])
        site_replacement = self.module("2025R2", [("ffmpeg", "8.1.4")])
        libraries = self.module("2024R1", [("libavcodec.so.62", None)])
        custom = self.module("2023R1", [("ffmpeg-" + str(i), None) for i in range(4)]
                             + [("ffmpeg", "8.1.7-site")])
        unscanned = self.module("2024R2", [])
        del unscanned["bundled_libraries"]
        snapshots = [self.snapshot("radar", [vendor_old, libraries, custom]),
                     self.snapshot("remote", [site_replacement, updated_bundle, unscanned])]
        catalog = json.loads((ROOT / "catalog.json").read_text())
        app = catalog["applications"]["tecplot"]
        app["ffmpeg_releases"] = {
            "reviewed": "2026-12-07", "source": "https://ffmpeg.org/security.html",
            "releases_source": "https://ffmpeg.org/download.html", "branches": {
                "4.3": {"latest": "4.3.9", "security_fixes": {
                    "4.3.1": ["CVE-2020-13904"],
                    "4.3.2": ["CVE-2020-35964", "CVE-2020-35965"],
                    "4.3.8": ["CVE-2024-7055"]}},
                "8.1": {"latest": "8.1.4", "security_fixes": {
                    "8.1.2": ["CVE-2026-30999", "CVE-2026-8461"]}}}}
        markdown = self.render(snapshots, catalog)

        self.assertNotIn("## Tecplot FFmpeg observations", markdown)
        security = markdown.split("## Security actions", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in security.splitlines() if line.startswith("|")]
        findings = [row for row in rows if "FFMPEG-RELEASE" in row]
        self.assertEqual(len(findings), 2)
        legacy_row = next(row for row in findings if "radar" in row)
        updated_row = next(row for row in findings if "remote" in row)
        for row, module, observed in ((legacy_row, vendor_old, "4.3.1"), (updated_row, updated_bundle, "8.1.1")):
            with self.subTest(observed=observed):
                self.assertIn(module["module"], row)
                self.assertIn(module["bundled_libraries"][0]["files"][0]["path"], row)
                self.assertIn(observed, row)
                self.assertIn(app["ffmpeg_releases"]["source"], row)
                self.assertIn("backport", row.lower())

        for group in ("4.3.2: CVE-2020-35964, CVE-2020-35965", "4.3.8: CVE-2024-7055"):
            self.assertIn(group, legacy_row)
            self.assertNotIn(group, updated_row)
        self.assertIn("8.1.2: CVE-2026-30999, CVE-2026-8461", updated_row)
        self.assertNotIn("CVE-2026-8461", legacy_row)
        self.assertNotIn("CVE-2024-7055", updated_row)
        self.assertNotIn("CVE-2020-13904", legacy_row)  # Already fixed in the observed upstream version.
        vendor = app["ffmpeg_vendor_update"]
        for text in (vendor["replacement"], vendor["product_release"], vendor["source"]):
            self.assertIn(text, legacy_row)
        self.assertNotIn(vendor["source"], updated_row)
        self.assertTrue(any("BUNDLED-FFMPEG" in row and unscanned["module"] in row and "remote" in row
                            for row in rows))
        observations = [("remote", site_replacement, "8.1.4"), ("radar", custom, "8.1.7-site"),
                        ("radar", libraries, "Unknown")]
        for system, module, label in observations:
            with self.subTest(observation=module["module"]):
                matching = [row for row in rows if system in row and module["module"] in row and label in row]
                self.assertTrue(matching)
                for row in matching:
                    self.assertNotRegex(row, r"CVE-\d{4}-\d{4,}")
                    self.assertNotIn("FFMPEG-RELEASE", row)
                    self.assertNotIn(vendor["source"], row)

        detail = markdown.split("## Module detail", 1)[1]
        self.assertIn("FFmpeg CLI version", detail.splitlines()[2])
        for system, module, label in observations + [("radar", vendor_old, "4.3.1"),
                                                     ("remote", updated_bundle, "8.1.1")]:
            with self.subTest(system=system, module=module["module"]):
                self.assertTrue(any(line.startswith("|") and system in line and module["module"] in line
                                    and label in line for line in detail.splitlines()))
        evidence = markdown.split("## Bundled FFmpeg evidence", 1)[1].split("\n## ", 1)[0]
        for item in custom["bundled_libraries"][0]["files"]:
            self.assertIn("**FFmpeg executable** ` " + item["path"] + " `", evidence)

    def test_site_affected_hash_includes_only_the_matched_executables_version(self):
        flagged_helper = self.module("2025R2", [("ffmpeg", "8.1.4")])
        flagged_library = self.module("2026R1", [("ffmpeg", "8.1.7-site"), ("libavcodec.so.62", None)])
        library_files = flagged_library["bundled_libraries"][0]["files"]
        library_files[0]["sha256"] = "2" * 64
        library_files[1]["sha256"] = "3" * 64
        catalog = json.loads((ROOT / "catalog.json").read_text())
        catalog["applications"]["tecplot"]["ffmpeg_policy"] = {
            "source": "Site policy", "affected_sha256": ["1" * 64, "3" * 64], "approved_sha256": ["2" * 64]}
        markdown = self.render([self.snapshot("radar", [flagged_helper, flagged_library])], catalog)
        security = markdown.split("## Security actions", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in security.splitlines() if line.startswith("|") and "BUNDLED-FFMPEG" in line]
        self.assertEqual(len(rows), 2)
        helper_row = next(row for row in rows if flagged_helper["module"] in row)
        self.assertIn(flagged_helper["bundled_libraries"][0]["files"][0]["path"], helper_row)
        self.assertIn("8.1.4", helper_row)
        library_row = next(row for row in rows if flagged_library["module"] in row)
        self.assertIn(library_files[1]["path"], library_row)
        self.assertNotIn("8.1.7-site", library_row)
        self.assertNotIn(library_files[0]["path"], library_row)
        for row in rows:
            self.assertIn("affected", row.lower())
            self.assertIn("Site policy", row)
