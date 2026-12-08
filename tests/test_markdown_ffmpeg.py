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

    def test_saved_fleet_observations_in_manager_markdown(self):
        current = self.module("2026R1", [("ffmpeg", "8.1.4")])
        older = self.module("2025R2", [("ffmpeg", "8.1.1")])
        libraries = self.module("2024R1", [("libavcodec.so.62", None)])
        helpers = self.module("2023R1", [("ffmpeg-" + str(i), None) for i in range(4)]
                              + [("ffmpeg", "8.1.7-site")])
        snapshots = [self.snapshot("radar", [current, libraries]),
                     self.snapshot("remote", [older, helpers])]
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            catalog = json.loads((ROOT / "catalog.json").read_text())
            catalog["applications"]["tecplot"]["ffmpeg_releases"] = {
                "reviewed": "2026-12-07", "source": "https://ffmpeg.org/security.html",
                "releases_source": "https://ffmpeg.org/download.html", "branches": {
                    "8.1": {"latest": "8.1.4", "security_fixes": {"8.1.2": ["CVE-2026-8461"]}}}}
            (dest / "catalog.json").write_text(json.dumps(catalog))
            (dest / "snapshot.json").write_text(json.dumps({"snapshots": snapshots}))
            subprocess.run([sys.executable, str(ROOT / "inventory.py"), "report", "--catalog", str(dest / "catalog.json"),
                            "--app", "tecplot", "--no-terminal", "--out", str(dest / "report"), str(dest)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            markdown = (dest / "report" / "report.md").read_text()

        heading = "## Tecplot FFmpeg observations"
        self.assertIn(heading, markdown)
        for evidence in ("### Filesystem evidence", "## Bundled FFmpeg evidence", "## Packaged-component advisory"):
            if evidence in markdown:
                self.assertLess(markdown.index(heading), markdown.index(evidence))
        overview = markdown.split(heading, 1)[1].split("\n## ", 1)[0]
        detail = markdown.split("## Module detail", 1)[1]
        self.assertIn("FFmpeg CLI version", detail.splitlines()[2])
        for section in (overview, detail):
            for system, record, version in (("radar", current, "8.1.4"), ("remote", older, "8.1.1")):
                self.assertTrue(any(line.startswith("|") and system in line and record["module"] in line
                                    and version in line for line in section.splitlines()),
                                "Missing {} {} {} in table".format(system, record["module"], version))
            library_rows = [line.lower() for line in section.splitlines()
                            if line.startswith("|") and libraries["module"] in line and "radar" in line]
            self.assertTrue(library_rows)
            self.assertTrue(any("unknown" in line or "no bundled" in line or "no executable" in line
                                for line in library_rows))
            self.assertFalse(any(v in line for line in library_rows for v in ("8.1.4", "8.1.1", "8.1.7-site")))
        self.assertIn("8.1.7-site", markdown)
        old_row = next(line for line in overview.splitlines() if older["module"] in line)
        self.assertIn("/site/tecplot/2025R2/bin/ffmpeg", old_row)
        self.assertIn("8.1.4 as of 2026-12-07", old_row)
        self.assertIn("Later upstream security fixes", old_row)
        self.assertIn("Matches reviewed branch release", next(line for line in overview.splitlines()
                                                             if current["module"] in line))
        evidence = markdown.split("## Bundled FFmpeg evidence", 1)[1].split("\n## ", 1)[0]
        for file in helpers["bundled_libraries"][0]["files"]:
            self.assertIn("**FFmpeg executable** ` " + file["path"] + " `", evidence)
        self.assertIn("FFMPEG-RELEASE", markdown)
        self.assertIn("CVE-2026-8461", markdown)
