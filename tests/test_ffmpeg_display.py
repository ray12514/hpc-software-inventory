import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


def helper(path, target=None, version=None, hint=None):
    item = {"path": path, "realpath": target or path, "component_name": "ffmpeg"}
    if version:
        item["version_probe"] = {"status": "ok", "version": version}
    if hint:
        item["version_hint"] = hint
    return item


class FfmpegDisplayTest(unittest.TestCase):
    def test_aliases_retain_strongest_evidence_and_conflicting_measurements(self):
        target = "/app/bin/ffmpeg"
        measured = helper(target, version="7.1.4", hint="4.3.1")
        conflicting = helper("/app/legacy/ffmpeg", target, version="7.1.2")
        aliases = [helper("/app/a/ffmpeg", target), helper("/app/b/ffmpeg", target, hint="4.3.1"),
                   helper("/app/link/ffmpeg", target, version="7.1.4"), conflicting, measured]
        for candidates in (aliases, list(reversed(aliases))):
            review = {"roots": [{"files": [item]} for item in candidates]}
            self.assertEqual(inventory.ffmpeg_helper_observations(review), [conflicting, measured])
        review = {"roots": [{"files": [helper(target, hint="4.3.1"), conflicting]}]}
        self.assertEqual(inventory.ffmpeg_helper_observations(review), [conflicting])
        self.assertEqual(inventory.ffmpeg_version_label(measured), "7.1.4 (-version)")

    def test_limited_display_prioritizes_measurements_and_unlimited_keeps_all(self):
        unknowns = [helper("/app/{}/ffmpeg".format(i)) for i in range(4)]
        hinted = helper("/app/y/ffmpeg", hint="4.3.1")
        measured = helper("/app/z/ffmpeg", version="8.1.4")
        library = {"path": "/app/lib/libavcodec.so", "component_name": "libavcodec"}
        review = {"roots": [{"files": unknowns + [library, hinted, measured]}]}
        limited = inventory.ffmpeg_version_fields(review)
        self.assertEqual([v for k, v in limited if k == "FFmpeg CLI version"],
                         ["8.1.4 (-version)", "4.3.1 (embedded banner hint)", "Unknown", "Unknown"])
        self.assertTrue(any(k == "More executables" for k, v in limited))
        full = inventory.ffmpeg_version_fields(review, helper_limit=None)
        self.assertEqual([v for k, v in full if k == "FFmpeg executable"],
                         [item["path"] for item in [measured, hinted] + unknowns])
        self.assertFalse(any(k == "More executables" for k, v in full))

    def test_unlimited_detail_lists_each_upstream_fix_and_cve(self):
        item = helper("/app/bin/ffmpeg", version="4.3.1")
        fixes = ["CVE-2020-10001", "CVE-2020-10002", "CVE-2020-10003", "CVE-2020-10004"]
        releases = ["4.3.2", "4.3.3"]
        item["release_review"] = {"summary": "Later upstream fixes are listed.",
                                  "later_fixes": fixes, "fix_releases": releases}
        review = {"roots": [{"files": [item]}]}
        full = dict(inventory.ffmpeg_version_fields(review, helper_limit=None))
        self.assertEqual(full["Upstream releases listing fixes"], ", ".join(releases))
        self.assertEqual(full["Upstream CVEs"], ", ".join(fixes))
        self.assertNotIn("Upstream CVEs", dict(inventory.ffmpeg_version_fields(review)))
