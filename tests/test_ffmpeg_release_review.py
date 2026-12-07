import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class FfmpegReleaseReviewTest(unittest.TestCase):
    baseline = {"reviewed": "2026-12-07", "source": "https://ffmpeg.org/security.html",
                "releases_source": "https://ffmpeg.org/download.html", "branches": {
                    "8.1": {"latest": "8.1.10", "security_fixes": {
                        "8.1.2": ["CVE-2026-30999"], "8.1.10": ["CVE-2026-30999", "CVE-2026-8461"]}},
                    "4.3": {"latest": "4.3.9", "security_fixes": {}, "listed_on_downloads": False}}}

    def test_compare_only_later_fixes_in_same_branch(self):
        inventory.validate_ffmpeg_releases(self.baseline)
        for version in ("8.1", "n8.1.1", "8.1.1-static", "8.1.1-3ubuntu5", "8.1.1-0+deb12u1"):
            review = inventory.ffmpeg_release_review(version, self.baseline)
            self.assertEqual(review["status"], "later_security_fixes")
            self.assertEqual(review["fix_releases"], ["8.1.2", "8.1.10"])
            self.assertEqual(review["later_fixes"], ["CVE-2026-30999", "CVE-2026-8461"])
            self.assertIn("2026-12-07", review["summary"])
        self.assertEqual(inventory.ffmpeg_release_review("8.1.9", self.baseline)["fix_releases"], ["8.1.10"])
        self.assertEqual(inventory.ffmpeg_release_review("8.1.10", self.baseline)["status"], "matches_branch")
        self.assertEqual(inventory.ffmpeg_release_review("8.1.11", self.baseline)["status"], "newer_than_catalog")
        archived = inventory.ffmpeg_release_review("4.3.8", self.baseline)
        self.assertEqual(archived["status"], "behind_branch")
        self.assertIn("archive", archived["summary"])

    def test_custom_versions_and_unknown_branch_remain_unassessed(self):
        for token in ("8.1.10-rc1", "N-108880-g2701b6+site", "7.2.1-site", "8.1.1-22-gabcd"):
            self.assertEqual(inventory.ffmpeg_release_review(token, self.baseline)["status"], "unrecognized_build")
        self.assertEqual(inventory.ffmpeg_release_review("8.0.1", self.baseline)["status"], "no_baseline")
        self.assertEqual(inventory.ffmpeg_release_review("8.1", None)["status"], "no_baseline")

    def test_invalid_branch_data_is_rejected(self):
        for release in ("8.1.11", "9.0", "development"):
            data = copy.deepcopy(self.baseline)
            data["branches"]["8.1"]["security_fixes"][release] = ["CVE-2026-12345"]
            with self.assertRaises(ValueError):
                inventory.validate_ffmpeg_releases(data)
