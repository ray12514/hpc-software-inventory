import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory
from test_bundled_libraries import elf_image


def snapshot(scan=None):
    record = {"module": "tecplot/2023R1", "show_status": "ok"}
    if scan is not None:
        record["bundled_libraries"] = [scan]
    return {"schema": inventory.SCHEMA, "system": "radar", "status": "ok",
            "applications": {"tecplot": {"discovery_status": "ok", "records": [record]}}}


class BundledFileDiffTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "tecplot-2023R1"
        self.root.mkdir()
        self.library = self.root / "video.plugin"
        self.alias = self.root / "libavutil.so"
        self.alias.symlink_to(self.library.name)
        # The nonstandard filename can only be identified from its ELF SONAME.
        self.original = elf_image().replace(b"libexample.so.1", b"libavutil.so.58")
        self.library.write_bytes(self.original)
        self.before = inventory.scan_bundled_libraries(self.root)
        self.updated = self.original + b"updated component"
        self.library.write_bytes(self.updated)
        self.after = inventory.scan_bundled_libraries(self.root)

    def test_cli_diff_lists_in_place_replacement_and_alias(self):
        before_file = self.root.parent / "before.json"
        after_file = self.root.parent / "after.json"
        output = self.root.parent / "changes.json"
        inventory.write_json(before_file, snapshot(self.before))
        inventory.write_json(after_file, snapshot(self.after))
        subprocess.check_output([sys.executable, "-B", inventory.__file__, "diff",
                                 str(before_file), str(after_file), "--out", str(output)])
        change, = json.loads(output.read_text())["changes"]
        self.assertEqual(change["status"], "evidence_changed")
        self.assertEqual(change["changed_fields"], ["bundled_file_sha256"])
        self.assertEqual(change["bundled_hash_comparison"]["compared_paths"], 2)
        for key, payload in (("before", self.original), ("after", self.updated)):
            observed = change[key]["bundled_file_sha256"]
            self.assertEqual([row["path"] for row in observed], sorted(map(str, (self.library, self.alias))))
            self.assertTrue(all(row["sha256"] == hashlib.sha256(payload).hexdigest()
                                and row["realpath"] == str(self.library) for row in observed))

    def test_partial_scan_only_compares_hashes_present_on_both_sides(self):
        partial = copy.deepcopy(self.after)
        partial["status"] = "partial"
        partial["files"] = [row for row in partial["files"] if row["path"] == str(self.library)]
        change, = inventory.diff([snapshot(self.before)], [snapshot(partial)])
        self.assertEqual(change["bundled_hash_comparison"], {"status": "partial", "before_hashed_paths": 2,
                                                             "after_hashed_paths": 1, "compared_paths": 1})
        for key in ("before", "after"):
            row, = change[key]["bundled_file_sha256"]
            self.assertEqual(row["path"], str(self.library))

    def test_full_and_targeted_scan_can_compare_only_observed_paths(self):
        self.before.pop("scope", None)  # Historical full scan.
        self.after.update(scope="tecplot_ffmpeg", searched_directories=[str(self.root)])
        change, = inventory.diff([snapshot(self.before)], [snapshot(self.after)])
        self.assertEqual(change["bundled_hash_comparison"]["status"], "partial")
        self.assertIn("bundled_file_sha256", change["changed_fields"])
        self.before.update(scope="tecplot_ffmpeg", searched_directories=[str(self.root)])
        change, = inventory.diff([snapshot(self.before)], [snapshot(self.after)])
        self.assertEqual(change["bundled_hash_comparison"]["status"], "compared")

    def test_missing_invalid_or_historical_fingerprints_do_not_indicate_replacement(self):
        for state in ("legacy", "unavailable", "missing_hash", "outside_root", "other_root"):
            with self.subTest(state=state):
                later = copy.deepcopy(self.after)
                if state == "legacy":
                    later = None
                elif state == "unavailable":
                    later["status"] = "unavailable"
                elif state == "other_root":
                    later["root"] = str(self.root.parent / "another-installation")
                else:
                    for file in later["files"]:
                        if state == "missing_hash":
                            file.pop("sha256")
                        else:
                            file["realpath"] = str(self.root.parent / "external")
                change, = inventory.diff([snapshot(self.before)], [snapshot(later)])
                self.assertEqual(change["status"], "no_observed_change")
                self.assertEqual(change["bundled_hash_comparison"]["status"], "not_comparable")
                self.assertNotIn("bundled_file_sha256", change["changed_fields"])
