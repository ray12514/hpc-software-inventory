import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class SymlinkTraceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        # Exclude any operating-system alias for the temporary directory from expectations.
        self.root = Path(temporary.name).resolve()

    def test_parent_links_relative_dotdot_and_unversioned_leaf(self):
        install = self.root / "releases" / "R2025b"
        install.mkdir(parents=True)
        marker = self.root / "releases" / "marker"
        marker.write_text("product metadata")
        (self.root / "current").symlink_to("releases/R2025b")
        (self.root / "stable").symlink_to("current")
        (self.root / "metadata").symlink_to("stable/../marker")
        info = inventory.file_info(self.root / "metadata")
        self.assertEqual(info["symlink_chain"], [
            {"path": str(self.root / "metadata"), "target": "stable/../marker"},
            {"path": str(self.root / "stable"), "target": "current"},
            {"path": str(self.root / "current"), "target": "releases/R2025b"}])
        self.assertEqual(info["realpath"], str(marker))
        self.assertTrue(info["is_symlink"])
        self.assertEqual(info["link_target"], "stable/../marker")
        (install / "file").write_text("x")
        child = inventory.file_info(self.root / "stable" / "file")
        self.assertFalse(child["is_symlink"])
        self.assertEqual(child["realpath"], str(install / "file"))
        self.assertEqual(child["symlink_chain"], info["symlink_chain"][1:])

    def test_revisiting_a_directory_link_is_not_always_a_loop(self):
        (self.root / "dir").mkdir()
        (self.root / "alias").symlink_to(str(self.root / "dir"))
        info = inventory.file_info(str(self.root) + "/alias/../alias", hash_contents=False)
        self.assertEqual(info["realpath"], str(self.root / "dir"))
        self.assertEqual(info["symlink_trace_status"], "complete")
        self.assertEqual([hop["target"] for hop in info["symlink_chain"]], [str(self.root / "dir")] * 2)

    def test_incomplete_paths_retain_hops_without_asserting_canonical_root(self):
        (self.root / "exists").mkdir()
        (self.root / "alias").symlink_to("exists")
        (self.root / "broken").symlink_to("missing")
        (self.root / "a").symlink_to("b")
        (self.root / "b").symlink_to("a")
        (self.root / "regular").write_text("x")
        for name, reason, targets in (
            ("alias/absent", "missing", ["exists"]), ("broken/next", "dangling", ["missing"]),
            ("a", "loop", ["b", "a"]), ("regular/../alias", "not_directory", [])):
            with self.subTest(name=name):
                info = inventory.file_info(str(self.root) + "/" + name)
                self.assertEqual(info["symlink_trace_status"], "incomplete")
                self.assertEqual(info["symlink_trace_error"], reason)
                self.assertEqual([hop["target"] for hop in info["symlink_chain"]], targets)
                self.assertFalse(info["realpath"])
                self.assertTrue(info["unreadable"])
        self.assertEqual(inventory.file_info(self.root / "broken")["link_target"], "missing")

    def test_no_content_read_in_metadata_only_mode_and_bounded_link_chain(self):
        file = self.root / "file"
        file.write_text("site data")
        with patch("builtins.open", side_effect=AssertionError("unexpected content read")):
            info = inventory.file_info(file, hash_contents=False)
        self.assertEqual(info["symlink_chain"], [])
        self.assertEqual(info["realpath"], str(file))
        self.assertNotIn("sha256", info)
        for i in range(90):
            (self.root / str(i)).symlink_to(str(i + 1))
        info = inventory.file_info(self.root / "0")
        self.assertEqual(info["symlink_trace_error"], "limit")
        self.assertLess(len(info["symlink_chain"]), 90)
        self.assertFalse(info["realpath"])
