from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class SimulinkEvidenceTest(unittest.TestCase):
    marker_path = Path("toolbox/simulink/blocks/library/simulink.slx")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "R2025a"
        self.root.mkdir()
        self.metadata = self.root / "VersionInfo.xml"
        self.metadata.write_text("<root><release>R2025a</release></root>")
        self.marker = self.root / self.marker_path
        self.marker.parent.mkdir(parents=True)

    def state(self, root):
        record, = inventory.matlab_metadata_candidates([root])
        return record["components"]["simulink"]

    def write_library(self, path):
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            archive.writestr("simulink/blockdiagram.xml", "<ModelInformation/>")

    def test_known_library_in_symlinked_install_root(self):
        self.write_library(self.marker)
        current = self.base / "current"
        current.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.state(current), "present")

    def test_missing_directory_or_invalid_marker_is_unknown(self):
        self.assertEqual(self.state(self.root), "unknown")
        self.marker.mkdir()
        self.assertEqual(self.state(self.root), "unknown")
        self.marker.rmdir()
        self.marker.write_bytes(b"")
        self.assertEqual(self.state(self.root), "unknown")
        with zipfile.ZipFile(self.marker, "w") as archive:
            archive.writestr("readme.txt", "unrelated archive")
        self.assertEqual(self.state(self.root), "unknown")

    def test_differing_roots_do_not_share_evidence(self):
        second = self.base / "R2025b"
        second.mkdir()
        (second / "VersionInfo.xml").write_text("<root><release>R2025b</release></root>")
        self.write_library(self.marker)
        evidence = inventory.matlab_metadata_candidates([self.root, second])
        self.assertEqual([(r["release"], r["components"]["simulink"]) for r in evidence],
                         [("R2025a", "present"), ("R2025b", "unknown")])

    def test_external_library_or_metadata_link_is_unknown(self):
        external = self.base / "outside.slx"
        self.write_library(external)
        self.marker.symlink_to(external)
        self.assertEqual(self.state(self.root), "unknown")
        self.marker.unlink()
        self.write_library(self.marker)
        external_metadata = self.base / "outside.xml"
        self.metadata.rename(external_metadata)
        self.metadata.symlink_to(external_metadata)
        self.assertEqual(self.state(self.root), "unknown")


if __name__ == "__main__":
    unittest.main()
