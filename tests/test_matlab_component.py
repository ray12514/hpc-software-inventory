from pathlib import Path
import hashlib
import sys
import tempfile
import unittest
from unittest import mock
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
        target = self.root / "lib-data.slx"
        self.write_library(target)
        self.marker.symlink_to(target)
        current = self.base / "current"
        current.symlink_to(self.root, target_is_directory=True)
        metadata, = inventory.matlab_metadata_candidates([current])
        self.assertEqual(metadata["components"]["simulink"], "present")
        evidence = metadata["component_evidence"]["simulink"]
        self.assertEqual(evidence["path"], str(current / self.marker_path))
        self.assertEqual(evidence["realpath"], str(target.resolve()))
        self.assertEqual(evidence["status"], "verified")
        for path, dest in ((self.base.resolve() / "current", self.root),
                           (self.marker.parent.resolve() / self.marker.name, target)):
            self.assertIn({"path": str(path), "target": str(dest)}, evidence["symlink_chain"])

    def test_incomplete_and_invalid_library_status(self):
        def check(status):
            metadata, = inventory.matlab_metadata_candidates([self.root])
            self.assertEqual(metadata["components"]["simulink"], "unknown")
            evidence = metadata["component_evidence"]["simulink"]
            self.assertEqual(evidence["status"], status)
            self.assertEqual(evidence["path"], str(self.marker))
            self.assertTrue(evidence["reason"])
            return evidence
        self.assertFalse(check("missing").get("realpath"))
        self.marker.symlink_to("missing.slx")
        self.assertFalse(check("dangling").get("realpath"))
        self.marker.unlink()
        self.marker.symlink_to(self.marker.name)
        self.assertFalse(check("symlink_loop").get("realpath"))
        self.marker.unlink()
        self.marker.write_bytes(b"x")
        self.assertEqual(check("invalid")["realpath"], str(self.marker.resolve()))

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
        with mock.patch("zipfile.ZipFile", side_effect=AssertionError("external model opened")):
            metadata, = inventory.matlab_metadata_candidates([self.root])
            self.assertEqual(metadata["components"]["simulink"], "unknown")
            evidence = metadata["component_evidence"]["simulink"]
            self.assertEqual(evidence["status"], "outside_root")
            self.assertEqual(evidence["realpath"], str(external.resolve()))
        self.marker.unlink()
        self.write_library(self.marker)
        external_metadata = self.base / "outside.xml"
        self.metadata.rename(external_metadata)
        self.metadata.symlink_to(external_metadata)
        with mock.patch("inventory.ET.fromstring", side_effect=AssertionError("external XML parsed")):
            self.assertEqual(inventory.matlab_metadata_candidates([self.root]), [])

    def assess(self, metadata):
        rule = {"id": "EXAMPLE", "source": "https://example.org", "action": "Upgrade.",
                "component": "simulink", "before_release": "R2026b"}
        other = dict(rule, id="OTHER")
        del other["component"]
        record = {"product_metadata": metadata, "install_roots": [inventory.file_info(self.root, False)]}
        maintenance = {"update_evidence": None, "maintenance_status": "installed_update_unknown"}
        findings = inventory.security_assessment(record, {"advisories": [rule, other]},
                                                 "older_release", maintenance, "linux")["security_findings"]
        self.assertNotIn("component_evidence", findings[1])
        return findings[0]

    def test_component_evidence_and_historical_snapshot(self):
        self.write_library(self.marker)
        metadata, = inventory.matlab_metadata_candidates([self.root])
        self.assertEqual(metadata["file"]["sha256"], hashlib.sha256(self.metadata.read_bytes()).hexdigest())
        self.marker.unlink()
        finding = self.assess(metadata)
        self.assertEqual(finding["status"], "affected")
        self.assertEqual(finding["component_evidence"], metadata["component_evidence"]["simulink"])
        del metadata["component_evidence"]
        self.assertEqual(self.assess(metadata)["status"], "review_required")
        for key in ("symlink_trace_status", "symlink_chain"):
            del metadata["file"][key]
        historical = self.assess(metadata)
        self.assertEqual(historical["status"], "affected")
        self.assertEqual(historical["component"], "simulink")
        self.assertNotIn("component_evidence", historical)
        del metadata["components"]
        self.assertEqual(self.assess(metadata)["status"], "review_required")

    def test_mismatched_or_unverified_marker_is_not_promoted(self):
        metadata, = inventory.matlab_metadata_candidates([self.root])
        self.assertEqual(self.assess(metadata)["component_evidence"]["status"], "missing")
        metadata["components"]["simulink"] = "present"
        self.assertEqual(self.assess(metadata)["status"], "review_required")
        marker = metadata["component_evidence"]["simulink"]
        marker.update(status="verified", realpath=str(self.base / "elsewhere.slx"), symlink_trace_status="complete")
        finding = self.assess(metadata)
        self.assertEqual(finding["status"], "review_required")
        self.assertNotIn("component_evidence", finding)

    def test_metadata_link_within_same_root(self):
        self.write_library(self.marker)
        data = self.root / "release.xml"
        self.metadata.rename(data)
        self.metadata.symlink_to(data)
        record, = inventory.matlab_metadata_candidates([self.root])
        self.assertEqual(record["file"]["realpath"], str(data.resolve()))
        self.assertEqual(self.assess(record)["status"], "affected")

    def test_nested_release_metadata_reports_link_without_using_contents(self):
        nested = self.root / "other-release"
        nested.mkdir()
        target = nested / "VersionInfo.xml"
        self.metadata.rename(target)
        self.metadata.symlink_to(target)
        unresolved = []
        with mock.patch("inventory.ET.fromstring", side_effect=AssertionError("nested release metadata parsed")):
            self.assertEqual(inventory.matlab_metadata_candidates([self.root], unresolved), [])
        self.assertEqual(unresolved[0]["realpath"], str(target.resolve()))
        self.assertEqual(unresolved[0]["validation_status"], "outside_install_directory")
        self.assertNotIn("sha256", unresolved[0])

    def test_marker_link_inside_different_nested_installation(self):
        nested = self.root / "archived-release"
        target = nested / self.marker_path
        target.parent.mkdir(parents=True)
        (nested / "VersionInfo.xml").write_text("<root><release>R2024b</release></root>")
        self.write_library(target)
        self.marker.symlink_to(target)
        with mock.patch("zipfile.ZipFile", side_effect=AssertionError("nested installation's model opened")):
            metadata, = inventory.matlab_metadata_candidates([self.root])
        self.assertEqual(metadata["components"]["simulink"], "unknown")
        self.assertEqual(metadata["component_evidence"]["simulink"]["status"], "invalid")
        self.assertEqual(self.assess(metadata)["status"], "review_required")

    def test_dangling_or_looping_metadata_does_not_produce_a_candidate(self):
        self.write_library(self.marker)
        self.metadata.unlink()
        with mock.patch("zipfile.ZipFile", side_effect=AssertionError("unbound library inspected")):
            for target in ("absent", self.metadata.name):
                self.metadata.symlink_to(target)
                self.assertEqual(inventory.matlab_metadata_candidates([self.root]), [])
                self.metadata.unlink()


if __name__ == "__main__":
    unittest.main()
