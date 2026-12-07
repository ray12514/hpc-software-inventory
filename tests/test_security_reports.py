import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class SecurityReportsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dest = Path(self.temp.name)
        self.apps = {"matlab": {"display": "MATLAB", "latest_release": "R2026b", "version_scheme": "matlab"}}
        self.snap = {"system": "pilot", "status": "ok", "applications": {"matlab": {"discovery_status": "ok", "records": []}}}
        self.rows = []

    def add_module(self, name, status, findings):
        self.snap["applications"]["matlab"]["records"].append({"module": name, "availability": "visible", "show_status": "ok"})
        self.rows.append({"system": "pilot", "application": "matlab", "module": name, "availability": "visible",
                          "observed_release": "R2025b", "status": "older_release",
                          "maintenance_status": "older_reviewed_update", "latest_update_for_release": 4,
                          "security_status": status, "security_findings": findings})

    def render(self):
        with patch.object(inventory, "rows", return_value=self.rows), contextlib.redirect_stdout(io.StringIO()):
            inventory.report([self.snap], self.apps, {}, self.dest, width=160)
        return [(self.dest / ("report." + ext)).read_text() for ext in ("txt", "html", "md")]

    def test_actions_and_sources_exported_with_scope(self):
        source = "https://vendor.example/advisory"
        affected = {"id": "ADV-1", "status": "affected", "action": "Remove the confirmed installation",
                    "install_root": "/apps/matlab/retired", "source": source}
        review = {"id": "ADV-2", "status": "review_required", "action": "Verify the installed update", "source": source}
        self.add_module("matlab/old", "affected", [affected])
        self.add_module("matlab/uncertain", "review_required", [review])
        terminal, browser, markdown = self.render()
        for report in (terminal, browser, markdown):
            for text in ("ADV-1", affected["action"], affected["install_root"], "ADV-2", review["action"], source):
                self.assertIn(text, report)
        self.assertLess(terminal.index(affected["action"]), terminal.index("SYSTEM pilot"))
        self.assertIn("Release upgrade available to R2026b", terminal)
        self.assertIn("Maintenance update available for R2025b (Update 4)", terminal)
        with (self.dest / "inventory.csv").open(newline="") as csvfile:
            rows = list(csv.DictReader(csvfile))
        self.assertEqual(json.loads(rows[0]["security_findings"]), [affected])
        self.assertEqual(rows[1]["security_status"], "review_required")
        self.assertEqual(json.loads(rows[1]["security_findings"]), [review])
        assessment = json.loads((self.dest / "assessment.json").read_text())
        self.assertEqual(assessment["records"][0]["security_findings"], [affected])

    def test_coverage_without_findings_or_records(self):
        self.add_module("matlab/a", "no_match", [])
        self.add_module("matlab/b", "no_rules", [])
        for report in self.render():
            self.assertIn("No matching catalog rule", report)
            self.assertIn("No advisory rules configured", report)
        self.snap["applications"]["matlab"]["records"].clear()
        self.rows = [{"system": "pilot", "application": "matlab", "status": "not_visible"}]
        for report in self.render():
            self.assertIn("No module evidence assessed", report)

    def test_filesystem_evidence_identifies_observed_and_canonical_paths_and_immediate_targets(self):
        link = {"path": "/apps/MATLAB/stable", "target": "R2025b"}
        second = {"path": "/modules/matlab/default", "target": "../common/matlab"}
        root = "/apps/MATLAB/R2025b"
        marker = "/toolbox/simulink/blocks/library/simulink.slx"
        finding = {"id": "CVE-2026-105043", "status": "affected", "action": "Upgrade the release",
                   "source": "https://vendor.example/advisory", "component": "simulink", "install_root": root,
                   "component_evidence": {"path": link["path"] + marker, "realpath": root + marker,
                                          "status": "verified", "symlink_chain": [link]},
                   "path_evidence": [{"kind": "Installation root", "path": link["path"], "realpath": root,
                                      "symlink_chain": [link]},
                                     {"kind": "Modulefile", "path": second["path"], "realpath": "/modules/common/matlab",
                                      "symlink_chain": [second]}]}
        self.add_module("matlab/stable", "affected", [finding])
        terminal, browser, markdown = self.render()
        for report in (terminal, markdown):
            for value in ("Confirmed install root", "Observed Simulink library", "Canonical Simulink library",
                          "Verified", link["path"] + marker, root + marker, "Modulefile (observed)",
                          second["path"] + " -> " + second["target"]):
                self.assertIn(value, report)
            self.assertEqual(report.count(link["path"] + " -> " + link["target"]), 1)
        self.assertIn("/modules/matlab/default -&gt; ../common/matlab", browser)
        self.assertIn("Filesystem evidence for", markdown)
        self.assertIn("pilot", markdown.split("Filesystem evidence for")[1].splitlines()[0])
        self.assertIn("CVE-2026-105043", markdown.split("Filesystem evidence for")[1].splitlines()[0])

    def test_review_and_legacy_findings_preserve_their_uncertainty(self):
        finding = {"id": "ADV-1", "status": "review_required", "action": "Check component", "component": "simulink",
                   "source": "https://vendor.example/advisory",
                   "component_evidence": {"status": "outside_root", "reason": "The target is outside the install root.",
                                          "path": "/apps/matlab/simulink.slx", "realpath": "/outside/evidence.slx",
                                          "symlink_chain": [{"path": "/apps/matlab/simulink.slx", "target": "../foreign"}]},
                   "path_evidence": [{"kind": "MATLAB executable", "path": "/apps/bin/matlab",
                                      "realpath": "/apps/matlab/bin/matlab", "symlink_trace_status": "not_collected"}]}
        self.add_module("matlab/candidate", "review_required", [finding])
        self.add_module("matlab/legacy", "review_required", [
            {"id": "ADV-2", "status": "review_required", "action": "Verify", "source": "", "component": "simulink"}])
        for report in self.render():
            self.assertIn("Review required (outside root)", report)
            self.assertIn("Canonical library target (unverified)", report)
            self.assertIn("Recollect to capture the library path", report)
            self.assertIn("incomplete link history", report)
            self.assertNotIn("Confirmed install root", report)

    def test_paths_are_rendered_as_inert_evidence(self):
        path = "/apps/`name`/[x](javascript:alert)/<script>bad</script>\nextra"
        self.add_module("matlab/inert", "review_required", [
            {"id": "ADV-1", "source": "", "action": "Verify", "status": "review_required",
             "component_evidence": {"status": "dangling", "path": path}}])
        terminal, browser, markdown = self.render()
        self.assertNotIn("<script>bad</script>", browser)
        self.assertIn("&lt;script&gt;", browser)
        self.assertIn("`` /apps/`name`/[x](javascript:alert)/<script>bad</script>?extra ``", markdown)
        self.assertNotIn("\nextra", terminal)
