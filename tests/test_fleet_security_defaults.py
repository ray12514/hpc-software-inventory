import contextlib
import csv
import hashlib
import io
import json
import shlex
import shutil
import sys
import unittest
from unittest.mock import patch

import test_inventory as fixtures

inv = fixtures.inv


class FleetSecurityDefaultsTest(unittest.TestCase):
    def test_routine_scans_and_opt_in_audits(self):
        parser = inv.parser()
        for command in ("collect", "fleet"):
            base = [command, "--out", "unused"]
            for extra, full, grype in (([], False, False), (["--resolve"], False, False),
                                       (["--bundled-libs"], True, False), (["--component-cves"], True, True),
                                       (["--component-cves", "--bundled-libs", "--resolve"], True, True)):
                args = parser.parse_args(base + extra)
                self.assertTrue(args.resolve)
                self.assertEqual((args.bundled_libs, args.component_cves), (full, grype))
                self.assertIsNone(args.host_timeout)
                opts = inv.fleet_scan_options(args)
                self.assertEqual(opts["bundle_timeout"], 300 if full else 15)
                self.assertEqual(opts["ffmpeg_only"], not full)
                override = parser.parse_args(base + ["--bundle-timeout", "9"] + extra)
                self.assertEqual(inv.fleet_scan_options(override)["bundle_timeout"], 9)
            args = parser.parse_args(base + ["--discovery-only", "--host-timeout", "42"])
            self.assertFalse(args.resolve or args.bundled_libs or args.component_cves)
            self.assertEqual(args.host_timeout, 42)
        local = parser.parse_args(["local", "--system", "radar", "--out", "unused", "--bundled-libs"])
        self.assertTrue(local.bundled_libs)
        self.assertFalse(local.resolve or local.component_cves)
        self.assertEqual(local.bundle_timeout, 60)

    def test_routine_fleet_command_scans_real_install_and_writes_new_digest_after_replacement(self):
        fixture = fixtures.InventoryTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = fixture.root / "systems.json"
        config.write_text(json.dumps({"systems": {"radar": {"transport": "local", "module_init": str(fixture.init)}}}))
        out = fixture.root / "report"
        library = fixture.tec / "bin" / "libavcodec.so.62"
        command = ["inventory.py", "fleet", "--systems", str(config), "--out", str(out)]
        for content in (b"original site library", b"site replacement"):
            library.write_bytes(content)
            terminal = io.StringIO()
            with patch.object(sys, "argv", command), contextlib.redirect_stdout(terminal), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    patch.object(inv, "scan_component_cves") as scanner, \
                    patch.object(inv, "scan_bundled_libraries", wraps=inv.scan_bundled_libraries) as native_scan:
                self.assertEqual(inv.main(), 0)
            scanner.assert_not_called()
            self.assertEqual(native_scan.call_count, 1)
            self.assertEqual(native_scan.call_args[0][0], str(fixture.tec.resolve()))
            self.assertTrue(native_scan.call_args[1]["ffmpeg_only"])
            snap, = json.loads((out / "snapshot.json").read_text())["snapshots"]
            self.assertTrue(snap["resolution_enabled"])
            self.assertEqual(snap["library_scan_scope"], "tecplot_ffmpeg")
            self.assertFalse(snap["component_cves_requested"])
            self.assertTrue(any(r.get("product_metadata", {}).get("component_evidence", {}).get("simulink")
                                for r in snap["applications"]["matlab"]["records"]))
            with (out / "bundled-libraries.csv").open() as manifest:
                row, = [r for r in csv.DictReader(manifest) if r["path"] == str(library.resolve())]
            self.assertEqual(row["sha256"], hashlib.sha256(content).hexdigest())
            self.assertIn("radar", terminal.getvalue())
            self.assertIn("radar", (out / "report.md").read_text())
        with patch.object(sys, "argv", command + ["--discovery-only"]), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()), patch.object(inv, "scan_bundled_libraries") as scan:
            self.assertEqual(inv.main(), 0)
        scan.assert_not_called()
        snap, = json.loads((out / "snapshot.json").read_text())["snapshots"]
        self.assertFalse(snap["resolution_enabled"] or snap.get("component_cves_requested"))

    def test_failed_ssh_host_preserves_requested_security_coverage(self):
        args = inv.parser().parse_args(["fleet", "--batch", "--out", "unused"])
        with patch.object(inv, "stream_ssh", return_value=(255, [], b"Host key verification failed.", "")), \
                patch.object(inv, "remote_probe_command", wraps=inv.remote_probe_command) as command, \
                contextlib.redirect_stderr(io.StringIO()):
            snapshot = inv.remote("radar", {"host": "radar"}, {}, args)
        self.assertNotEqual(snapshot["status"], "ok")
        self.assertTrue(snapshot["bundled_libraries_requested"])
        self.assertFalse(snapshot["component_cves_requested"])
        self.assertEqual(snapshot["library_scan_scope"], "tecplot_ffmpeg")
        config = command.call_args[0][0]
        self.assertTrue(config["resolve"] and config["ffmpeg_only"])
        self.assertFalse(config["bundled_libs"] or config["component_cves"])
        self.assertEqual(config["bundle_timeout"], 15)

    def test_runtime_search_uses_in_root_module_paths_and_observed_aliases(self):
        root = "/shared/tec/2026"
        record = {"install_roots": [{"path": "/apps/tec-current", "realpath": root}],
                  "resolution": {"ld_library_path": ["/apps/tec-current/site-codecs", root + "/site-codecs",
                                                     root + "/../external", "/apps/tec-current-other/lib"],
                                 "executables": [{"realpath": root + "/bin.linux/tec360"},
                                                 {"realpath": root + "/other/bin/unused", "evidence": "preexisting_path"}]}}
        self.assertEqual(inv.tecplot_runtime_dirs(root, record), (root + "/bin.linux", root + "/site-codecs"))

    def test_only_distinct_recognized_stages_extend_the_automatic_timeout(self):
        def result(next_stage, hard_limit=None):
            script = ("echo " + inv.STAGE + "started\nsleep .4\necho " + inv.STAGE + next_stage
                      + "\nsleep .4\n")
            with contextlib.redirect_stderr(io.StringIO()):
                code, _, _, _ = inv.stream_ssh(["sh", "-c", script], False, hard_limit, set(), progress_timeout=0.65)
            return code
        self.assertEqual(result("avail"), 0)
        self.assertIsNone(result("started"))
        self.assertIsNone(result("unrecognized"))
        self.assertIsNone(result("avail", hard_limit=0.65))

    def test_two_real_install_roots_get_separate_scan_deadlines_in_one_module(self):
        fixture = fixtures.InventoryTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        second = fixture.root / "another-tec-install"
        shutil.copytree(str(fixture.tec), str(second))
        directive = "prepend-path PATH " + str(fixture.tec / "bin")
        fixture.init.write_text(fixture.init.read_text().replace(
            directive, directive + "\nprepend-path PATH " + str(second / "bin")))
        events = []

        def capture(stage, module=""):
            if stage.startswith(("libraries", "component_cves")):
                events.append(stage + "\t" + module)

        with patch.object(inv, "scan_component_cves", return_value={"status": "scanner_unavailable"}) as scanner:
            inv.collect("test", {"tecplot": fixture.apps["tecplot"]}, str(fixture.init),
                        component_cves=True, progress=capture)
        self.assertEqual(scanner.call_count, 2)
        self.assertEqual([event.split("\t")[0] for event in events],
                         ["libraries", "component_cves", "libraries/2", "component_cves/2"])
        script = "echo " + inv.STAGE + "started\n"
        for stage in ("load/3", "libraries/12345", "libraries/0", "component_cves/secret"):
            script += "echo " + shlex.quote(inv.STAGE + stage + "\ttecplot/2026R1") + "\n"
        for event in events:
            script += "echo " + shlex.quote(inv.STAGE + event) + "\nsleep .35\n"
        feedback = io.StringIO()
        with contextlib.redirect_stderr(feedback):
            code, _, _, _ = inv.stream_ssh(["sh", "-c", script], False, None, {"tecplot"}, progress_timeout=0.65)
        self.assertEqual(code, 0)
        self.assertEqual(feedback.getvalue().count("(install root "), 2)
        self.assertEqual(feedback.getvalue().count("(install root 2)"), 2)
