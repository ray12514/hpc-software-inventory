import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class FleetConfigTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "systems.json"
        self.config.write_text(json.dumps({
            "defaults": {"username": "shared", "python": "python3.11"},
            "systems": {"a": {"host": "gateway-a"}, "b": {"host": "own@gateway-b"}}
        }))

    def cli(self, command, *args):
        argv = ["inventory.py", command, "--systems", str(self.config), *args]
        if command == "fleet":
            argv += ["--out", str(self.root / "out"), "--no-terminal"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = inventory.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def test_selected_destinations_validated_before_connecting(self):
        with patch.object(inventory, "remote", side_effect=AssertionError("unexpected SSH")):
            status, _, stderr = self.cli("fleet", "--system", "a", "--system", "gateway-b")
        self.assertEqual(status, 1)
        self.assertIn("Unknown system ID", stderr)
        self.assertIn("a, b", stderr)
        self.assertNotIn("Collecting", stderr)

    def test_offline_check_reports_effective_selected_settings(self):
        with patch.object(inventory, "remote", side_effect=AssertionError("unexpected SSH")):
            status, stdout, _ = self.cli("check-config", "--system", "b")
        self.assertEqual(status, 0)
        self.assertIn("own@gateway-b", stdout)
        self.assertIn("python3.11", stdout)
        self.assertNotIn("gateway-a", stdout)
        self.assertFalse((self.root / "out").exists())

    def test_offline_check_describes_automatic_remote_python(self):
        self.config.write_text(json.dumps({"systems": {"b": {"host": "gateway-b"}}}))
        status, stdout, _ = self.cli("check-config", "--system", "b")
        self.assertEqual(status, 0)
        self.assertIn("Python: auto (selected on the remote host)", stdout)

    def test_config_errors_name_the_file_or_setting(self):
        for content, message in [
                ('{"systems":}', "line 1"),
                ('{"systems":[{"host":"example"}]}', "systems"),
                ('{"systems":{"pilot":{"hostname":"example"}}}', "host"),
                ('{"systems":{"pilot":{"host":"-V"}}}', "host")]:
            with self.subTest(content=content), patch.object(inventory, "remote", side_effect=AssertionError("unexpected SSH")):
                self.config.write_text(content)
                status, _, stderr = self.cli("fleet")
                self.assertEqual(status, 1)
                self.assertIn(message, stderr)
                self.assertNotIn("Collecting", stderr)

    def test_empty_fleet_report_distinguishes_reachability_and_module_visibility(self):
        apps = {"matlab": {"display": "MATLAB"}, "tecplot": {"display": "Tecplot"}}
        for status, count, transport, messages in (
            ("ssh_authentication_failed", None, None, ["visibility unknown", "ssh_authentication_failed"]),
            ("module_unavailable", None, "ssh", ["Remote Python completed", "module_init"]),
            ("ok", 0, "ssh", ["Remote Python completed", "0 recognizable module names", "--login-shell"]),
            ("ok", 82, "ssh", ["Remote Python completed", "82", "no matching names", "catalog"]),
            ("ok", None, None, ["did not record the module count"]),
        ):
            with self.subTest(status=status, count=count):
                snap = inventory.failed("test-cluster", status, apps)
                if transport:
                    snap["transport"] = transport
                if count is not None:
                    snap["available_module_count"] = count
                report = inventory.terminal_report([snap], apps, {}, width=180)
                for text in ["No installations assessed", *messages]:
                    self.assertIn(text, report)

    def test_local_fleet_entry_collects_in_current_environment(self):
        init = self.root / "modules.sh"
        init.write_text('module() { if [ "$*" = "-t avail" ]; then echo "math/MATLAB/R2025b"; fi; }\n')
        self.config.write_text(json.dumps({"systems": {"pilot": {"transport": "local", "module_init": str(init)}}}))
        with patch.object(inventory, "remote", side_effect=AssertionError("unexpected SSH")):
            status, _, stderr = self.cli("fleet", "--system", "pilot")
        self.assertEqual(status, 0)
        self.assertIn("local", stderr.lower())
        snap, = inventory.read_json(self.root / "out" / "snapshot.json")["snapshots"]
        self.assertEqual(snap["transport"], "local")
        self.assertEqual(snap["available_module_count"], 1)
        self.assertEqual(snap["applications"]["matlab"]["records"][0]["module"], "math/MATLAB/R2025b")
