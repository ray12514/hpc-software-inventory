import contextlib
import io
import json
from pathlib import Path
import shlex
import shutil
import subprocess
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

    @unittest.skipUnless(shutil.which("ssh"), "OpenSSH is unavailable")
    def test_ssh_effective_policy_matches_gateway_config_or_strict_batch(self):
        config = self.root / "ssh_config"
        config.write_text("Host ask-first\n    StrictHostKeyChecking ask\n    BatchMode no\n"
                          "Host site-managed\n    StrictHostKeyChecking yes\n    BatchMode yes\n")

        def policy(host, options):
            output = subprocess.check_output(["ssh", "-G", "-F", str(config), *options, host],
                                             stderr=subprocess.DEVNULL, universal_newlines=True)
            return {key: value for key, value in (line.split(None, 1) for line in output.splitlines() if " " in line)
                    if key in {"stricthostkeychecking", "batchmode"}}

        for host in ("ask-first", "site-managed"):
            with self.subTest(host=host):
                manual = policy(host, [])
                self.assertEqual(set(manual), {"stricthostkeychecking", "batchmode"})
                self.assertEqual(policy(host, inventory.ssh_options(interactive=True)), manual)
                self.assertEqual(policy(host, inventory.ssh_options(interactive=False)), policy("site-managed", []))

    def test_cli_uses_terminal_default_and_accepts_explicit_ssh_modes(self):
        for command in ("fleet", "check-config"):
            for tty, flags, interactive in ((True, [], True), (False, [], False),
                                           (True, ["--batch"], False), (False, ["--interactive"], True)):
                with self.subTest(command=command, tty=tty, flags=flags):
                    with patch.object(sys.stdin, "isatty", return_value=tty), \
                         patch.object(inventory, "inspect_fleet_route", wraps=inventory.inspect_fleet_route) as route, \
                         patch.object(inventory, "remote", side_effect=lambda name, site, apps, args:
                                      inventory.failed(name, "ssh_unavailable", apps)) as collect:
                        self.cli(command, "--system", "b", *flags)
                    self.assertIs(route.call_args[0][2], interactive)
                    if command == "fleet":
                        self.assertIs(collect.call_args[0][3].interactive, interactive)

    def test_offline_host_key_view_uses_actual_ssh_options_and_keeps_paths_intact(self):
        client = "/fixture/client tools/ssh"
        effective = ("hostname target.example\nuser own\nport 2222\nhostkeyalias installed-key\n"
                     "userknownhostsfile ~/.ssh/site data/%k ~/.ssh/second %h\n"
                     "globalknownhostsfile /etc/ssh/site keys\nstricthostkeychecking true\nbatchmode yes\n"
                     "proxyjump protected-hop\n"
                     "proxycommand protected-command and credentials\nknownhostscommand protected-helper\n"
                     "identityfile /private/identity\n")
        with patch.object(inventory.shutil, "which", return_value=client), \
             patch.object(inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, effective)) as probe:
            code, text, _ = self.cli("check-config", "--batch", "--system", "b")
        self.assertEqual(code, 0)
        self.assertEqual(probe.call_count, 1)
        self.assertEqual(probe.call_args[0][0], ["ssh", "-G", "-T", "-o", "ConnectTimeout=15",
                         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "own@gateway-b"])
        for item in ("Offline configuration check", client, "own@gateway-b", "HostName target.example",
                     "Primary known_hosts lookup name: installed-key", "UserKnownHostsFile: ~/.ssh/site data/%k ~/.ssh/second %h",
                     "GlobalKnownHostsFile: /etc/ssh/site keys", "ProxyJump: configured", "ProxyCommand: configured",
                     "KnownHostsCommand: configured"):
            self.assertIn(item, text)
        for private in ("protected-", "/private/identity", "[target.example]:2222"):
            self.assertNotIn(private, text)
        test_command = next(line.split("SSH test: ", 1)[1] for line in text.splitlines() if "SSH test:" in line)
        self.assertEqual(shlex.split(test_command), [client, "-T", "-o", "ConnectTimeout=15",
                         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "own@gateway-b", "true"])

    def test_default_and_nonstandard_lookup_names_and_unprintable_paths(self):
        for port, lookup in (("22", "2001:db8::7"), ("2222", "[2001:db8::7]:2222")):
            with self.subTest(port=port):
                effective = "hostname 2001:db8::7\nuser own\nport " + port + "\nuserknownhostsfile sensitive\x1b[31m\n"
                with patch.object(inventory.shutil, "which", return_value="/fixture/ssh\x1b"), \
                     patch.object(inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, effective)) as probe:
                    code, text, _ = self.cli("check-config", "--system", "b", "--interactive")
                self.assertEqual(code, 0)
                self.assertFalse(any(key.startswith(("BatchMode=", "StrictHostKeyChecking="))
                                     for key in probe.call_args[0][0]))
                self.assertIn("HostKeyAlias: unset", text)
                self.assertIn("Primary known_hosts lookup name: " + lookup + "\n", text)
                self.assertIn("UserKnownHostsFile: unavailable", text)
                self.assertNotIn("sensitive", text)
                self.assertNotIn("\x1b", text)
                self.assertNotIn("SSH test:", text)

    def test_interactive_replay_uses_effective_site_policy(self):
        effective = "hostname hpc.test\nuser own\nport 22\nstricthostkeychecking ask\nbatchmode no\n"
        with patch.object(inventory.shutil, "which", return_value="/fixture/ssh"), \
             patch.object(inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, effective)):
            code, text, _ = self.cli("check-config", "--interactive", "--system", "b")
        self.assertEqual(code, 0)
        self.assertIn("StrictHostKeyChecking: ask", text)
        self.assertIn("BatchMode: no", text)
        command = next(line.split("SSH test: ", 1)[1] for line in text.splitlines() if "SSH test:" in line)
        self.assertEqual(shlex.split(command), ["/fixture/ssh", "-T", "-o", "LogLevel=ERROR", "own@gateway-b", "true"])

    def test_fleet_debug_settings_print_once_and_stay_out_of_reports(self):
        effective = "hostname destination.invalid\nport 2200\nuser own\nuserknownhostsfile /fixture/private-host-store\n"
        with patch.object(inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, effective)) as probe, \
             patch.object(inventory, "remote", side_effect=lambda system, site, apps, args: inventory.failed(system, "ssh_host_key_failed", apps)):
            code, stdout, stderr = self.cli("fleet", "--system", "b", "--interactive", "--ssh-debug")
        self.assertEqual(code, 2)
        self.assertEqual(probe.call_count, 1)
        self.assertIn("LogLevel=DEBUG1", probe.call_args[0][0])
        self.assertFalse(any(key.startswith(("BatchMode=", "StrictHostKeyChecking="))
                             for key in probe.call_args[0][0]))
        self.assertIn("/fixture/private-host-store", stderr)
        self.assertNotIn("/fixture/private-host-store", stdout)
        for report in (self.root / "out").iterdir():
            self.assertNotIn("/fixture/private-host-store", report.read_text())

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
            ("ok", 0, "ssh", ["Remote Python completed", "0 recognizable module names", "MODULEPATH"]),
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
