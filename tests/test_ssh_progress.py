import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class SshProgressTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ssh = self.root / "ssh"
        self.args = inventory.parser().parse_args(["fleet", "--batch", "--out", "unused"])
        self.site = {"host": "test-alias", "python": sys.executable}
        self.apps = {}

    def remote(self, script, feedback=None, interpreter=sys.executable):
        self.ssh.write_text("#!" + interpreter + "\n" + script)
        self.ssh.chmod(0o755)
        self.feedback = feedback if feedback is not None else io.StringIO()
        with patch.dict(os.environ, {"PATH": str(self.root) + os.pathsep + os.environ["PATH"]}), \
                contextlib.redirect_stderr(self.feedback):
            return inventory.remote("fixture", self.site, self.apps, self.args)

    def test_reports_collection_stage_when_remote_probe_stalls(self):
        self.args.host_timeout = 1.5
        result = self.remote(
            "echo HPC_SOFTWARE_INVENTORY_STAGE:started\n"
            "echo HPC_SOFTWARE_INVENTORY_STAGE:avail\n"
            "exec sleep 10\n",
            interpreter="/bin/sh",
        )
        self.assertEqual(result["status"], "remote_collection_timeout")
        self.assertIn("Listing available modules", self.feedback.getvalue())

    def test_feedback_arrives_before_listing_finishes_in_same_ssh_session(self):
        acknowledgement = self.root / "progress-received"

        class Feedback(io.StringIO):
            def flush(self):
                if "Listing available modules" in self.getvalue():
                    acknowledgement.touch()
                super().flush()

        init = self.root / "site init's.sh"
        init.write_text(f"""
module() {{
    case "$*" in
        "-t avail")
            for attempt in 1 2 3 4 5 6 7 8 9 10; do
                [ -f '{acknowledgement}' ] && break
                sleep .1
            done
            [ -f '{acknowledgement}' ] || return 2
            printf '%s\\n' matlab/R2025a ;;
        "show matlab"|"show matlab/R2025a"|"load matlab/R2025a") return 0 ;;
        *) return 1 ;;
    esac
}}
""")
        self.site["module_init"] = str(init)
        self.apps = {"matlab": inventory.read_json(inventory.HERE / "catalog.json")["applications"]["matlab"]}
        self.args.interactive = True
        self.args.resolve = True
        self.args.login_shell = True
        calls = self.root / "calls"
        script = (
            "import os, shlex, sys\n"
            "from pathlib import Path\n"
            f"with Path({str(calls)!r}).open('a') as f: print('call', file=f)\n"
            "assert '-T' in sys.argv\n"
            "assert not any(arg.startswith(('BatchMode=', 'StrictHostKeyChecking=')) for arg in sys.argv)\n"
            "assert '-lc' in shlex.split(sys.argv[-1])\n"
            "print('banner-without-newline', end='', flush=True)\n"
            "os.execl('/bin/sh', 'sh', '-c', sys.argv[-1])\n"
        )
        result = self.remote(script, Feedback())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["transport"], "ssh")
        self.assertEqual(calls.read_text().splitlines(), ["call"])
        self.assertIn("Checking module load matlab/R2025a", self.feedback.getvalue())
        self.assertNotIn("banner-without-newline", self.feedback.getvalue())

    def test_ssh_error_and_progress_are_sanitized(self):
        result = self.remote(
            "import sys\n"
            "assert 'BatchMode=yes' in sys.argv\n"
            "print('HPC_SOFTWARE_INVENTORY_STAGE:bogus secret-fixture-token')\n"
            "print('secret-fixture-token Permission denied (publickey)', file=sys.stderr)\n"
            "sys.exit(255)\n"
        )
        self.assertEqual(result["status"], "ssh_authentication_failed")
        self.assertIn("--interactive", self.feedback.getvalue())
        self.assertNotIn("secret-fixture-token", self.feedback.getvalue() + json.dumps(result))

    def test_connection_error_shows_exact_reason_and_exit_only_in_terminal(self):
        reason = "ssh: connect to host login.cluster.test port 2222: Connection refused"
        result = self.remote(f"import sys\nprint({reason!r}, file=sys.stderr)\nsys.exit(255)\n")
        self.assertIn(reason, self.feedback.getvalue())
        self.assertIn("exit 255", self.feedback.getvalue())
        self.assertNotIn("login.cluster.test", json.dumps(result))

    def test_debug_displays_selected_openssh_lines_and_omits_private_output(self):
        self.args = inventory.parser().parse_args(["fleet", "--batch", "--out", "unused", "--ssh-debug"])
        details = [
            "debug1: Connecting to Login.Centre.test [192.0.2.5] port 2222.",
            "debug1: Authentications that can continue: publickey,keyboard-interactive",
            "/private-user-path/config: line 9: Bad configuration option: IdentityFil",
            "mux_client_request_session: session request failed: Session open refused by peer",
            "exec request failed on channel 0",
            'Authenticated to Login.Centre.test ([192.0.2.5]:2222) using "publickey".',
            "debug1: Sending command: TOKEN=private-key-material",
            "debug1: Executing proxy command: proxy --password private-key-material",
            "remote banner with private-key-material",
            "debug1: Connection established.\x1b[2Jprivate-key-material",
        ]
        script = (
            "import sys\n"
            "assert 'LogLevel=DEBUG1' in sys.argv\n"
            f"for line in {details!r}: print(line, file=sys.stderr)\n"
            "sys.exit(255)\n"
        )
        result = self.remote(script)
        shown = self.feedback.getvalue()
        for line in details[:2] + details[3:6]:
            self.assertIn(line, shown)
        self.assertIn("line 9: Bad configuration option: IdentityFil", shown)
        for value in ("private-key-material", "/private-user-path", "\x1b"):
            self.assertNotIn(value, shown)
        self.assertNotIn("Centre.test", json.dumps(result))

    def test_debug_keeps_native_interactive_stderr_and_removes_log_fifo(self):
        self.args = inventory.parser().parse_args(["fleet", "--out", "unused", "--interactive", "--ssh-debug"])
        recorded = self.root / "channel"
        script = (
            "import os, stat, sys\n"
            "from pathlib import Path\n"
            "assert 'LogLevel=DEBUG1' in sys.argv\n"
            "path = Path(sys.argv[sys.argv.index('-E') + 1])\n"
            "assert stat.S_ISFIFO(path.stat().st_mode)\n"
            "with path.open('w') as stream: print('debug1: Next authentication method: keyboard-interactive', file=stream)\n"
            f"Path({str(recorded)!r}).write_text(str(path))\n"
            "sys.exit(255)\n"
        )
        with patch.object(inventory.subprocess, "Popen", wraps=subprocess.Popen) as launch:
            self.remote(script)
        self.assertIsNone(launch.call_args[1]["stderr"])
        self.assertIn("Next authentication method: keyboard-interactive", self.feedback.getvalue())
        self.assertFalse(Path(recorded.read_text()).exists())

    def test_unknown_host_key_on_jump_in_batch(self):
        result = self.remote(
            "import sys\n"
            "assert 'StrictHostKeyChecking=yes' in sys.argv\n"
            "print('No ED25519 host key is known for [gateway.test]:2222 and you have requested strict checking.', file=sys.stderr)\n"
            "print('Host key verification failed.', file=sys.stderr)\n"
            "print('Connection closed by UNKNOWN port 65535', file=sys.stderr)\n"
            "sys.exit(255)\n"
        )
        self.assertEqual(result["status"], "ssh_host_key_unknown")
        self.assertIn("[gateway.test]:2222", self.feedback.getvalue())
        self.assertIn("ED25519", self.feedback.getvalue())
        self.assertIn("jump host", self.feedback.getvalue())
        self.assertNotIn("gateway.test", json.dumps(result))

    def test_changed_key_warning_fingerprint_and_offending_entry(self):
        fingerprint = "SHA256:" + "j" * 43
        warning = "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @"
        details = [warning, "The fingerprint for the ED25519 key sent by the remote host is",
                   fingerprint + ".", "Offending RSA key in /etc/ssh/trusted keys:217",
                   "Host key for [node.test]:2200 has changed and you have requested strict checking.",
                   "Host key verification failed.", "secret-fixture-token",
                   "Offending RSA key in /key\x1b[2Jsecret-fixture-token:4"]
        result = self.remote("import sys\n" + f"for line in {details!r}: print(line, file=sys.stderr)\nsys.exit(255)\n")
        self.assertEqual(result["status"], "ssh_host_key_changed")
        shown = self.feedback.getvalue()
        for required in ("IDENTIFICATION HAS CHANGED", fingerprint, "unverified", "/etc/ssh/trusted keys:217", "[node.test]:2200"):
            self.assertIn(required, shown)
        self.assertNotIn("secret-fixture-token", shown + json.dumps(result))
        self.assertNotIn(fingerprint, json.dumps(result))

    def test_interactive_host_key_revoked_uses_client_log_without_debug(self):
        script = (
            "import sys\n"
            "assert 'LogLevel=ERROR' in sys.argv and 'LogLevel=DEBUG1' not in sys.argv\n"
            "with open(sys.argv[sys.argv.index('-E') + 1], 'w') as log:\n"
            "    print('The RSA host key for node.test is marked as revoked.', file=log)\n"
            "    print('Host key verification failed.', file=log)\n"
            "sys.exit(255)\n"
        )
        self.args.interactive = True
        with patch.object(inventory.subprocess, "Popen", wraps=subprocess.Popen) as launch:
            result = self.remote(script)
        self.assertIsNone(launch.call_args[1]["stderr"])
        self.assertEqual(result["status"], "ssh_host_key_revoked")
        self.assertIn("node.test", self.feedback.getvalue())
        self.assertNotIn("node.test", json.dumps(result))

    def test_generic_refusal_and_failed_revocation_check_are_not_revocation(self):
        for detail in ("", "Error checking host key RSA in revoked keys file: Permission denied"):
            result = self.remote(f"import sys\nprint({detail!r}, file=sys.stderr)\nprint('Host key verification failed.', file=sys.stderr)\nsys.exit(255)\n")
            self.assertEqual(result["status"], "ssh_host_key_failed")
            self.assertIn("jump host", self.feedback.getvalue())

    def test_revocation_file_names_only_the_key_from_the_peer(self):
        peer = "SHA256:" + "H" * 43
        identity = "SHA256:" + "I" * 43
        received = ("debug1: Offering public key: /home/user/id RSA " + identity + "\n"
                    "Host key RSA " + peer + " revoked by file /etc/ssh/revoked_keys\n"
                    "Host key verification failed.\n").encode()
        status, details = inventory.ssh_host_key_issue(received)
        self.assertEqual(status, "ssh_host_key_revoked")
        self.assertTrue(any("unverified" in line and peer in line and "/etc/ssh/revoked_keys" in line for line in details))
        self.assertFalse(any(identity in line for line in details))

    def test_interactive_collection_still_runs_when_temp_storage_disallows_fifos(self):
        self.args.interactive = True
        self.args.ssh_debug = True
        payload = inventory.FRAME + json.dumps({"schema": inventory.SCHEMA, "system": "fixture",
                                                "status": "ok", "applications": {}})
        script = ("import sys\n"
                  "assert '-E' not in sys.argv and 'LogLevel=DEBUG1' not in sys.argv\n"
                  "assert not any(arg.startswith(('BatchMode=', 'StrictHostKeyChecking=')) for arg in sys.argv)\n"
                  f"print({payload!r})\n")
        with patch.object(inventory.os, "mkfifo", side_effect=PermissionError):
            result = self.remote(script)
        self.assertEqual(result["status"], "ok")
        self.assertIn("native SSH warning", self.feedback.getvalue())

    def test_startup_timeout_and_missing_remote_python_are_separate(self):
        self.args.host_timeout = 0.5
        result = self.remote("import time\ntime.sleep(10)\n")
        self.assertEqual(result["status"], "ssh_startup_timeout")
        self.args.host_timeout = 10
        result = self.remote("import sys\nsys.exit(127)\n")
        self.assertEqual(result["status"], "remote_python_unavailable")
        self.assertIn("systems.json", self.feedback.getvalue())

    def test_duplicate_frames_fail_instead_of_inventing_a_success(self):
        payload = inventory.FRAME + json.dumps({"system": "fixture", "schema": inventory.SCHEMA,
                                                "applications": {}, "status": "ok"})
        result = self.remote(f"print({payload!r})\nprint({payload!r})\n")
        self.assertEqual(result["status"], "invalid_remote_response")

    def test_returns_remote_transport_even_when_module_init_failed(self):
        payload = inventory.FRAME + json.dumps({"system": "fixture", "schema": inventory.SCHEMA,
                                                "applications": {}, "status": "module_unavailable"})
        result = self.remote(f"print({payload!r})\n")
        self.assertEqual(result["status"], "module_unavailable")
        self.assertEqual(result["transport"], "ssh")
        self.assertIn("module_init in systems.json", self.feedback.getvalue())

    def test_local_ssh_client_is_unavailable(self):
        with patch.object(inventory.subprocess, "Popen", side_effect=FileNotFoundError):
            result = self.remote("")
        self.assertEqual(result["status"], "ssh_unavailable")
        self.assertNotIn("transport", result)
