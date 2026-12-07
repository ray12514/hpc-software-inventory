import contextlib
import io
import json
import os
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


class RemotePythonTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def interpreter(self, name, minor):
        path = self.root / name
        path.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = -E ]; then\n"
            "    if read -r unexpected; then exit 99; fi\n"
            f"    echo {minor}\n"
            "else\n"
            "    printf '%s\\n' \"$0\" \"$1\" \"$2\" \"$3\"\n"
            "    /bin/cat\n"
            "fi\n"
        )
        path.chmod(0o700)
        return path

    def launch(self, python=None):
        config = {"system": "example", "module_init": "/tmp/with spaces and 'quote'"}
        argv = shlex.split(inventory.remote_probe_command(config, python, login_shell=False))
        run = subprocess.run(argv, input="probe body\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True, env={"PATH": str(self.root)}, timeout=5)
        if run.returncode == 0:
            path, dash, marker, payload, body = run.stdout.splitlines()
            self.assertEqual((dash, marker, json.loads(payload), body), ("-", "_probe", config, "probe body"))
            return run.returncode, path
        return run.returncode, None

    def test_newer_path_python_wins_and_preserves_stdin(self):
        self.interpreter("python3", 6)
        self.interpreter("python3.10", 10)
        newer = self.interpreter("python3.12", 12)
        self.assertEqual(self.launch(), (0, str(newer)))

    def test_explicit_python3_and_absolute_path_override_auto_selection(self):
        older = self.interpreter("python3", 6)
        self.interpreter("python3.11", 11)
        self.assertEqual(self.launch("python3"), (0, str(older)))
        self.assertEqual(self.launch(str(older)), (0, str(older)))
        self.assertEqual(self.launch("missing"), (127, None))

    def test_missing_unsupported_and_minimum_versions(self):
        self.assertEqual(self.launch(), (127, None))
        self.interpreter("python3", 5)
        code, name = self.launch()
        self.assertEqual((code, name), (86, None))
        self.assertEqual(inventory.ssh_failure_status(code, b"", ""), "remote_python_unsupported")
        minimum = self.interpreter("python3.6", 6)
        self.assertEqual(self.launch(), (0, str(minimum)))
        self.assertEqual(self.launch("python3"), (86, None))

    def test_default_remote_login_preserves_probe_and_module_function(self):
        # Use a controlled site profile in a real noninteractive Bash login.
        # Host-wide profiles on the machine running this test can reset HOME.
        bash = shutil.which("bash")
        shim = self.root / "bash"
        profile = self.root / "profile"
        shim.write_text("#!/bin/sh\n"
                        'if [ "$1" = -lc ]; then export BASH_ENV="$TEST_LOGIN_PROFILE"; fi\n'
                        'exec ' + shlex.quote(bash) + ' --noprofile "$@"\n')
        shim.chmod(0o700)
        profile.write_text("""
unset BASH_ENV
echo 'example site welcome' >&2
read -r unused
module() { _module_raw "$@"; }
_module_raw() {
    case "$*" in
        "-t avail") printf '%s\\n' 'site/MATLAB/R2024a' 'site/Tecplot/2025R2' ;;
        show*) return 0 ;;
        *) return 1 ;;
    esac
}
""")
        config = {"system": "sample", "applications": inventory.read_json(inventory.HERE / "catalog.json")["applications"]}
        command = inventory.remote_probe_command(config, sys.executable)
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                   TEST_LOGIN_PROFILE=str(profile))
        with open(inventory.__file__, "rb") as source:
            proc = subprocess.run(shlex.split(command), stdin=source, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(b"example site welcome", proc.stderr)
        lines = proc.stdout.decode("utf8").splitlines()
        frame, = [line[len(inventory.FRAME):] for line in lines if line.startswith(inventory.FRAME)]
        snapshot = json.loads(frame)
        self.assertEqual(snapshot["available_module_count"], 2)
        self.assertEqual(snapshot["applications"]["matlab"]["records"][0]["module"], "site/MATLAB/R2024a")
        self.assertEqual(snapshot["applications"]["tecplot"]["records"][0]["module"], "site/Tecplot/2025R2")

    def test_cli_can_override_a_single_sites_startup_setting(self):
        for flags, setting, login in (([], {}, True), ([], {"login_shell": False}, False),
                                      (["--login-shell"], {"login_shell": False}, True),
                                      (["--no-login-shell"], {}, False)):
            with self.subTest(flags=flags, setting=setting):
                args = inventory.parser().parse_args(["fleet", "--out", "unused", "--batch"] + flags)
                with patch.object(inventory, "stream_ssh", return_value=(1, [], b"", "")) as run, \
                     contextlib.redirect_stderr(io.StringIO()):
                    inventory.remote("fixture", dict(setting, host="fixture"), {}, args)
                self.assertEqual("-lc" in shlex.split(run.call_args[0][0][-1]), login)

    @unittest.skipUnless(shutil.which("tcsh"), "tcsh unavailable")
    def test_tcsh_login_can_launch_probe_without_consuming_stdin(self):
        command = inventory.remote_probe_command({"site": "a name with a 'quote'"}, sys.executable)
        result = subprocess.run([shutil.which("tcsh"), "-f", "-c", command], input=b"print(1234)\n",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (0, b"1234\n"), result.stderr)

    def test_real_interpreter_reports_version_without_echoing_untrusted_text(self):
        shim = self.root / "ssh"
        shim.write_text(
            "#!/bin/sh\n"
            "for arg do command=$arg; done\n"
            "exec /bin/sh -c \"$command\"\n"
        )
        shim.chmod(0o700)
        init = self.root / "modules.sh"
        init.write_text("module() { return 0; }\n")
        args = inventory.parser().parse_args(["fleet", "--out", "unused"])
        feedback = io.StringIO()
        site = {"host": "fixture", "python": sys.executable, "module_init": str(init)}
        with patch.dict(os.environ, {"PATH": str(self.root) + os.pathsep + os.environ["PATH"]}), \
                contextlib.redirect_stderr(feedback):
            result = inventory.remote("fixture", site, {}, args)
        self.assertEqual(result["status"], "ok")
        self.assertIn("Using Python " + ".".join(str(n) for n in sys.version_info[:3]), feedback.getvalue())

        shim.write_text("#!/bin/sh\nprintf 'HPC_SOFTWARE_INVENTORY_STAGE:started\\nHPC_SOFTWARE_INVENTORY_PYTHON:3.6.8\\t/private/\\033[31minjected\\n'\n")
        feedback = io.StringIO()
        with patch.dict(os.environ, {"PATH": str(self.root) + os.pathsep + os.environ["PATH"]}), \
                contextlib.redirect_stderr(feedback):
            inventory.remote("fixture", site, {}, args)
        self.assertIn("Using Python 3.6.8", feedback.getvalue())
        self.assertNotIn("injected", feedback.getvalue())
