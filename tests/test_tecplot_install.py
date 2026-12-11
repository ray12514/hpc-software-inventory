import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


class TecplotInstallTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.installer = self.base / "tecplot installer.sh"
        self.installer.write_text("""#!/bin/sh
set -eu
test "$1" = '--skip-license'
prefix=${2#--prefix=}
mkdir -p "$prefix/360/bin"
printf '%s\n' "$prefix" >> "$CALLS"
cat > "$prefix/360/bin/tec360" <<'APP'
#!/bin/sh
set -eu
if [ "$1" = "-v" ]; then
    echo "${FAKE_VERSION:-Tecplot 360 EX 2026.1.0.117211}"
    exit
fi
test "$1" = "-b"
test "$2" = "-p"
test "$teclmd_LICENSE" = '27100@licenses.example'
grep -F '$!SAVELAYOUT "smoke.lay"' "$3"
if [ -z "${FAKE_NO_LAYOUT:-}" ]; then
    echo 'layout' > smoke.lay
fi
APP
chmod +x "$prefix/360/bin/tec360"
""")
        self.tools = self.base / "tools"
        self.tools.mkdir()
        self.sbatch = self.tools / "sbatch"
        self.sbatch.write_text('''#!/bin/bash
set -eu
test "$1" = --wait
test "$2" = --export=ALL
test "$(readlink "$PUBLIC" || true)" = "$EXPECTED_OLD"
bash "$3"
''')
        self.sbatch.chmod(0o755)
        self.site_job = self.base / "site.sbatch"
        self.site_job.write_text('''#!/bin/bash
set -eu
module() {
    case "$1" in
        use) test "$2" = "$HPC_SMOKE_MODULE_ROOT" ;;
        load)
            test "$2" = tecplot/2026R1
            test -f "$HPC_SMOKE_MODULE_ROOT/$2"
            export PATH="$(dirname "$HPC_SMOKE_EXE"):$PATH"
            ;;
    esac
}
source "$HPC_SMOKE_CHECK"
''')
        self.module_root = self.base / "modules"
        self.public = self.module_root / "tecplot/2026R1"
        self.calls = self.base / "calls"
        self.env = dict(os.environ, PATH=str(self.tools) + os.pathsep + os.environ["PATH"],
                        PUBLIC=str(self.public), CALLS=str(self.calls), EXPECTED_OLD="")

    def build(self, name, extra=(), success=True, **settings):
        prefix = self.base / "installs" / name
        modulefile = self.base / "physical" / name
        cmd = [sys.executable, str(SCRIPTS / "install_tecplot.py"), "--release", "2026R1",
               "--installer", str(self.installer), "--prefix", str(prefix), "--modulefile", str(modulefile),
               "--module-root", str(self.module_root), "--accept-license", "--license-server",
               "27100@licenses.example"]
        result = subprocess.run(cmd + list(extra), env=dict(self.env, **settings), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
        self.assertEqual(result.returncode == 0, success, result.stdout)
        return modulefile

    def test_slurm_gates_new_release_target_and_requires_the_smoke_check(self):
        first = self.build("first")
        self.assertIn("setenv teclmd_LICENSE", first.read_text())
        extra = ("--slurm-smoke", str(self.site_job))
        self.build("second", extra, success=False, EXPECTED_OLD=str(first), FAKE_NO_LAYOUT="1")
        self.assertEqual(self.public.resolve(), first)
        second = self.build("second", extra, EXPECTED_OLD=str(first))
        self.assertEqual(self.public.resolve(), second)
        self.assertTrue(first.is_file())
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)
        self.assertFalse(list(self.module_root.glob(".hpc-smoke-*")))
        self.site_job.write_text("#!/bin/bash\nexit 0\n")
        self.build("third", extra, success=False, EXPECTED_OLD=str(second))
        self.assertEqual(self.public.resolve(), second)

    def test_wrong_release_and_separate_physical_tree(self):
        self.build("wrong", success=False, FAKE_VERSION="Tecplot 360 2025 R2")
        self.assertFalse(self.public.is_symlink())
        self.build("visible", ("--modulefile", str(self.module_root / "tecplot/2026R1-m1")), success=False)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_stage_only_skips_license_checkout_and_keeps_release_link(self):
        first = self.build("first")
        second = self.build("second", ("--stage-only",), FAKE_NO_LAYOUT="1")
        staged = self.base / "installs/second/.hpc-pilot-modules/tecplot/2026R1"
        self.assertTrue(staged.is_symlink())
        self.assertIn(str(self.base / "installs/second/360/bin"), staged.read_text())
        self.assertFalse(second.exists())
        self.assertEqual(self.public.resolve(), first)
        self.build("second")
        self.assertEqual(self.public.resolve(), second)
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)
