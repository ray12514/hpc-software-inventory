import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "install_matlab.py"
SIMULINK_LIBRARY = Path("toolbox/simulink/blocks/library/simulink.slx")


def fake_command(path, fixture, role):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!{}\nimport runpy\nrunpy.run_path({!r})['fake_vendor']({!r}, {!r})\n"
                    .format(sys.executable, str(Path(__file__).resolve()), str(fixture), role))
    path.chmod(0o755)


def fake_vendor(fixture, role):
    """Provide only the vendor command interface. The real CLI handles all publication."""
    base = Path(fixture)
    event = {"role": role}
    with (base / "calls").open("a") as events:
        if role == "install":
            assert sys.argv[1] == "-inputFile"
            response = Path(sys.argv[2])
            lines = [s.strip() for s in response.read_text().splitlines() if s.strip() and not s.startswith("#")]
            props = dict(s.split("=", 1) for s in lines if "=" in s)
            products = [s for s in lines if s.startswith("product.")]
            prefix = Path(props["destinationFolder"])
            event.update(response=str(response), mode=stat.S_IMODE(response.stat().st_mode), products=products,
                         destination=str(prefix), license_file=props["licensePath"],
                         key_matches=props["fileInstallationKey"] == (base / "vendor key").read_text().strip(),
                         accepted=props["agreeToLicense"])
            fake_command(prefix / "bin/matlab", base, "matlab")
            if (("product.Simulink" in products and not (base / "missing-simulink").exists())
                    or (base / "unexpected-simulink").exists()):
                marker = prefix / SIMULINK_LIBRARY
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_bytes(b"Simulink fixture")
        elif role == "update":
            assert sys.argv[1] == "--destination"
            event["destination"] = sys.argv[2]
        else:
            assert sys.argv[1] == "-batch"
            event["expression"] = sys.argv[2]
            event["expected_update"] = os.environ.get("HPC_MATLAB_EXPECT_UPDATE")
        events.write(json.dumps(event) + "\n")
    if (base / ("fail-" + role)).exists():
        if role == "install":
            print("Vendor echoed " + props["fileInstallationKey"])
        sys.exit(37)
    if role == "matlab" and not (base / "missing-verify-response").exists():
        print("HPC_MATLAB_VERIFY_OK")


class MatlabInstallTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.media = self.base / "installer media"
        fake_command(self.media / "install", self.base, "install")
        (self.media / "archives").mkdir()
        (self.media / "installer_input.txt").write_text(
            "#destinationFolder=\n#fileInstallationKey=\n#agreeToLicense=\n#licensePath=\n#outputFile=\n"
            "#product.MATLAB\n#product.Simulink\n#product.Signal_Processing_Toolbox\n")
        self.fik = self.base / "vendor key"
        self.fik.write_text("11111-22222-33333-44444\n")
        self.fik.chmod(0o600)
        self.license = self.base / "client license.dat"
        self.license.write_text("SERVER licenses.example 000000000000 27000\nUSE_SERVER\n")
        self.public = self.base / "module tree"
        self.link = self.public / "matlab" / "R2024a"
        self.update = self.base / "offline update"
        fake_command(self.update / "bin/glnxa64/MathWorksUpdateInstaller.sh", self.base, "update")

    def prefix(self, build):
        return self.base / "shared installs" / build

    def modulefile(self, build):
        return self.base / "deployment modules" / build

    def invoke(self, build, mode="--without-simulink", extra=(), success=True, env=None):
        command = [sys.executable, str(INSTALLER), "--media", str(self.media), "--release", "R2024a",
                   "--prefix", str(self.prefix(build)), "--module-root", str(self.public),
                   "--modulefile", str(self.modulefile(build)), "--fik-file", str(self.fik),
                   "--license-file", str(self.license), "--accept-license"]
        if mode:
            command.append(mode)
        command.extend(extra)
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, timeout=20, env=env)
        self.assertNotIn(self.fik.read_text().strip(), result.stdout)
        self.assertEqual(result.returncode == 0, success, result.stdout)

    def events(self, role):
        log = self.base / "calls"
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return [call for call in calls if call["role"] == role]

    def test_products_update_private_input_and_idempotent_rerun(self):
        build = "R2024a-u6"
        extra = ("--product", "Signal_Processing_Toolbox", "--update-package", str(self.update),
                 "--expect-update", "6")
        self.invoke(build, extra=extra)
        self.assertTrue(self.link.is_symlink())
        self.assertEqual(self.link.resolve(), self.modulefile(build))
        self.assertTrue(os.access(str(self.modulefile(build)), os.R_OK))
        self.assertTrue(self.modulefile(build).stat().st_mode & stat.S_IROTH)
        self.assertFalse(self.modulefile(build).stat().st_mode & stat.S_IWOTH)
        original = self.modulefile(build).read_bytes()
        self.invoke(build, extra=extra)
        first, = self.events("install")
        self.assertEqual(set(first["products"]), {"product.MATLAB", "product.Signal_Processing_Toolbox"})
        self.assertTrue(first["key_matches"])
        self.assertEqual(first["accepted"], "yes")
        self.assertEqual(first["license_file"], str(self.license))
        self.assertEqual(first["destination"], str(self.prefix(build)))
        self.assertEqual(first["mode"], 0o600)
        self.assertFalse(Path(first["response"]).exists())
        update, = self.events("update")
        self.assertEqual(update["destination"], str(self.prefix(build)))
        verify = self.events("matlab")
        self.assertTrue(verify)
        for token in ("matlabroot", "Simulink", "ver", "matlabRelease", "HPC_MATLAB_EXPECT_UPDATE"):
            self.assertIn(token, verify[0]["expression"])
        self.assertEqual(verify[0]["expected_update"], "6")
        self.assertEqual(original, self.modulefile(build).read_bytes())

    def test_switch_preserves_old_module_and_verifies_simulink(self):
        self.invoke("R2024a-u5")
        first_module = self.link.read_bytes()
        self.invoke("R2024a-u6", mode=None)
        self.assertEqual(self.link.resolve(), self.modulefile("R2024a-u6"))
        self.assertEqual(self.modulefile("R2024a-u5").read_bytes(), first_module)
        self.assertTrue((self.prefix("R2024a-u6") / SIMULINK_LIBRARY).is_file())
        self.assertEqual(set(self.events("install")[1]["products"]), {"product.MATLAB", "product.Simulink"})

    @unittest.skipUnless(shutil.which("tclsh"), "Tcl interpreter unavailable")
    def test_published_tcl_resolves_the_installed_bin_with_special_path_characters(self):
        build = "R2024a with spaces $name [x]"
        self.invoke(build)
        reader = self.base / "read-module.tcl"
        reader.write_text('proc module-whatis {args} {}\nproc conflict {args} {}\nproc setenv {args} {}\n'
                          'proc module-info {args} {return 1}\n'
                          'proc prepend-path {name value} {if {$name eq "PATH"} {puts $value}}\n'
                          'source [lindex $argv 0]\n')
        result = subprocess.run(["tclsh", str(reader), str(self.link)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True, check=True)
        self.assertEqual(result.stdout.strip(), str(self.prefix(build) / "bin"))
        self.assertIn("installed without Simulink", result.stderr)

    def test_verification_and_update_failures_leave_existing_release_in_place(self):
        self.invoke("working")
        for stage in ("install", "update", "matlab"):
            failure = self.base / ("fail-" + stage)
            with self.subTest(stage=stage):
                failure.touch()
                candidate = "failed " + stage
                self.invoke(candidate, extra=("--update-package", str(self.update)), success=False)
                self.assertEqual(self.link.resolve(), self.modulefile("working"))
                self.assertFalse(self.modulefile(candidate).exists())
                failure.unlink()
        silent = self.base / "missing-verify-response"
        silent.touch()
        self.invoke("silent wrapper", success=False)
        self.assertEqual(self.link.resolve(), self.modulefile("working"))
        silent.unlink()
        (self.base / "unexpected-simulink").touch()
        self.invoke("with stale files", success=False)
        self.assertEqual(self.link.resolve(), self.modulefile("working"))

    def test_reject_conflicting_product_and_regular_public_path(self):
        self.invoke("conflicting", extra=("--product", "Simulink"), success=False)
        self.invoke("unavailable", extra=("--product", "Unavailable_Toolbox"), success=False)
        self.assertFalse(self.events("install"))
        self.link.parent.mkdir(parents=True, exist_ok=True)
        self.link.write_text("existing site modulefile")
        self.invoke("blocked", success=False)
        self.assertFalse(self.link.is_symlink())
        self.assertEqual(self.link.read_text(), "existing site modulefile")

    def test_reverify_after_transient_failure_and_reject_missing_requested_simulink(self):
        fail = self.base / "fail-matlab"
        fail.touch()
        self.invoke("candidate", success=False)
        self.assertFalse(self.link.is_symlink())
        fail.unlink()
        self.invoke("candidate")
        self.assertEqual(len(self.events("install")), 1)
        self.assertEqual(len(self.events("matlab")), 2)
        self.assertEqual(self.link.resolve(), self.modulefile("candidate"))
        (self.base / "missing-simulink").touch()
        self.invoke("missing product", "--with-simulink", success=False)
        self.assertEqual(self.link.resolve(), self.modulefile("candidate"))
        self.assertFalse(self.modulefile("missing product").exists())

    def test_slurm_verifies_simulink_on_compute_before_publication(self):
        sbatch = self.base / "sbatch"
        sbatch.write_text('#!/bin/sh\nset -eu\ntest "$1" = --wait\n'
                          'test "$2" = --export=ALL\nexec bash "$3"\n')
        sbatch.chmod(0o755)
        job = self.base / "site.sbatch"
        job.write_text('''#!/bin/bash
set -eu
module() {
    case "$1" in
        use) test "$2" = "$HPC_SMOKE_MODULE_ROOT" ;;
        load)
            test "$2" = matlab/R2024a
            test -f "$HPC_SMOKE_MODULE_ROOT/$2"
            export PATH="$(dirname "$HPC_SMOKE_EXE"):$PATH"
            ;;
    esac
}
source "$HPC_SMOKE_CHECK"
''')
        self.invoke("slurm", "--with-simulink", extra=("--slurm-smoke", str(job)),
                    env=dict(os.environ, PATH=str(self.base) + os.pathsep + os.environ["PATH"]))
        verify, = self.events("matlab")
        self.assertIn("license('checkout','Simulink')", verify["expression"])
        self.assertEqual(self.link.resolve(), self.modulefile("slurm"))

    def test_stage_only_creates_private_module_and_resumes_without_reinstalling(self):
        self.invoke("working")
        build = "pilot"
        failure = self.base / "fail-matlab"
        failure.touch()
        self.invoke(build, extra=("--stage-only",))
        stage = self.prefix(build) / ".hpc-pilot-modules"
        self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
        link = stage / "matlab/R2024a"
        self.assertTrue(link.is_symlink())
        self.assertIn(str(self.prefix(build) / "bin"), link.read_text())
        self.assertFalse(self.modulefile(build).exists())
        self.assertEqual([event["role"] for event in self.events("matlab")], ["matlab"])
        self.assertEqual(self.link.resolve(), self.modulefile("working"))

        failure.unlink()
        self.invoke(build)
        self.assertEqual(len(self.events("install")), 2)
        self.assertEqual(self.link.resolve(), self.modulefile(build))
