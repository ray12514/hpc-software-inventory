"""Shared staging and Tcl publication for the Linux application installers."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile


def absolute_path(value):
    if not value or not value.isprintable():
        raise argparse.ArgumentTypeError("supply a path without control characters")
    return Path(os.path.abspath(os.path.expanduser(value)))


def tcl_string(value):
    return '"' + re.sub(r'([\\$"\[\]])', lambda m: "\\" + m.group(1), str(value)) + '"'


def check_module_paths(modulefile, text, public):
    if modulefile.parent.resolve() / modulefile.name == public.parent.resolve() / public.name:
        raise ValueError("Use different paths for the physical modulefile and public release symlink.")
    if os.path.lexists(modulefile):
        if modulefile.is_symlink() or not modulefile.is_file() or modulefile.read_bytes() != text.encode("utf-8"):
            raise ValueError("Existing physical modulefile differs. Choose a new --modulefile: " + str(modulefile))
    if os.path.lexists(public) and not public.is_symlink():
        raise ValueError("The public module name already exists as a regular file or directory: " + str(public))


def publish_module(modulefile, text, public):
    modulefile.parent.mkdir(parents=True, exist_ok=True)
    public.parent.mkdir(parents=True, exist_ok=True)
    check_module_paths(modulefile, text, public)
    if not modulefile.exists():
        # Link the finished file into place without overwriting another installer's build.
        with tempfile.NamedTemporaryFile(dir=str(modulefile.parent), prefix=".hpc-module-") as temp:
            temp.write(text.encode("utf-8"))
            temp.flush()
            os.fchmod(temp.fileno(), 0o644)
            try:
                os.link(temp.name, modulefile)
            except FileExistsError:
                check_module_paths(modulefile, text, public)
    try:
        public.symlink_to(modulefile)
    except FileExistsError:
        check_module_paths(modulefile, text, public)
        if os.readlink(str(public)) == str(modulefile):
            return
        # Rename within the public tree so module readers always see a complete link.
        with tempfile.TemporaryDirectory(dir=str(public.parent), prefix=".hpc-publish-") as temp:
            link = Path(temp) / "release"
            link.symlink_to(modulefile)
            os.replace(str(link), str(public))


def stage_pilot_module(args, app, text):
    root = args.prefix / ".hpc-pilot-modules"
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if root.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("The pilot module directory must be private and owned by the installer account: " + str(root))
    module = app + "/" + args.release
    publish_module(root / ".modulefiles" / module, text, root / module)
    print("Installed files checked. Licensed runtime verification pending.")
    print("module use " + shlex.quote(str(root)))
    print("module load " + module)
    print("Rerun without --stage-only to verify the runtime and publish the release link.")


@contextmanager
def installed_build(prefix, app, configuration, install):
    if prefix.is_symlink():
        raise ValueError("--prefix must name a physical installation directory: " + str(prefix))
    prefix.mkdir(parents=True, exist_ok=True)
    lock = prefix / ".hpc-inventory-{}.lock".format(app)
    receipt = prefix / ".hpc-inventory-{}-install.json".format(app)
    if not receipt.exists() and not lock.exists() and any(prefix.iterdir()):
        raise ValueError("Choose a fresh --prefix. The directory already contains files: " + str(prefix))
    # NFS clients need a writable file descriptor for an exclusive advisory lock.
    descriptor = os.open(str(lock), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another installer is using this prefix: " + str(prefix))
        if receipt.is_file() and not receipt.is_symlink():
            if json.loads(receipt.read_text(encoding="utf-8")) != configuration:
                raise ValueError("This prefix contains a different build. Supply a fresh --prefix.")
            print("Reusing the installed build and verifying it again.", flush=True)
        else:
            if any(entry != lock for entry in prefix.iterdir()):
                raise ValueError("The prefix contains an unmanaged or incomplete installation. "
                                 "Inspect it and use a fresh --prefix for a new install: " + str(prefix))
            install()
            # Verification and publication are retriable if licensing or module storage was unavailable.
            with tempfile.NamedTemporaryFile(dir=str(prefix), prefix=".hpc-receipt-", delete=False) as temp:
                temp.write(json.dumps(configuration, sort_keys=True).encode("utf-8"))
            os.replace(temp.name, str(receipt))
        yield
    finally:
        os.close(descriptor)


def validate_module_target(args):
    location = args.modulefile.parent.resolve() / args.modulefile.name
    public_root = args.module_root.resolve()
    if location == public_root or public_root in location.parents:
        raise ValueError("--modulefile must be outside --module-root so only release links are advertised.")


def validate_slurm_script(script):
    if script:
        if not script.is_file() or not os.access(str(script), os.R_OK):
            raise ValueError("The --slurm-smoke script is missing or unreadable: " + str(script))
        if not shutil.which("sbatch"):
            raise ValueError("The --slurm-smoke option requires sbatch on the installer host.")


def run_slurm_smoke(args, app, text, executable, env):
    args.module_root.mkdir(parents=True, exist_ok=True)
    # This private candidate tree is on the same shared filesystem as the public tree.
    # Its module has the final name, so the job exercises ordinary module loading.
    with tempfile.TemporaryDirectory(dir=str(args.module_root), prefix=".hpc-smoke-") as directory:
        stage = Path(directory)
        module = stage / app / args.release
        module.parent.mkdir()
        module.write_text(text, encoding="utf-8")
        smoke = stage / "smoke_app.sh"
        shutil.copyfile(str(Path(__file__).with_name("smoke_app.sh")), str(smoke))
        passed = stage / "passed"
        env.update(HPC_SMOKE_APP=app, HPC_SMOKE_RELEASE=args.release,
                   HPC_SMOKE_EXE=str(executable), HPC_SMOKE_MODULE_ROOT=str(stage),
                   HPC_SMOKE_MODULE=app + "/" + args.release, HPC_SMOKE_CHECK=str(smoke),
                   HPC_SMOKE_PASSED=str(passed))
        print("Waiting for Slurm smoke test for {}...".format(env["HPC_SMOKE_MODULE"]), flush=True)
        result = subprocess.run(["sbatch", "--wait", "--export=ALL", str(args.slurm_smoke)], env=env)
        if result.returncode != 0:
            raise RuntimeError("Slurm smoke test failed (exit {}). Check the job log.".format(result.returncode))
        if not passed.is_file():
            raise RuntimeError("Slurm job finished without a smoke result. Source \"$HPC_SMOKE_CHECK\" in your sbatch script.")
