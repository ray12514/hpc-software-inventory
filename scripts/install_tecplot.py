#!/usr/bin/env python3
"""Install Tecplot 360 on Linux and publish a verified Tcl release module."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

from install_common import (absolute_path, check_module_paths, installed_build, publish_module,
                            run_slurm_smoke, stage_pilot_module, tcl_string, validate_module_target,
                            validate_slurm_script)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, help="stable Tecplot release name, e.g. 2026R1")
    for flag, help_text in (("--installer", "Tecplot 360 Linux .sh installer"),
                            ("--prefix", "fresh space-free install parent for this build"),
                            ("--modulefile", "physical Tcl modulefile outside the public module tree"),
                            ("--module-root", "public module tree containing tecplot/<release>")):
        parser.add_argument(flag, required=True, type=absolute_path, help=help_text)
    parser.add_argument("--license-server", help="optional RLM port@hostname to set in the module")
    parser.add_argument("--slurm-smoke", type=absolute_path, help="site sbatch script that runs the candidate smoke check")
    parser.add_argument("--stage-only", action="store_true", help="install files and create a private pilot module without a runtime license check")
    parser.add_argument("--accept-license", required=True, action="store_true", help="confirm acceptance of the Tecplot license terms")
    args = parser.parse_args()
    if not re.fullmatch(r"20[0-9]{2}R[12]", args.release):
        parser.error("--release must be a release name such as 2026R1")
    if any(char.isspace() for char in str(args.prefix)):
        parser.error("--prefix cannot contain whitespace with the Tecplot silent installer")
    if args.license_server:
        match = re.fullmatch(r"([0-9]{1,5})@([A-Za-z0-9][A-Za-z0-9.:-]*)", args.license_server)
        if not match or not 0 < int(match[1]) <= 65535:
            parser.error("--license-server must be an RLM port@hostname")
    return args


def install(args):
    print("Installing Tecplot 360...", flush=True)
    subprocess.run(["sh", str(args.installer), "--skip-license", "--prefix=" + str(args.prefix)],
                   cwd=str(args.installer.parent), stdin=subprocess.DEVNULL, check=True)
    find_tecplot(args.prefix)


def find_tecplot(prefix):
    root = prefix.resolve(strict=True)
    candidates = [root / "bin/tec360"] + [d / "bin/tec360" for d in root.iterdir() if d.is_dir()]
    executables = [p for p in candidates if p.is_file() and os.access(str(p), os.X_OK)
                   and root in p.resolve().parents]
    if len(executables) != 1:
        raise ValueError("Expected one installed bin/tec360 under {}. Found {}.".format(prefix, len(executables)))
    return executables[0]


def deploy(args):
    validate_module_target(args)
    if not args.stage_only:
        validate_slurm_script(args.slurm_smoke)
    if not args.installer.is_file() or not os.access(str(args.installer), os.R_OK):
        raise ValueError("Missing or unreadable Tecplot installer: " + str(args.installer))
    public = args.module_root / "tecplot" / args.release
    if os.path.lexists(public) and not public.is_symlink():
        raise ValueError("The public release already exists as a file or directory: " + str(public))
    media = args.installer.stat()
    profile = {"release": args.release, "installer": str(args.installer),
               "size": media.st_size, "mtime_ns": media.st_mtime_ns}
    with installed_build(args.prefix, "tecplot", profile, lambda: install(args)):
        exe = find_tecplot(args.prefix)
        text = ("#%Module1.0\nmodule-whatis {}\nconflict tecplot\nprepend-path PATH {}\n"
                .format(tcl_string("Tecplot 360 " + args.release), tcl_string(exe.parent)))
        env = os.environ.copy()
        if args.license_server:
            text += "setenv teclmd_LICENSE {}\n".format(tcl_string(args.license_server))
            env["teclmd_LICENSE"] = args.license_server
        check_module_paths(args.modulefile, text, public)
        if args.stage_only:
            stage_pilot_module(args, "tecplot", text)
            return
        if args.slurm_smoke:
            run_slurm_smoke(args, "tecplot", text, exe, env)
        else:
            env.pop("HPC_SMOKE_PASSED", None)
            env.update(HPC_SMOKE_APP="tecplot", HPC_SMOKE_EXE=str(exe), HPC_SMOKE_RELEASE=args.release)
            print("Verifying Tecplot in licensed batch mode...", flush=True)
            subprocess.run(["bash", str(Path(__file__).with_name("smoke_app.sh")), "--direct"],
                           env=env, stdin=subprocess.DEVNULL, check=True, timeout=180)
        publish_module(args.modulefile, text, public)
    print("Published {} -> {}".format(public, args.modulefile))
    print("Users can load tecplot/{} from {}.".format(args.release, args.module_root))


if __name__ == "__main__":
    os.umask(0o022)
    try:
        deploy(arguments())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit("Tecplot installation: " + str(error))
