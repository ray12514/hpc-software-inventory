#!/usr/bin/env python3
"""Install a shared Linux MATLAB release and publish its Tcl modulefile."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


SIMULINK_LIBRARY = Path("toolbox/simulink/blocks/library/simulink.slx")


def require_executable(path):
    if not path.is_file() or not os.access(str(path), os.X_OK):
        raise ValueError("Missing or non-executable program: {}".format(path))


def read_installation_key(path):
    if not path.is_file():
        raise ValueError("File Installation Key file does not exist: {}".format(path))
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    if len(lines) != 1 or not re.fullmatch(r"[a-zA-Z0-9-]+", lines[0].strip()):
        raise ValueError("The File Installation Key file must contain a single key on one line.")
    return lines[0].strip()


def validate_media(args):
    require_executable(args.media / "install")
    template = args.media / "installer_input.txt"
    if not template.is_file():
        raise ValueError("Missing installer_input.txt in the media directory: {}".format(args.media))
    read_installation_key(args.fik_file)
    if not args.license_file.is_file() or not os.access(str(args.license_file), os.R_OK):
        raise ValueError("The configured network license file is missing or unreadable: {}".format(args.license_file))
    if args.update_package:
        if not args.update_package.is_dir():
            raise ValueError("The update package must be an extracted directory: {}".format(args.update_package))
        if args.release >= "R2023a":
            require_executable(args.update_package / "bin/glnxa64/MathWorksUpdateInstaller.sh")
    if not all(str(p).isprintable() for p in (args.prefix, args.license_file)):
        raise ValueError("The MATLAB destination and license paths must fit on one response-file line.")
    products = ["MATLAB"]
    if args.with_simulink:
        products.append("Simulink")
    elif "Simulink" in args.product:
        raise ValueError("--product Simulink conflicts with --without-simulink.")
    for product in args.product:
        if product not in products:
            products.append(product)
    selectors = set()
    for line in template.read_text(encoding="utf-8-sig").splitlines():
        match = re.fullmatch(r"\s*#?\s*product\.([\w-]+)\s*", line)
        if match:
            selectors.add(match.group(1))
    unavailable = set(products) - selectors
    if unavailable:
        raise ValueError("Product selectors missing from {}: {}".format(template, ", ".join(sorted(unavailable))))
    return products


def vendor_diagnostics(paths, secret=""):
    """Read only the tail of the private logs. Never print a supplied key."""
    messages = []
    for path in paths:
        if path.is_file():
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - 8192))
                text = stream.read().decode("utf-8", errors="replace")
            if secret:
                text = text.replace(secret, "[redacted]")
            messages.extend(line for line in text.splitlines()[-10:] if "fileinstallationkey" not in line.lower())
    return "\n".join(messages)


def run_vendor(command, workdir, log, step, extra_logs=(), secret="", env=None):
    print(step + "...", flush=True)
    with log.open("wb") as output:
        os.fchmod(output.fileno(), 0o600)
        result = subprocess.run([str(arg) for arg in command], cwd=str(workdir), env=env,
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        diagnostics = vendor_diagnostics([log] + list(extra_logs), secret)
        raise RuntimeError("{} failed (exit {}).\n{}".format(step, result.returncode, diagnostics).rstrip())


def install_products(args, products):
    key = read_installation_key(args.fik_file)
    with tempfile.TemporaryDirectory(prefix="matlab-install-") as private_dir:
        private = Path(private_dir).resolve()
        response = private / "installer_input.txt"
        installer_log = private / "mathworks.log"
        installer_log.touch(mode=0o600)
        lines = ["destinationFolder=" + str(args.prefix), "fileInstallationKey=" + key,
                 "agreeToLicense=yes", "licensePath=" + str(args.license_file),
                 "outputFile=" + str(installer_log)] + ["product." + name for name in products]
        if args.release < "R2020a":
            lines.append("mode=silent")
        with response.open("x", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write("\n".join(lines) + "\n")
        run_vendor([args.media / "install", "-inputFile", response], args.media, private / "install.log",
                   "Installing " + ", ".join(products), extra_logs=[installer_log], secret=key)
        if args.update_package:
            if args.release >= "R2023a":
                updater = args.update_package / "bin/glnxa64/MathWorksUpdateInstaller.sh"
                command = [updater, "--destination", args.prefix]
            else:
                updater = args.prefix / "bin/glnxa64/update_installer.sh"
                command = [updater, "-updatepackage", args.update_package]
            require_executable(updater)
            run_vendor(command, updater.parent, private / "update.log", "Applying offline MATLAB update", secret=key)


def verify_install(args):
    prefix = args.prefix.resolve(strict=True)
    matlab = prefix / "bin/matlab"
    require_executable(matlab)
    marker = prefix / SIMULINK_LIBRARY
    try:
        marker.lstat()
    except FileNotFoundError:
        if args.with_simulink:
            raise RuntimeError("Simulink was requested, but its installed library is missing: {}".format(marker))
    else:
        if not args.with_simulink:
            raise RuntimeError("Simulink library remains in the requested MATLAB-only installation: {}".format(marker))
        if not marker.is_file() or prefix not in marker.resolve(strict=True).parents:
            raise RuntimeError("The Simulink library is not a file inside the installation: {}".format(marker))

    # Use environment variables for paths and values rather than interpolating them into MATLAB code.
    env = os.environ.copy()
    env.pop("MATLABPATH", None)
    env.update(HPC_MATLAB_PREFIX=str(prefix), HPC_MATLAB_RELEASE=args.release,
               HPC_MATLAB_EXPECT_UPDATE="" if args.expect_update is None else str(args.expect_update))
    commands = [
        "restoredefaultpath",
        "assert(strcmp(matlabroot,getenv('HPC_MATLAB_PREFIX')),'Unexpected MATLAB root')",
    ]
    if args.release >= "R2020b":
        commands.extend(["info=matlabRelease", "installedRelease=info.Release"])
    else:
        commands.append("installedRelease=['R' version('-release')]")
    commands.extend([
        "assert(strcmp(installedRelease,getenv('HPC_MATLAB_RELEASE')),'Unexpected MATLAB release')",
        "products=ver",
        "assert(any(strcmp({{products.Name}},'Simulink'))=={},'Unexpected Simulink selection')".format(
            "true" if args.with_simulink else "false"),
    ])
    if args.expect_update is not None:
        if args.release >= "R2020b":
            commands.append("installedUpdate=info.Update")
        else:
            commands.extend(["description=version('-description')",
                             "if isempty(description), installedUpdate=0; else, installedUpdate=sscanf(description,'Update %d'); end"])
        commands.append("assert(installedUpdate==str2double(getenv('HPC_MATLAB_EXPECT_UPDATE')),'Unexpected MATLAB update')")
    commands.append("disp('HPC_MATLAB_VERIFY_OK')")
    with tempfile.TemporaryDirectory(prefix="matlab-verify-") as private_dir:
        private = Path(private_dir)
        log = private / "verify.log"
        run_vendor([matlab, "-batch", "; ".join(commands)], private, log, "Verifying installed MATLAB", env=env)
        with log.open("rb") as out:
            if not any(line.strip() == b"HPC_MATLAB_VERIFY_OK" for line in out):
                raise RuntimeError("MATLAB exited without confirming the requested installation.")


def absolute_path(value):
    if not value or not value.isprintable():
        raise argparse.ArgumentTypeError("supply a path without control characters")
    return Path(os.path.abspath(os.path.expanduser(value)))


def arguments():
    parser = argparse.ArgumentParser(description="Install licensed MATLAB on Linux and publish a verified Tcl module.")
    parser.add_argument("--release", required=True, help="MATLAB release, e.g. R2024a")
    profile = parser.add_mutually_exclusive_group(required=True)
    profile.add_argument("--with-simulink", dest="with_simulink", action="store_true", help="install and verify Simulink")
    profile.add_argument("--without-simulink", dest="with_simulink", action="store_false", help="install and verify MATLAB without Simulink")
    for flag, description in (("--media", "complete extracted or mounted Linux installation media"),
                              ("--prefix", "fresh physical installation directory"),
                              ("--modulefile", "physical file for this build's Tcl module"),
                              ("--module-root", "public module tree containing matlab/<release>"),
                              ("--fik-file", "private file containing the release's File Installation Key"),
                              ("--license-file", "configured network license file")):
        parser.add_argument(flag, required=True, type=absolute_path, help=description)
    parser.add_argument("--accept-license", required=True, action="store_true", help="confirm acceptance of the MathWorks license terms")
    parser.add_argument("--product", action="append", default=[], help="additional licensed product identifier from the media template (repeatable)")
    parser.add_argument("--update-package", type=absolute_path, help="unpacked offline Linux update for this release")
    parser.add_argument("--expect-update", type=int, help="verify the exact installed update number before publishing")
    args = parser.parse_args()
    if not re.fullmatch(r"R20[0-9]{2}[ab]", args.release) or args.release < "R2019a":
        parser.error("--release must be R2019a or later for MATLAB batch verification")
    if args.expect_update is not None and args.expect_update < 0:
        parser.error("--expect-update must be nonnegative")
    return args


def tcl_string(value):
    return '"' + re.sub(r'([\\$"\[\]])', lambda m: "\\" + m.group(1), str(value)) + '"'


def module_text(args):
    description = "MATLAB " + args.release
    if args.expect_update is not None:
        description += " Update " + str(args.expect_update)
    description += " with Simulink" if args.with_simulink else " without Simulink"
    return ("#%Module1.0\nmodule-whatis {}\nconflict matlab\nprepend-path PATH {}\n"
            .format(tcl_string(description), tcl_string(args.prefix / "bin")))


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
        with tempfile.NamedTemporaryFile(dir=str(modulefile.parent), prefix=".matlab-module-") as temp:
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
        with tempfile.TemporaryDirectory(dir=str(public.parent), prefix=".matlab-publish-") as temp:
            link = Path(temp) / "release"
            link.symlink_to(modulefile)
            os.replace(str(link), str(public))


def deploy(args):
    products = validate_media(args)
    public = args.module_root / "matlab" / args.release
    text = module_text(args)
    check_module_paths(args.modulefile, text, public)
    if args.prefix.is_symlink():
        raise ValueError("--prefix must name a physical installation directory: " + str(args.prefix))
    args.prefix.mkdir(parents=True, exist_ok=True)
    lock = args.prefix / ".hpc-inventory-matlab.lock"
    receipt = args.prefix / ".hpc-inventory-matlab-install.json"
    if not receipt.exists() and not lock.exists() and any(args.prefix.iterdir()):
        raise ValueError("Choose a fresh --prefix. The directory already contains files: " + str(args.prefix))
    # NFS clients need a writable file descriptor for an exclusive advisory lock.
    descriptor = os.open(str(lock), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another installer is using this prefix: " + str(args.prefix))
        configuration = {"release": args.release, "products": sorted(products), "media": str(args.media),
                         "update_package": str(args.update_package) if args.update_package else None}
        if receipt.is_file() and not receipt.is_symlink():
            if json.loads(receipt.read_text(encoding="utf-8")) != configuration:
                raise ValueError("This prefix contains a different build. Supply a fresh --prefix.")
            print("Reusing the installed build and verifying it again.", flush=True)
        else:
            if any(entry != lock for entry in args.prefix.iterdir()):
                raise ValueError("The prefix contains an unmanaged or incomplete installation. "
                                 "Inspect it and use a fresh --prefix for a new install: " + str(args.prefix))
            install_products(args, products)
            # Verification and publication are retriable if licensing or module storage was unavailable.
            with tempfile.NamedTemporaryFile(dir=str(args.prefix), prefix=".matlab-receipt-", delete=False) as temp:
                temp.write(json.dumps(configuration, sort_keys=True).encode("utf-8"))
            os.replace(temp.name, str(receipt))
        verify_install(args)
        publish_module(args.modulefile, text, public)
    finally:
        os.close(descriptor)
    print("Published {} -> {}".format(public, args.modulefile))
    print("Users can load matlab/{} from {}.".format(args.release, args.module_root))


if __name__ == "__main__":
    os.umask(0o022)
    try:
        deploy(arguments())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit("MATLAB installation: " + str(error))
