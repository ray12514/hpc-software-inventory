#!/usr/bin/env python3
"""Targeted, read-only HPC application module inventory (Python 3.6+)."""
import argparse
import contextlib
import csv
import datetime as dt
import errno
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import xml.etree.ElementTree as ET

SCHEMA = 1
FRAME = "HPC_SOFTWARE_INVENTORY_JSON:"
STAGE = "HPC_SOFTWARE_INVENTORY_STAGE:"
PYTHON_INFO = "HPC_SOFTWARE_INVENTORY_PYTHON:"
SSH_IDLE_SECONDS = 300
SSH_MAX_SECONDS = 7200
PROBE_STAGES = {"started": "Remote Python started", "avail": "Listing available modules",
                "spider": "Checking the module hierarchy", "show": "Reading module definition",
                "load": "Checking module load", "libraries": "Inspecting bundled libraries",
                "ffmpeg": "Checking Tecplot FFmpeg files",
                "component_cves": "Checking packaged components with the site vulnerability database"}
HERE = Path(__file__).resolve().parent
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+/@=-]*$")
SYSTEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
MAX_FILE = 2 * 1024 * 1024
BOOTSTRAP = r'''
export LC_ALL=C
export LMOD_COLORIZE=no
export MODULES_COLOR=never
shopt -s expand_aliases
inv_init_source=inherited
if [ -n "$INV_MODULE_INIT" ]; then
    [ -f "$INV_MODULE_INIT" ] && [ -r "$INV_MODULE_INIT" ] || exit 81
    . "$INV_MODULE_INIT" || exit 82
    inv_init_source=configured
elif ! declare -F module && ! alias module && [[ ${MODULESHOME:-} = /* ]] &&
        [ -f "$MODULESHOME/init/bash" ] && [ -r "$MODULESHOME/init/bash" ]; then
    . "$MODULESHOME/init/bash" || exit 82
    inv_init_source=MODULESHOME
elif ! type module; then
    for init in /etc/profile.d/modules.sh /etc/profile.d/lmod.sh /usr/share/lmod/lmod/init/bash /usr/share/Modules/init/bash /usr/share/modules/init/bash; do
        if [ -r "$init" ]; then . "$init"; fi
        if type module >/dev/null 2>&1; then break; fi
    done
    inv_init_source=system
fi >/dev/null 2>&1
type module >/dev/null 2>&1 || exit 79
'''
AVAIL = r'''
inv_backend=unknown
if [ -n "${LMOD_CMD:-}" ] && [ -z "${MODULES_CMD:-}" ]; then
    inv_backend=Lmod
elif [ -z "${LMOD_CMD:-}" ] && [ -n "${MODULES_CMD:-}${MODULE_VERSION:-}" ]; then
    inv_backend='Environment Modules (Tcl)'
fi
printf '\0INV_MODULE_ENV\0%s\0%s\0%s\0' "$inv_backend" "$inv_init_source" "${MODULEPATH:-}"
module "$@"
'''
RESOLVE = r'''
name=$1; inv_capture_loader=$2; shift 2
inv_read_loader_path() {
    local declaration
    inv_loader_path=
    declaration=$(declare -p LD_LIBRARY_PATH 2>/dev/null) || return 0
    # A shell-local variable is invisible to an application launched here.
    case "${declaration%% LD_LIBRARY_PATH*}" in
        *x*) inv_loader_path=$LD_LIBRARY_PATH ;;
    esac
}
if [ "$inv_capture_loader" = yes ]; then
    inv_read_loader_path
    inv_loader_before=$inv_loader_path
fi
for exe in "$@"; do
    printf 'INV_BEFORE\t%s\t%s\n' "$exe" "$(type -P -- "$exe" || true)"
done
for var in $INV_ROOT_VARS; do
    printf 'INV_ROOT_BEFORE\t%s\t%s\n' "$var" "${!var-}"
done
printf 'INV_LOADED_BEFORE\t%s\n' "${LOADEDMODULES:-}"
module load "$name" >&2 || exit 80
printf 'INV_LOADED_AFTER\t%s\n' "${LOADEDMODULES:-}"
for exe in "$@"; do
    printf 'INV_AFTER\t%s\t%s\n' "$exe" "$(type -P -- "$exe" || true)"
done
for var in $INV_ROOT_VARS; do
    printf 'INV_ROOT\t%s\t%s\n' "$var" "${!var-}"
done
if [ "$inv_capture_loader" = yes ]; then
    inv_read_loader_path
    printf '\0INV_LD_LIBRARY_PATH\0%s\0%s\0' "$inv_loader_before" "$inv_loader_path"
fi
'''

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def module_call(args, init, timeout, script=None, root_vars=()):
    env = dict(os.environ, INV_MODULE_INIT=init or "", INV_ROOT_VARS=" ".join(root_vars))
    try:
        run = subprocess.run(
            ["bash", "-c", BOOTSTRAP + (script or '\nmodule "$@"'), "inventory", *args],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "timeout", ""
    except OSError:
        return "shell_error", ""
    status = {0: "ok", 79: "module_unavailable", 80: "load_failed",
              81: "module_init_unreadable", 82: "module_init_failed"}.get(run.returncode, "command_failed")
    return status, run.stdout


def valid_module_name(name):
    return bool(NAME.fullmatch(name)) and all(part not in ("", ".", "..") for part in name.split("/"))


def module_base(name, aliases):
    """Identify a root product or a categorized product followed by an optional version."""
    if not valid_module_name(name):
        return None
    parts = name.split("/")
    keys = {alias.casefold() for alias in aliases}
    matches = [i for i, part in enumerate(parts) if part.casefold() in keys]
    if len(matches) == 1:
        i = matches[0]
        if i == 0 or i >= len(parts) - 2:
            return "/".join(parts[:i + 1])
    return None


def parse_avail(output, aliases=None):
    """Parse terse Lmod/Tcl listings, preserving modulepath and alias target."""
    directory = None
    entries = {}
    for line in output.splitlines():
        line = re.sub(r"\x1b\[[0-9;:]*m", "", line).strip()
        if line.startswith("/") and line.endswith(":"):
            directory = line[:-1]
            continue
        if not line or line.startswith(("-", "Where ", "Key:", "ERROR", "WARNING")):
            continue
        # Terse output normally one token, with optional default/tag annotation.
        # Lmod module aliases use name(@target); Tcl may use name(default).
        match = re.fullmatch(r"([^\s()<>\[\]]+)((?:\s*(?:\([^()]*\)|<[^<>]*>|\[[^\[\]]*\]))*)", line)
        if not match:
            continue
        name, tags = match.groups()
        if not valid_module_name(name) or (aliases is not None and not module_base(name, aliases)):
            continue
        entry = entries.setdefault(name, {"module": name, "listed_modulepaths": [], "alias_targets": [], "availability": "visible"})
        if directory and directory not in entry["listed_modulepaths"]:
            entry["listed_modulepaths"].append(directory)
        for target in re.findall(r"\(@([^()]+)\)", tags):
            if valid_module_name(target) and target not in entry["alias_targets"]:
                entry["alias_targets"].append(target)
    return entries


def trace_path(path, result):
    """Resolve just this POSIX path and record the links actually traversed, in order."""
    chain = result["symlink_chain"]
    steps = 0

    def walk(directory, spelling, active):
        nonlocal steps
        location = "/" if os.path.isabs(spelling) else directory
        info = None  # The initial location and an already reached directory's parent are directories.
        parts = spelling.split("/")
        for index, part in enumerate(parts):
            steps += 1
            if steps > 1024:
                raise OSError(errno.ENAMETOOLONG, "Path trace limit reached")
            if info is not None and not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError(errno.ENOTDIR, "Cannot descend through a file")
            if not part or part == ".":
                continue
            if part == "..":
                location = os.path.dirname(location)
                info = None
                continue
            candidate = os.path.join(location, part)
            info = os.lstat(candidate)
            if not stat.S_ISLNK(info.st_mode):
                location = candidate
                continue
            leaf = not active and index == len(parts) - 1
            if leaf:
                result["is_symlink"] = True
            if candidate in active:
                raise OSError(errno.ELOOP, "Link points back into its own expansion")
            if len(chain) >= 40:
                raise OSError(errno.ENAMETOOLONG, "Symlink hop limit reached")
            target = os.readlink(candidate)
            chain.append({"path": candidate, "target": target})
            if leaf:
                result["link_target"] = target
            try:
                location, info = walk(location, target, active | {candidate})
            except FileNotFoundError:
                result["symlink_trace_error"] = "dangling"
                raise
        return location, info

    return walk("/" if os.path.isabs(path) else os.getcwd(), path, set())


def file_info(path, hash_contents=True):
    if not path:
        return {}
    path = str(path)
    result = {"path": path, "realpath": "", "is_symlink": False, "symlink_chain": []}
    try:
        resolved, endpoint = trace_path(path, result)
        info = os.stat(path)
        if not os.path.samestat(info, endpoint or os.stat(resolved)):
            result["symlink_trace_error"] = "changed"
            raise OSError("Path changed during collection")
    except OSError as exc:
        reasons = {errno.ENOENT: "missing", errno.ELOOP: "loop", errno.ENOTDIR: "not_directory",
                   errno.EACCES: "permission_denied", errno.EPERM: "permission_denied", errno.ENAMETOOLONG: "limit"}
        result.setdefault("symlink_trace_error", reasons.get(exc.errno, "unavailable"))
        result.update(symlink_trace_status="incomplete", unreadable=True)
        return result
    result.update(realpath=resolved, symlink_trace_status="complete", size=info.st_size, mtime_ns=info.st_mtime_ns)
    if hash_contents and stat.S_ISREG(info.st_mode) and info.st_size <= MAX_FILE:
        try:
            with open(path, "rb") as f:
                result["sha256"] = hashlib.sha256(f.read(MAX_FILE + 1)).hexdigest()
        except OSError:
            result["unreadable"] = True
    return result


def show_path(text):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("/") and line.endswith(":"):
            return line[:-1]
    return None


def show_paths(text, root_variables):
    """Extract resolved literal PATH/root directives, not arbitrary env values."""
    roots = set(root_variables)
    path_dirs, root_dirs = [], []
    for line in text.splitlines():
        lua = re.match(r'^\s*(prepend_path|append_path|setenv|pushenv)\s*\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']', line)
        if lua:
            operation, key, value = lua.groups()
        else:
            try:
                parts = shlex.split(line)
            except ValueError:
                continue
            if len(parts) < 3:
                continue
            operation, key, value = parts[:3]
        if operation not in ("prepend_path", "append_path", "prepend-path", "append-path", "setenv", "pushenv"):
            continue
        if key != "PATH" and key not in roots:
            continue
        target = path_dirs if key == "PATH" else root_dirs
        for p in value.strip("{}").split(":"):
            if p.startswith("/") and not any(c in p for c in ("$", "\x00", "\n")) and p not in target:
                target.append(p)
    return path_dirs, root_dirs


def listed_files(entry):
    paths = []
    for directory in entry["listed_modulepaths"]:
        candidate = os.path.join(directory, entry["module"])
        for path in (candidate, candidate + ".lua"):
            if os.path.isfile(path) or os.path.islink(path):
                paths.append(file_info(path))
    return paths


def executables_at(dirs, names):
    found, unresolved = [], []
    for directory in dict.fromkeys(dirs):
        for name in names:
            path = os.path.join(directory, name)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                found.append(dict(file_info(path), executable=name, evidence="module_show_path"))
            else:
                info = file_info(path, hash_contents=False)
                if info["symlink_chain"] and info.get("symlink_trace_error") in (
                    "dangling", "loop", "limit", "permission_denied", "not_directory", "changed"
                ):
                    unresolved.append(dict(info, executable=name))
    return found, unresolved


def resolve_module(name, app, init, timeout, loader_context=False):
    args = [name, "yes" if loader_context else "no", *app["executables"]]
    status, output = module_call(args, init, timeout, RESOLVE, app.get("root_variables", []))
    loader = {}
    if loader_context and status == "ok":
        prefix, marker, values = output.rpartition("\0INV_LD_LIBRARY_PATH\0")
        if marker and values.count("\0") == 2:
            output = prefix
            old, new, _ = values.split("\0", 2)
            inherited = set(re.split(r"[:;]", old))
            directories, omitted = [], False
            for directory in re.split(r"[:;]", new) if new else ():
                if (not directory.startswith("/") or "$" in directory or not directory.isprintable()
                        or len(directory) > 1024):
                    omitted = True
                elif directory not in directories:
                    if len(directories) < 64:
                        directories.append(directory)
                    else:
                        omitted = True
            loader = {"ld_library_path": directories, "ld_library_path_omitted": omitted,
                      "ld_library_path_added": [d for d in directories if d not in inherited]}
    before, after, loaded_before, loaded_after, roots, root_before = {}, {}, [], [], [], {}
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] in ("INV_BEFORE", "INV_AFTER"):
            (before if parts[0] == "INV_BEFORE" else after)[parts[1]] = parts[2]
        elif len(parts) == 3 and parts[0] == "INV_ROOT_BEFORE":
            root_before[parts[1]] = parts[2]
        elif len(parts) == 3 and parts[0] == "INV_ROOT" and parts[2].startswith("/") and parts[2] != root_before.get(parts[1]):
            roots.append(dict(file_info(parts[2]), variable=parts[1]))
        elif len(parts) == 2 and parts[0] == "INV_LOADED_BEFORE":
            loaded_before = parts[1].split(":")
        elif len(parts) == 2 and parts[0] == "INV_LOADED_AFTER":
            loaded_after = parts[1].split(":")
    result = []
    if status == "ok":
        for exe, path in after.items():
            if path.startswith("/") and os.path.isfile(path):
                changed = path != before.get(exe)
                result.append(dict(file_info(path), executable=exe,
                                   evidence="loaded_path_changed" if changed else "preexisting_path",
                                   before=before.get(exe) or None))
    base = module_base(name, app["module_names"])
    return {"status": status, "executables": result, "roots": roots if status == "ok" else [], **loader,
            "matching_loaded_labels": [m for m in loaded_after if base and
                                       (module_base(m, app["module_names"]) or "").casefold() == base.casefold()],
            "already_loaded": name in loaded_before}


def release_key(value, scheme):
    if not value:
        return None
    if scheme == "matlab":
        m = re.search(r"(?<![0-9])R?(20\d{2})([ab])(?![a-z])", value, re.I)
        if m:
            return int(m[1]), "ab".index(m[2].lower())
        # MathWorks adopted year.half numbering with 23.2 (R2023b).
        m = re.fullmatch(r"(\d{2})\.([12])(?:\.\d+)*", value)
        if m and (int(m[1]), int(m[2])) >= (23, 2):
            return 2000 + int(m[1]), int(m[2]) - 1
        return None
    if scheme == "tecplot":
        m = re.search(r"(?<![0-9])(20\d{2})[ _.-]*R[ _.-]*(\d+)", value, re.I)
        return (int(m[1]), int(m[2])) if m else None
    if scheme == "numeric":
        m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:/)?", value, re.I)
        if m:
            parts = [int(x) for x in m[1].split(".")]
            while len(parts) > 1 and parts[-1] == 0:
                parts.pop()
            return tuple(parts)
    return None


SIMULINK_LIBRARY = Path("toolbox/simulink/blocks/library/simulink.slx")


@contextlib.contextmanager
def open_observed_regular(info):
    """Bind a read to the observed path and a stable, regular file descriptor."""
    path = info["realpath"]
    endpoint = os.lstat(path)
    if not stat.S_ISREG(endpoint.st_mode):
        raise ValueError("Expected a regular file.")
    if os.path.realpath(path) != path:
        raise OSError("Physical path changed during collection.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        current = os.fstat(fd)
        if (not stat.S_ISREG(current.st_mode) or not os.path.samestat(endpoint, current)
                or current.st_size != info["size"] or current.st_mtime_ns != info["mtime_ns"]
                or os.path.realpath(info["path"]) != path or os.path.realpath(path) != path
                or not os.path.samestat(current, os.stat(info["path"]))):
            raise OSError("File changed during collection.")
        yield stream


# Static bundle inspection uses only the bytes of regular files under a product root.
BUNDLE_MAX_ENTRIES = 200000
BUNDLE_MAX_FILES = 6000
BUNDLE_MAX_RECORD_BYTES = 12 * 1024 * 1024
BUNDLE_MAX_HASH_BYTES = 512 * 1024 * 1024
BUNDLE_MAX_FILE_HASH = 256 * 1024 * 1024
BUNDLE_SHARED_NAME = re.compile(r"\.so(?:\.[^/]*)?$", re.I)
BUNDLE_FFMPEG_NAME = re.compile(
    r"^(lib(?:avcodec|avdevice|avfilter|avformat|avutil|swresample|swscale|postproc|ffmpeg))"
    r"(?:[-_.][a-z0-9_.+-]+)?\.so(?:\.[a-z0-9_.+-]+)?$", re.I)
BUNDLE_HELPER_NAME = re.compile(r"^(?:[a-z0-9]+[-_])?(ffmpeg|ffprobe|ffplay|avconv|avprobe)(?:[-.][0-9][0-9.]*)?$", re.I)
BUNDLE_FFMPEG_BANNER = re.compile(
    rb"\x00(%s|ffmpeg|ffprobe|ffplay) version n?([0-9]{1,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)"
    rb"(?=\x00| Copyright \(c\) )")
FFMPEG_RUNTIME_DIR = re.compile(
    r"(?:bin|lib(?:s|32|64|exec)?|sys(?:tem)?|runtime|helpers?|private|\.?plugins?|addons?|tools|ffmpeg|codecs?|"
    r"third[-_]?party|extern(?:al)?|linux(?:64)?|glnxa64|x86_64|amd64|aarch64)(?:[._-][\w.+-]+)?$", re.I)
FFMPEG_TEC_EXECUTABLE = re.compile(r"(?:tec360|tecplot(?:360)?)(?:[._-](?:bin|linux(?:64)?|exe))?$", re.I)
FFMPEG_MAX_ELF_PROBES = 32
FFMPEG_MAX_DIRECTORIES = 96
FFMPEG_MAX_ENTRIES = 16000
FFMPEG_VERSION_TIMEOUT = 2.0
FFMPEG_VERSION_ROOT_BUDGET = 3.0
FFMPEG_VERSION_OUTPUT_LIMIT = 32768
FFMPEG_VERSION_HELPER = re.compile(r"(?:tec(?:plot)?[-_])?ffmpeg(?:[-.][0-9]+(?:\.[0-9]+)*)?$", re.I)
FFMPEG_VERSION_TOKEN = re.compile(
    rb"^ffmpeg version ([A-Za-z0-9][A-Za-z0-9.+_:~-]{0,127})(?:[ \t]+Copyright[^\r\n]*)?\r?$", re.M)


def ffmpeg_component(name):
    """Identify a candidate by its basename. A SONAME is not an upstream release."""
    leaf = os.path.basename(name)
    match = BUNDLE_FFMPEG_NAME.fullmatch(leaf) or BUNDLE_HELPER_NAME.fullmatch(leaf)
    return match.group(1).lower() if match else ""


def elf_dynamic_metadata(stream, size):
    """Read loader metadata without executing an ELF or requiring binutils on the host."""
    import struct

    def read_at(offset, count):
        if offset < 0 or offset + count > size:
            raise ValueError("file bounds")
        stream.seek(offset)
        data = stream.read(count)
        if len(data) != count:
            raise ValueError("short read")
        return data

    result = {"status": "not_elf", "needed": [], "rpath": [], "runpath": []}
    if stream.read(4) != b"\x7fELF":
        return result
    try:
        ident = read_at(0, 16)
        if ident[4] not in (1, 2) or ident[5] not in (1, 2) or ident[6] != 1:
            result["status"] = "unsupported"
            return result
        wide = ident[4] == 2
        endian = "<" if ident[5] == 1 else ">"
        header = struct.Struct(endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
        hdr = header.unpack(read_at(16, header.size))
        object_type, phoff, phsize, phnum = hdr[0], hdr[4], hdr[8], hdr[9]
        if object_type not in (2, 3):
            result["status"] = "not_loadable"
            return result
        ph = struct.Struct(endian + ("IIQQQQQQ" if wide else "IIIIIIII"))
        dyn = struct.Struct(endian + ("qQ" if wide else "iI"))
        if phnum > 256 or phsize > 256:
            result["status"] = "limit"
            return result
        if phnum and (phsize < ph.size or phoff < 16 + header.size):
            raise ValueError("invalid program header")
        loads, dynamic = [], None
        executable = object_type == 2
        headers = read_at(phoff, phnum * phsize)
        for i in range(phnum):
            fields = ph.unpack_from(headers, i * phsize)
            kind = fields[0]
            offset, vaddr, length = (fields[2], fields[3], fields[5]) if wide else (fields[1], fields[2], fields[4])
            if kind in (1, 2) and offset + length > size:
                raise ValueError("invalid segment")
            if kind == 1:
                loads.append((vaddr, offset, length))
            elif kind == 2:
                dynamic = (offset, length)
            elif kind == 3:
                executable = True
        result["object"] = "executable" if executable else "shared"
        if dynamic is None:
            result["status"] = "ok"
            return result
        offset, length = dynamic
        if length > 65536:
            result["status"] = "limit"
            return result
        if not length or length % dyn.size:
            raise ValueError("invalid dynamic segment")
        strings, string_size, tags = None, None, []
        for tag, value in dyn.iter_unpack(read_at(offset, length)):
            if tag == 0:
                break
            if tag == 5:
                strings = value
            elif tag == 10:
                string_size = value
            elif tag in (1, 14, 15, 29):
                tags.append((tag, value))
        else:
            raise ValueError("unterminated dynamic segment")
        if len(tags) > 128:
            result["status"] = "limit"
            return result
        if tags:
            if strings is None or string_size is None:
                raise ValueError("missing string table")
            source = next((off + strings - addr for addr, off, n in loads
                           if addr <= strings and strings + string_size <= addr + n), None)
            if source is None:
                raise ValueError("unmapped string table")
            for tag, position in tags:
                if position >= string_size:
                    raise ValueError("invalid string index")
                raw = read_at(source + position, min(2048, string_size - position))
                if b"\0" not in raw:
                    raise ValueError("unterminated or oversized string")
                value = raw.split(b"\0", 1)[0].decode("utf8")
                if value and not value.isprintable():
                    raise ValueError("unprintable dynamic string")
                if tag == 14:
                    result["soname"] = value
                elif tag == 1:
                    result["needed"].append(value)
                else:
                    result["rpath" if tag == 15 else "runpath"].extend(value.split(":"))
        result["status"] = "ok"
    except (ValueError, struct.error, UnicodeError):
        result = {"status": "invalid", "needed": [], "rpath": [], "runpath": []}
    return result


def bundle_license_path(path):
    return any(re.match(r"^(?:licen[sc]e(?:s|d)?(?:[._-]|$)|licensing(?:[._-]|$))", part, re.I)
               or part.lower().endswith((".lic", ".licence", ".license", ".pem", ".key"))
               for part in Path(path).parts)


GRYPE_OUTPUT_LIMIT = 32 * 1024 * 1024
GRYPE_MATCH_LIMIT = 250


def native_package_evidence(root, files, components):
    """Join a directory SBOM's exact package evidence locations to observed native files."""
    targets = {}
    for item in files:
        if item.get("status") != "observed":
            continue
        for path in (item["path"], item["realpath"]):
            relative = os.path.relpath(path, root)
            if ".." not in relative.split(os.sep):
                targets[relative] = item["realpath"]
    packages = {}
    for component in components:
        if component["type"] == "file":
            continue
        name, version = component.get("name"), component.get("version")
        if not all(isinstance(s, str) and 0 < len(s) <= 256 and s.isprintable()
                   and s.strip().lower() not in ("", "unknown", "noassertion", "none", "n/a")
                   for s in (name, version)):
            continue
        properties = component.get("properties") or []
        locations = [p.get("value") for p in properties if re.fullmatch(r"syft:location:\d+:path", p.get("name", ""))]
        evidence = component.get("evidence") or {}
        locations.extend(o.get("location") for o in evidence.get("occurrences") or [])
        for location in locations:
            if not isinstance(location, str) or ".." in location.split("/"):
                continue
            target = targets.get(os.path.normpath(location.lstrip("/")))
            if target:
                owners = packages.setdefault(target, [])
                identity = {"name": name, "version": version}
                if len(owners) < 8 and identity not in owners:
                    owners.append(identity)
    return {"observed_files": len(set(targets.values())), "packages_by_realpath": packages}


def parse_grype_report(report, bom, root=None, files=None):
    """Extract bounded evidence. The Grype match document omits unaffected packages."""
    def text_field(value, limit=256):
        return value if isinstance(value, str) and value.isprintable() and len(value) <= limit else ""

    descriptor = report["descriptor"]
    matches = report["matches"]
    components = bom.get("components", [])
    if (descriptor.get("name") != "grype" or not isinstance(matches, list)
            or bom.get("bomFormat") != "CycloneDX" or not isinstance(components, list)):
        raise ValueError("unsupported scanner document")
    # Syft includes evidence files (e.g. Python METADATA and RECORD) in
    # CycloneDX alongside the packages they describe.
    package_count = sum(bool(c["type"] != "file" and c.get("name")) for c in components)
    db = descriptor.get("db") or {}
    database = db.get("status") if isinstance(db.get("status"), dict) else db
    provenance = {}
    for key in ("built", "schemaVersion", "checksum"):
        value = database.get(key)
        if isinstance(value, (str, int)) and text_field(str(value)):
            provenance[key] = str(value)
    if isinstance(db.get("providers"), dict):
        provenance["provider_count"] = len(db["providers"])
    rows = []
    for match in matches[:GRYPE_MATCH_LIMIT]:
        vuln, pkg = match["vulnerability"], match["artifact"]
        advisory, package = text_field(vuln.get("id")), text_field(pkg.get("name"))
        if not advisory or not package:
            raise ValueError("missing advisory or package")
        fix = vuln.get("fix") or {}
        rows.append({"id": advisory, "package": package, "version": text_field(pkg.get("version")),
                     "severity": text_field(vuln.get("severity")), "fix_state": text_field(fix.get("state")),
                     "fix_versions": [v for v in (fix.get("versions") or [])[:8] if text_field(v)],
                     "locations": [p for p in [text_field(loc.get("path"), 1024)
                                               for loc in (pkg.get("locations") or [])[:8]] if p],
                     "related_cves": [v["id"] for v in (match.get("relatedVulnerabilities") or [])[:8]
                                      if re.fullmatch(r"CVE-\d{4}-\d{4,}", text_field(v.get("id")))]})
    if rows and not package_count:
        raise ValueError("inconsistent package inventory")
    status = "candidates" if rows else ("no_matches" if package_count else "no_packages_identified")
    if database.get("valid") is False:
        status = "database_unavailable"
    elif provenance.get("provider_count") == 0:
        status = "database_empty"
    result = {"status": status, "scanner": "Grype", "scanner_version": text_field(descriptor.get("version")),
              "database": provenance, "identified_components": package_count, "match_count": len(matches),
              "omitted_matches": len(matches) - len(rows), "matches": rows}
    if files is not None:
        result["native_file_evidence"] = native_package_evidence(root, files, components)
    return result


def scan_component_cves(root, timeout, files=None):
    """Match packages in a validated product directory against the local Grype database."""
    import signal
    try:
        import resource
    except ImportError:
        return {"status": "scanner_unsupported", "scanner": "Grype"}
    binary = shutil.which("grype")
    if not binary:
        return {"status": "scanner_unavailable", "scanner": "Grype"}
    # Keep the site DB cache, without loading user/project output, VEX, proxy
    # or network configuration. All transient reports stay in a private cwd.
    root = os.path.realpath(str(root))
    binary = os.path.realpath(binary)
    if os.path.commonpath((root, binary)) == root:
        return {"status": "scanner_inside_root", "scanner": "Grype"}
    env = {k: os.environ[k] for k in ("HOME", "PATH", "XDG_CACHE_HOME", "GRYPE_DB_CACHE_DIR") if k in os.environ}
    for key in ("XDG_CACHE_HOME", "GRYPE_DB_CACHE_DIR"):
        if env.get(key):
            env[key] = os.path.abspath(os.path.expanduser(env[key]))
    env.update(GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false",
               GRYPE_EXTERNAL_SOURCES_ENABLE="false", GRYPE_EXTERNAL_SOURCES_MAVEN_SEARCH_MAVEN_UPSTREAM="false",
               SYFT_CHECK_FOR_APP_UPDATE="false", SYFT_JAVA_USE_NETWORK="false",
               SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES="false", SYFT_GOLANG_SEARCH_REMOTE_LICENSES="false",
               SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES="false")

    def bound_files():
        _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        size = GRYPE_OUTPUT_LIMIT if hard == resource.RLIM_INFINITY else min(hard, GRYPE_OUTPUT_LIMIT)
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))

    status = "scanner_failed"
    try:
        with tempfile.TemporaryDirectory(prefix="inventory-grype-") as work:
            env["TMPDIR"] = work
            cache = env.get("GRYPE_DB_CACHE_DIR") or os.path.join(
                env.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "grype", "db")
            env["GRYPE_DB_CACHE_DIR"] = cache
            work = Path(work)
            config = work / "config.yaml"
            config.write_text("{}\n")
            command = [binary, "dir:" + str(root), "--config", str(config), "-o", "json=matches.json",
                       "-o", "cyclonedx-json=packages.json"]
            # Grype passes these directory-source globs to its Syft cataloger.
            for pattern in ("**/[Ll][Ii][Cc][Ee][Nn][CcSs][Ee]*", "**/[Ll][Ii][Cc][Ee][Nn][Ss][Ii][Nn][Gg]*",
                            "**/*.[Ll][Ii][Cc]", "**/*.[Ll][Ii][Cc][Ee][Nn][CcSs][Ee]",
                            "**/*.[Pp][Ee][Mm]", "**/*.[Kk][Ee][Yy]"):
                command.extend(["--exclude", pattern, "--exclude", pattern + "/**"])
            with (work / "diagnostic").open("w+b") as diagnostic:
                with subprocess.Popen(command, cwd=str(work), env=env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=diagnostic, start_new_session=True,
                                      preexec_fn=bound_files) as proc:
                    try:
                        code = proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        return {"status": "timeout", "scanner": "Grype"}
                outputs = [work / "matches.json", work / "packages.json"]
                if (code == -signal.SIGXFSZ or any(p.exists() and p.stat().st_size >= GRYPE_OUTPUT_LIMIT
                                                    for p in outputs)):
                    status = "output_limit"
                elif code:
                    diagnostic.seek(0)
                    reason = diagnostic.read(16384).lower()
                    if b"database" in reason and any(w in reason for w in (b"invalid", b"unavailable", b"not",
                                                                            b"unable", b"old", b"load", b"exist")):
                        status = "database_unavailable"
                else:
                    status = "invalid_output"
                    return parse_grype_report(read_json(outputs[0]), read_json(outputs[1]), root, files)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, ValueError, RecursionError):
        pass
    return {"status": status, "scanner": "Grype"}


def ffmpeg_version_probe(stream, path, elf, library_dirs, timeout):
    """Ask this already-open Linux executable for its version without looking up a command on PATH."""
    import signal

    mode = os.fstat(stream.fileno()).st_mode
    if (elf.get("status") != "ok" or elf.get("object") != "executable" or elf.get("soname")
            or not FFMPEG_VERSION_HELPER.fullmatch(os.path.basename(path))
            or not stat.S_ISREG(mode) or not mode & 0o111 or mode & (stat.S_ISUID | stat.S_ISGID)):
        return {"status": "ineligible_executable"}
    if not sys.platform.startswith("linux"):
        return {"status": "unsupported_platform"}
    import resource

    # Pin the same inode inspected and hashed by the caller across exec. A change to a
    # symlink or a rename between inspection and process start cannot select another program.
    fd = stream.fileno()
    executable = "/proc/self/fd/" + str(fd)
    env = {"LC_ALL": "C", "AV_LOG_FORCE_NOCOLOR": "1"}
    directories = [d for d in library_dirs if isinstance(d, str) and os.path.isabs(d)
                   and d.isprintable() and len(d) <= 1024 and ".." not in Path(d).parts
                   and not any(c in d for c in ":;$")]
    if directories:
        env["LD_LIBRARY_PATH"] = ":".join(directories[:64])

    def limit_output():
        _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        limit = FFMPEG_VERSION_OUTPUT_LIMIT if hard == resource.RLIM_INFINITY else min(hard, FFMPEG_VERSION_OUTPUT_LIMIT)
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    try:
        stream.seek(0)
        header = stream.read(20)
        with open("/proc/self/exe", "rb") as current:
            native = current.read(20)
        if (len(header) != 20 or header[:4] != b"\x7fELF" or header[4:6] != native[4:6]
                or header[18:20] != native[18:20]):
            return {"status": "unsupported_architecture"}
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen([path, "-version"], executable=executable, pass_fds=(fd,), cwd="/",
                                  env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                  start_new_session=True, preexec_fn=limit_output) as proc:
                try:
                    code = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    return {"status": "timeout"}
                finally:
                    if proc.returncode is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
            if code == -signal.SIGXFSZ or os.fstat(output.fileno()).st_size >= FFMPEG_VERSION_OUTPUT_LIMIT:
                return {"status": "output_limit"}
            if code:
                return {"status": "command_failed"}
            output.seek(0)
            versions = set(FFMPEG_VERSION_TOKEN.findall(output.read(FFMPEG_VERSION_OUTPUT_LIMIT)))
            if len(versions) == 1:
                return {"status": "ok", "version": versions.pop().decode("ascii")}
            return {"status": "unrecognized_output"}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"status": "command_unavailable"}


def scan_bundled_libraries(root, timeout=30, ffmpeg_only=False, runtime_dirs=(), probe_ffmpeg=False,
                           probe_library_dirs=()):
    """Inventory named shared libraries, FFmpeg tools and loadable ELFs, under an observed install root."""
    root = str(root)
    result = {"root": root, "status": "complete", "scope": "tecplot_ffmpeg" if ffmpeg_only else "full",
              "files": [], "issues": [], "examined_entries": 0,
              "omitted_issues": 0, "excluded_license_entries": 0}
    if ffmpeg_only:
        result["searched_directories"] = []

    def issue(path, reason, partial=True):
        if partial:
            result["status"] = "partial"
        if len(result["issues"]) < 128:
            result["issues"].append({"path": path, "reason": reason})
        else:
            result["omitted_issues"] += 1

    if not os.path.isabs(root) or not root.isprintable():
        result["status"] = "unsafe_root"
        return result
    try:
        top = Path(root).resolve(strict=True)
        base = os.stat(str(top))
    except (OSError, RuntimeError, ValueError):
        result["status"] = "unavailable"
        return result
    result["root"] = str(top)
    system_dirs = {"/usr", "/usr/local", "/usr/share", "/usr/lib", "/usr/lib64", "/private/tmp",
                   "/usr/local/share", "/usr/local/lib", "/usr/local/lib64", "/var/tmp", str(Path.home())}
    reserved = ("/etc", "/dev", "/proc", "/sys", "/boot", "/run", "/bin", "/sbin", "/usr/bin",
                "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/include", "/usr/local/bin", "/usr/local/sbin",
                "/lib", "/lib64")
    if (not stat.S_ISDIR(base.st_mode) or len(top.parts) < 3 or str(top) in system_dirs
            or top.name.casefold() in {"apps", "software", "opt", "home", "modulefiles", "modules", "spack", "packages"}
            or any(str(top) == v or str(top).startswith(v + "/") for v in reserved)
            or bundle_license_path(str(top))):
        result["status"] = "unsafe_root"
        return result
    deadline = time.monotonic() + timeout
    hashed, record_bytes, cache = 0, 0, {}
    version_probes = {}
    version_attempts = 0
    version_budget = FFMPEG_VERSION_ROOT_BUDGET
    pending = [str(top)]
    deferred = []
    visited = set()
    runtime_hints = set()
    optional_probes = 0
    max_entries = FFMPEG_MAX_ENTRIES if ffmpeg_only else BUNDLE_MAX_ENTRIES

    def allow_optional_probe(directory):
        nonlocal optional_probes
        optional_probes += 1
        if optional_probes == FFMPEG_MAX_ELF_PROBES + 1:
            issue(directory, "soname_probe_limit", partial=False)
        return optional_probes <= FFMPEG_MAX_ELF_PROBES

    def add_runtime_dir(directory):
        # Both the offered path and its physical destination must belong to this product.
        if (not os.path.isabs(directory) or directory in runtime_hints
                or not any(os.path.commonpath((prefix, directory)) == prefix for prefix in (str(top), root))):
            return
        if len(runtime_hints) >= FFMPEG_MAX_DIRECTORIES:
            if len(runtime_hints) == FFMPEG_MAX_DIRECTORIES:
                issue(directory, "runtime_directory_limit")
                runtime_hints.add(directory)
            return
        runtime_hints.add(directory)
        physical = os.path.realpath(directory)
        if (bundle_license_path(directory) or os.path.commonpath((str(top), physical)) != str(top)
                or bundle_license_path(os.path.relpath(physical, str(top)))
                or physical in visited or physical in pending):
            return
        try:
            if stat.S_ISDIR(os.stat(physical).st_mode):
                pending.append(physical)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            issue(directory, "unreadable_directory")

    if ffmpeg_only:
        for directory in runtime_dirs:
            add_runtime_dir(directory)

    def record(item):
        nonlocal record_bytes
        record_bytes += len(json.dumps(item, separators=(",", ":")))
        if record_bytes > BUNDLE_MAX_RECORD_BYTES:
            issue(item["path"], "record_byte_limit")
            return False
        result["files"].append(item)
        return True

    def helper_runtime_path(path):
        parent = Path(path).parent
        return (str(parent) in probe_library_dirs or str(parent) in runtime_dirs
                or all(FFMPEG_RUNTIME_DIR.fullmatch(name) for name in parent.relative_to(top).parts))

    def inspect(path, real, info, link_target, directory_fd):
        nonlocal hashed, version_budget, version_attempts
        family = ffmpeg_component(path) or ffmpeg_component(real)
        shared = bool(BUNDLE_SHARED_NAME.search(path.rsplit("/", 1)[-1]) or BUNDLE_SHARED_NAME.search(real.rsplit("/", 1)[-1]))
        item = {"path": path, "realpath": real, "component": "ffmpeg" if family else "other",
                "kind": "shared_library" if shared else "ffmpeg_tool" if family else "elf_executable",
                "status": "observed", "size": info.st_size}
        if link_target is not None:
            item["symlink_target"] = link_target
        key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        try:
            # Most files in a MATLAB tree are scripts or data. Check magic
            # against the open parent, avoiding repeated full path resolution.
            if not shared and not family and link_target is None and directory_fd is not None and os.open in os.supports_dir_fd:
                fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory_fd)
                with os.fdopen(fd, "rb") as probe:
                    actual = os.fstat(fd)
                    if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(actual, info):
                        raise OSError("changed file")
                    if probe.read(4) != b"\x7fELF":
                        return None
            if os.path.realpath(path) != real or os.path.realpath(real) != real:
                raise OSError("changed path")
            observation = {"realpath": real, "path": path, "size": info.st_size, "mtime_ns": info.st_mtime_ns}
            with open_observed_regular(observation) as stream:
                prior = cache.get(key, {})
                elf = prior.get("elf") or elf_dynamic_metadata(stream, info.st_size)
                if not shared and not family and elf["status"] in ("not_elf", "not_loadable"):
                    return None
                family = family or ffmpeg_component(elf.get("soname", ""))
                if family:
                    item.update(component="ffmpeg", component_name=family)
                if ffmpeg_only:
                    dependencies = [dep for dep in elf["needed"] if ffmpeg_component(dep)]
                    if not family and not dependencies:
                        return None
                    if dependencies:
                        origin = os.path.dirname(real)
                        for dep in dependencies:
                            if os.path.isabs(dep):
                                add_runtime_dir(os.path.dirname(dep))
                        for directory in elf["runpath"] or elf["rpath"]:
                            if directory == "$ORIGIN" or directory.startswith("$ORIGIN/"):
                                directory = origin + directory[7:]
                            elif directory == "${ORIGIN}" or directory.startswith("${ORIGIN}/"):
                                directory = origin + directory[9:]
                            if "$" not in directory:
                                add_runtime_dir(directory)
                if not shared and elf.get("object") == "shared":
                    item["kind"] = "shared_library"
                if elf["status"] != "not_elf":
                    item["elf"] = elf
                if elf["status"] not in ("ok", "not_elf", "not_loadable"):
                    issue(path, "elf_" + elf["status"])
                if shared and elf["status"] in ("not_elf", "not_loadable"):
                    issue(path, "named_library_" + elf["status"])
                digest = prior.get("sha256")
                helper = family if family in ("ffmpeg", "ffprobe", "ffplay") and elf.get("object") == "executable" else ""
                hint = prior.get("version_hint") if helper and helper == prior.get("helper") else None
                if family and not digest:
                    if info.st_size > BUNDLE_MAX_FILE_HASH or hashed + info.st_size > BUNDLE_MAX_HASH_BYTES:
                        issue(path, "hash_byte_limit")
                    else:
                        stream.seek(0)
                        sha = hashlib.sha256()
                        remaining = info.st_size
                        banner_versions, overlap, credited = set(), b"", False
                        while remaining and time.monotonic() < deadline:
                            data = stream.read(min(remaining, 1024 * 1024))
                            if not data:
                                raise OSError("short read")
                            sha.update(data)
                            if helper and len(banner_versions) < 2:
                                window = overlap + data
                                credited = credited or b"the FFmpeg developers" in window
                                for match in BUNDLE_FFMPEG_BANNER.finditer(window):
                                    if match[1] in (b"%s", helper.encode("ascii")):
                                        banner_versions.add(match[2].decode("ascii"))
                                        if len(banner_versions) == 2:
                                            break
                                overlap = window[-128:]
                            hashed += len(data)
                            remaining -= len(data)
                        if remaining:
                            issue(path, "hash_timeout")
                        else:
                            digest = sha.hexdigest()
                            # Older upstream CLIs concatenate FFMPEG_VERSION into the
                            # banner. Newer "%s version %s" builds provide no such hint.
                            if helper and credited and len(banner_versions) == 1:
                                hint = next(iter(banner_versions))
                probe = None
                if probe_ffmpeg and family == "ffmpeg" and not shared:
                    # A CLI version describes this file only. A path alias for the
                    # same executable reuses the result. Distinct copies remain independent.
                    identity = (real, key)
                    probe = version_probes.get(identity)
                    if probe is None:
                        start = time.monotonic()
                        remaining = min(FFMPEG_VERSION_TIMEOUT, deadline - start, version_budget)
                        if not ffmpeg_only and not (helper_runtime_path(path) or helper_runtime_path(real)):
                            probe = {"status": "outside_runtime_directories"}
                        elif remaining <= 0 or version_attempts >= 4:
                            probe = {"status": "probe_limit"}
                        else:
                            probe = ffmpeg_version_probe(stream, real, elf, probe_library_dirs, remaining)
                            version_budget -= time.monotonic() - start
                            if probe["status"] not in ("ineligible_executable", "unsupported_architecture", "unsupported_platform"):
                                version_attempts += 1
                            version_probes[identity] = probe
                end = os.fstat(stream.fileno())
                if (end.st_mtime_ns != info.st_mtime_ns or end.st_ctime_ns != info.st_ctime_ns
                        or end.st_size != info.st_size or not os.path.samestat(end, info)
                        or not os.path.samestat(end, os.stat(path)) or os.path.realpath(path) != real):
                    raise OSError("changed file")
                if digest:
                    item["sha256"] = digest
                if hint:
                    item["version_hint"] = hint
                if probe is not None:
                    item["version_probe"] = probe
                cache[key] = {"elf": elf, "sha256": digest, "helper": helper, "version_hint": hint}
        except (OSError, ValueError):
            required = not ffmpeg_only or family or FFMPEG_TEC_EXECUTABLE.fullmatch(os.path.basename(path))
            issue(path, "unreadable_or_changed", partial=bool(required))
            if not required:
                return None
            if not shared and not family:
                return None
            item.pop("sha256", None)
            item.pop("elf", None)
            item["status"] = "unreadable"
        return item

    while pending or deferred:
        if not pending:
            # All named files in the known directories were checked first. A
            # deferred consumer can identify another in-product runtime directory.
            if time.monotonic() >= deadline:
                issue(str(top), "time_limit")
                return result
            item = inspect(*deferred.pop(), directory_fd=None)
            if item and not record(item):
                return result
            continue
        directory = pending.pop()
        if ffmpeg_only:
            if directory in visited:
                continue
            if len(visited) >= FFMPEG_MAX_DIRECTORIES:
                issue(directory, "runtime_directory_limit")
                return result
            visited.add(directory)
        children = []
        try:
            if os.path.realpath(directory) != directory or os.stat(directory).st_dev != base.st_dev:
                issue(directory, "directory_moved_or_mount")
                continue
            with contextlib.ExitStack() as resources:
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                resources.callback(os.close, directory_fd)
                if os.path.realpath(directory) != directory or not os.path.samestat(os.stat(directory), os.fstat(directory_fd)):
                    issue(directory, "directory_moved_or_mount")
                    continue
                entries = resources.enter_context(os.scandir(directory))
                if ffmpeg_only:
                    result["searched_directories"].append(directory)
                    result["searched_directories"].sort()
                for entry in entries:
                    if result["examined_entries"] >= max_entries or len(result["files"]) >= BUNDLE_MAX_FILES:
                        issue(directory, "entry_or_record_limit")
                        return result
                    if time.monotonic() >= deadline:
                        issue(directory, "time_limit")
                        return result
                    result["examined_entries"] += 1
                    path = entry.path
                    if bundle_license_path(entry.name):
                        result["excluded_license_entries"] += 1
                        continue
                    raw_link, real = None, path
                    required = True
                    try:
                        is_link = entry.is_symlink()
                        if ffmpeg_only and not is_link:
                            runtime_name = FFMPEG_RUNTIME_DIR.fullmatch(entry.name)
                            direct = ffmpeg_component(entry.name) or FFMPEG_TEC_EXECUTABLE.fullmatch(entry.name)
                            if not (runtime_name or direct or BUNDLE_SHARED_NAME.search(entry.name) or "." not in entry.name
                                    or entry.name.lower().endswith((".plugin", ".bundle", ".engine"))):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if not runtime_name:
                                    continue
                            elif not direct and not allow_optional_probe(directory):
                                continue
                        raw_link = os.readlink(path) if is_link else None
                        real = os.path.realpath(path) if raw_link is not None else path
                        if ffmpeg_only:
                            direct = ffmpeg_component(entry.name) or ffmpeg_component(real) or FFMPEG_TEC_EXECUTABLE.fullmatch(entry.name)
                            required = bool(direct or FFMPEG_RUNTIME_DIR.fullmatch(entry.name))
                        inside = os.path.commonpath([str(top), real]) == str(top)
                        if not inside or bundle_license_path(os.path.relpath(real, str(top))):
                            reason = "outside_root" if not inside else "excluded_license_target"
                            issue(path, reason, partial=required)
                            info = None
                        else:
                            info = entry.stat(follow_symlinks=True)
                            reason = "non_regular"
                        if info is not None and info.st_dev != base.st_dev:
                            issue(path, "mount_boundary", partial=required)
                            continue
                        if info is not None and stat.S_ISDIR(info.st_mode):
                            if ffmpeg_only and raw_link is not None:
                                if FFMPEG_RUNTIME_DIR.fullmatch(entry.name):
                                    add_runtime_dir(path)
                            elif raw_link is not None:
                                issue(path, "internal_directory_link", partial=False)
                            else:
                                children.append(path)
                            continue
                        if info is not None and stat.S_ISREG(info.st_mode):
                            if ffmpeg_only and not direct:
                                if not is_link or allow_optional_probe(directory):
                                    deferred.append((path, real, info, raw_link))
                                continue
                            item = inspect(path, real, info, raw_link, directory_fd)
                            if item and not record(item):
                                return result
                            continue
                    except OSError as exc:
                        reason = {errno.ENOENT: "dangling", errno.ELOOP: "symlink_loop"}.get(exc.errno, "unreadable")
                        issue(path, reason, partial=required)
                    family = ffmpeg_component(entry.name) or (ffmpeg_only and ffmpeg_component(real))
                    if ffmpeg_only and not family:
                        continue
                    if family or BUNDLE_SHARED_NAME.search(entry.name):
                        if reason == "non_regular":
                            issue(path, reason)
                        item = {"path": path, "realpath": real, "status": reason,
                                "kind": "shared_library" if BUNDLE_SHARED_NAME.search(entry.name) else "ffmpeg_tool",
                                "component": "ffmpeg" if family else "other"}
                        if raw_link is not None:
                            item["symlink_target"] = raw_link
                        if family:
                            item["component_name"] = family
                        if not record(item):
                            return result
        except OSError:
            issue(directory, "unreadable_directory")
        # Prefer runtime directories before optional documentation or examples when the scan is bounded.
        children.sort(key=lambda p: (os.path.basename(p).lower() not in ("bin", "lib", "lib64", "sys", "runtime"), p),
                      reverse=True)
        pending.extend(children)
    return result


def simulink_component_evidence(root, physical_root):
    """Inspect only the standard library's SLX directory, without loading a model."""
    import zipfile

    marker = file_info(Path(root) / SIMULINK_LIBRARY, hash_contents=False)
    evidence = {key: marker[key] for key in ("path", "realpath", "symlink_chain", "symlink_trace_status")}
    target = Path(marker["realpath"])
    if marker.get("unreadable"):
        problems = {"missing": ("missing", "The standard library path was missing."),
                    "dangling": ("dangling", "A link target in the library path was missing."),
                    "loop": ("symlink_loop", "The library path contained a symlink loop."),
                    "not_directory": ("invalid", "A parent of the library was not a directory.")}
        error = marker["symlink_trace_error"]
        status, reason = problems.get(error, ("unreadable", "The library path could not be resolved."))
        evidence["symlink_trace_error"] = error
    elif physical_root not in target.parents:
        status, reason = "outside_root", "The library path resolved outside this installation."
    elif target != physical_root / SIMULINK_LIBRARY and any(
            os.path.lexists(str(parent / "VersionInfo.xml")) for parent in target.parents if physical_root in parent.parents):
        status, reason = "invalid", "The library link led into a nested directory with separate release metadata."
    elif marker["size"] > MAX_FILE:
        status, reason = "too_large", "The library exceeded the collector's inspection size limit."
    else:
        try:
            with open_observed_regular(marker) as stream, zipfile.ZipFile(stream) as archive:
                if not all(archive.getinfo(name).file_size > 0
                           for name in ("[Content_Types].xml", "simulink/blockdiagram.xml")):
                    raise ValueError("Empty SLX entry.")
            status, reason = "verified", "The standard library contained the expected SLX package entries."
        except (ValueError, KeyError, zipfile.BadZipFile):
            status, reason = "invalid", "The target was not a regular SLX file with the expected package entries."
        except OSError:
            status, reason = "unreadable", "The library could not be read or changed during collection."
    evidence.update(status=status, reason=reason)
    return evidence


def matlab_metadata_candidates(roots, unresolved=None):
    candidates, seen = [], set()
    for root in dict.fromkeys(roots):
        path = Path(root) / "VersionInfo.xml"
        file = file_info(path, hash_contents=False)
        if file.get("unreadable"):
            if unresolved is not None:
                unresolved.append(dict(file, validation_status=file["symlink_trace_error"]))
            continue
        if file["size"] > MAX_FILE:
            if unresolved is not None:
                unresolved.append(dict(file, validation_status="too_large"))
            continue
        try:
            physical_root = Path(root).resolve(strict=True)
            canonical = Path(file["realpath"])
            if physical_root == Path(physical_root.anchor) or canonical.parent != physical_root:
                if unresolved is not None:
                    unresolved.append(dict(file, validation_status="outside_install_directory"))
                continue
            if (physical_root, canonical) in seen:
                continue
            with open_observed_regular(file) as stream:
                raw = stream.read(MAX_FILE + 1)
            if len(raw) != file["size"] or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
                raise ValueError("Invalid or changed release metadata.")
            doc = ET.fromstring(raw)
            data = {e.tag.split("}")[-1].lower(): (e.text or "").strip() for e in doc.iter()}
            release = data.get("release")
            if not release:
                raise ValueError("Missing release.")
            seen.add((physical_root, canonical))
            file["sha256"] = hashlib.sha256(raw).hexdigest()
            marker = simulink_component_evidence(root, physical_root)
            candidates.append({"release": release, "version": data.get("version"),
                               "description": (data.get("description") or "")[:200],
                               "general_release": data.get("description") in ("", "General Release")
                               and bool(re.fullmatch(r"\d+(?:\.\d+){3}", data.get("version", ""))),
                               "components": {"simulink": "present" if marker["status"] == "verified" else "unknown"},
                               "component_evidence": {"simulink": marker}, "file": file})
        except (OSError, RuntimeError, ValueError, LookupError, ET.ParseError):
            if unresolved is not None:
                unresolved.append(dict(file, validation_status="unusable_metadata"))
            continue
    return candidates


def collect(system, applications, module_init="", resolve=False, spider=False, timeout=30,
            progress=None, bundled_libs=False, component_cves=False, bundle_timeout=60, ffmpeg_only=False):
    bundled_libs = bundled_libs or component_cves
    ffmpeg_only = ffmpeg_only and not bundled_libs
    scanned_roots = {}
    result = {"schema": SCHEMA, "system": system, "platform": sys.platform, "collected_at": now(), "status": "ok",
              "scope": "current module environment", "resolution_enabled": resolve, "symlink_traces_collected": True,
              "applications": {}}
    if progress:
        progress("avail")
    status, output = module_call(["-t", "avail"], module_init, timeout, AVAIL)
    # Read context established by the same shell that runs avail, including
    # changes made by its site init. Ignore any earlier shell startup banner.
    _, marker, payload = output.partition("\0INV_MODULE_ENV\0")
    parts = payload.split("\0", 3)
    if (marker and len(parts) == 4 and parts[0] in ("Lmod", "Environment Modules (Tcl)", "unknown")
            and parts[1] in ("configured", "inherited", "MODULESHOME", "system")):
        backend, init_source, paths, output = parts
        modulepaths = dict.fromkeys(p for p in paths.split(":")
                                   if p.startswith("/") and len(p) <= 1024 and p.isprintable())
        result["module_environment"] = {"backend": backend, "init_source": init_source,
                                        "modulepaths": list(modulepaths)[:64]}
    elif status == "ok":
        status = "module_init_failed"
    result["status"] = status
    available = parse_avail(output) if status == "ok" else {}
    if status == "ok":
        result["available_module_count"] = len(available)
    spider_status, hierarchy = "not_requested", {}
    if spider and status == "ok":
        if progress:
            progress("spider")
        spider_status, spider_output = module_call(["-t", "spider"], module_init, timeout)
        if spider_status == "ok":
            hierarchy = parse_avail(spider_output)
        result["spider_requested"] = True
    aliases = {alias.casefold() for app in applications.values() for alias in app["module_names"]}
    product_bases = {}
    for name in available.keys() | hierarchy.keys():
        base = module_base(name, aliases)
        if base is not None:
            product_bases[name] = base
    for app_id, app in applications.items():
        scheme = app.get("version_scheme")
        check_ffmpeg = ffmpeg_only and scheme == "tecplot"
        app_result = {"records": [], "discovery_status": status, "defaults": [], "spider_status": "not_requested"}
        result["applications"][app_id] = app_result
        if status != "ok":
            continue
        if spider:
            app_result["spider_status"] = "ok" if spider_status == "ok" else "partial_or_unsupported"
        names = {alias.casefold() for alias in app["module_names"]}
        bases = {name: base for name, base in product_bases.items() if base.rsplit("/", 1)[-1].casefold() in names}
        visible = sorted({base for name, base in bases.items() if name in available})
        for base in visible:
            if progress:
                progress("show", base)
            s, raw = module_call(["show", base], module_init, timeout)
            path = show_path(raw) if s == "ok" else None
            app_result["defaults"].append({"name": base, "status": s, "modulefile": file_info(path)})
        for name, base in sorted(bases.items()):
            item = dict(available[name]) if name in available else dict(hierarchy[name], availability="spider_only")
            app_result["records"].append(item)
            item["module_version"] = name[len(base):].lstrip("/")
            if item["availability"] != "visible":
                item["show_status"] = "not_visible"
                continue
            if progress:
                progress("show", name)
            s, raw = module_call(["show", name], module_init, timeout)
            item["show_status"] = s
            item["listed_files"] = listed_files(item)
            item["modulefile"] = file_info(show_path(raw)) if s == "ok" else {}
            item["default_for"] = [
                d["name"] for d in app_result["defaults"]
                if item["modulefile"].get("path") and d["modulefile"].get("path") == item["modulefile"]["path"]
            ]
            paths, roots = show_paths(raw, app.get("root_variables", [])) if s == "ok" else ([], [])
            item["path_dirs"] = paths
            item["declared_roots"] = [file_info(p) for p in roots]
            exe, unresolved = executables_at(paths + [os.path.join(r, "bin") for r in roots], app["executables"])
            item["executables"] = exe
            if unresolved:
                item["unresolved_executable_paths"] = unresolved
            if resolve:
                if progress:
                    progress("load", name)
                item["resolution"] = resolve_module(name, app, module_init, timeout, loader_context=bundled_libs or check_ffmpeg)
            candidates = list(roots) + [r["path"] for r in item.get("resolution", {}).get("roots", [])]
            for e in exe + item.get("resolution", {}).get("executables", []):
                if e["evidence"] == "preexisting_path":
                    continue
                for p in (e["path"], e["realpath"]):
                    if not p:
                        continue
                    parent = Path(p).parent
                    if parent.name == "bin":
                        candidates.append(str(parent.parent))
            item["install_roots"] = [file_info(p) for p in dict.fromkeys(candidates)]
            if scheme == "matlab":
                unresolved_metadata = []
                metadata = matlab_metadata_candidates(candidates, unresolved_metadata)
                if unresolved_metadata:
                    item["unresolved_metadata_paths"] = unresolved_metadata
                item["product_metadata_candidates"] = metadata
                item["product_metadata"] = metadata[0] if metadata else {}
            if check_ffmpeg or (bundled_libs and scheme in ("matlab", "tecplot")):
                stage = "ffmpeg" if check_ffmpeg else "libraries"
                if progress:
                    progress(stage, name)
                scans = []
                for root_index, root in enumerate(product_bundle_roots(item, app), 1):
                    runtime_dirs = tecplot_runtime_dirs(root, item) if check_ffmpeg else ()
                    probe_ffmpeg = scheme == "tecplot"
                    probe_dirs = tuple(item.get("resolution", {}).get("ld_library_path", ())) if probe_ffmpeg else ()
                    key = (root, runtime_dirs, probe_ffmpeg, probe_dirs)
                    if key not in scanned_roots:
                        suffix = "/" + str(root_index) if root_index > 1 else ""
                        if progress and suffix:
                            progress(stage + suffix, name)
                        scan = scan_bundled_libraries(root, timeout=bundle_timeout, ffmpeg_only=check_ffmpeg,
                                                      runtime_dirs=runtime_dirs, probe_ffmpeg=probe_ffmpeg,
                                                      probe_library_dirs=probe_dirs)
                        if component_cves and scan["status"] in ("complete", "partial"):
                            if progress:
                                progress("component_cves" + suffix, name)
                            scan["component_cves"] = scan_component_cves(scan["root"], bundle_timeout, scan["files"])
                        scanned_roots[key] = scan
                    scans.append(scanned_roots[key])
                item["bundled_libraries"] = scans
                if bundled_libs:
                    item["ffmpeg_loader_evidence"] = ffmpeg_loader_evidence(scans, item.get("resolution", {}))
    if bundled_libs or ffmpeg_only:
        result["bundled_libraries_requested"] = True
        result["component_cves_requested"] = component_cves
        result["library_scan_scope"] = "tecplot_ffmpeg" if ffmpeg_only else "full"
    return result


def tecplot_runtime_dirs(root, record):
    """Translate module runtime directories under an observed install alias to its physical root."""
    roots = {root}
    roots.update(r["path"] for r in record.get("install_roots", []) if r.get("realpath") == root)
    resolution = record.get("resolution", {})
    directories = list(resolution.get("ld_library_path", []))
    for exe in record.get("executables", []) + resolution.get("executables", []):
        if exe.get("realpath") and exe.get("evidence") != "preexisting_path":
            directories.append(os.path.dirname(exe["realpath"]))
    selected = set()
    for directory in directories:
        if not os.path.isabs(directory) or ".." in Path(directory).parts:
            continue
        for alias in roots:
            relative = os.path.relpath(directory, alias)
            if relative != "." and ".." not in Path(relative).parts:
                selected.add(os.path.join(root, relative))
    return tuple(sorted(selected))


def product_bundle_roots(record, app):
    """Require release metadata or a product executable under the installation prefix."""
    roots = []
    for info in record.get("install_roots", []):
        if info.get("realpath") and not info.get("unreadable"):
            roots.append(info["realpath"])
    xml_roots = {str(Path(m["file"]["realpath"]).parent) for m in record.get("product_metadata_candidates", [])
                 if m.get("file", {}).get("realpath") and m.get("release")}
    verified = set(xml_roots)
    exes = record.get("executables", []) + record.get("resolution", {}).get("executables", [])
    for exe in exes:
        if (exe.get("evidence") == "preexisting_path" or exe.get("unreadable")
                or exe.get("executable") not in app["executables"] or not exe.get("realpath")):
            continue
        target = Path(exe["realpath"])
        if target.parent.name.startswith("bin.") and target.name in app["executables"]:
            roots.append(str(target.parent.parent))
        for root in roots:
            try:
                relative = target.relative_to(root).parts
            except ValueError:
                continue
            if relative and (len(relative) == 1 or relative[0] == "bin" or relative[0].startswith("bin.")):
                verified.add(root)
    return [p for p in dict.fromkeys(roots) if p in verified]


def ffmpeg_loader_evidence(scans, resolution):
    """Locate candidates for direct FFmpeg dependencies; never execute a product's dynamic loader."""
    evidence = {"references": [], "truncated": False}
    checked = {}
    for scan in scans:
        for consumer in scan.get("files", []):
            elf = consumer.get("elf", {})
            if elf.get("status") != "ok":
                continue
            origin = os.path.dirname(consumer["realpath"])
            for needed in dict.fromkeys(elf.get("needed", [])):
                if not ffmpeg_component(needed):
                    continue
                if len(evidence["references"]) >= 512:
                    evidence["truncated"] = True
                    return evidence
                reference = {"consumer": consumer["path"], "needed": needed, "candidates": []}
                evidence["references"].append(reference)
                if "/" in needed:
                    search = [("DT_NEEDED", os.path.dirname(needed))]
                else:
                    search = []
                    if not elf.get("runpath"):
                        search.extend(("DT_RPATH", p) for p in elf.get("rpath", []))
                    search.extend(("LD_LIBRARY_PATH", p) for p in resolution.get("ld_library_path", []))
                    search.extend(("DT_RUNPATH", p) for p in elf.get("runpath", []))
                for source, directory in search:
                    if directory == "$ORIGIN" or directory.startswith("$ORIGIN/"):
                        directory = origin + directory[7:]
                    elif directory == "${ORIGIN}" or directory.startswith("${ORIGIN}/"):
                        directory = origin + directory[9:]
                    if not os.path.isabs(directory) or "$" in directory:
                        continue
                    path = os.path.join(directory, os.path.basename(needed))
                    if path not in checked:
                        if len(checked) >= 2048:
                            evidence["truncated"] = True
                            return evidence
                        checked[path] = os.path.realpath(path) if os.path.isfile(path) else None
                    if checked[path]:
                        reference["candidates"].append({"source": source, "path": path, "realpath": checked[path]})
    return evidence


def release_observation(record, app):
    scheme = app.get("version_scheme", "numeric")
    label = release_key(record.get("module_version"), scheme)
    metadata = release_key(record.get("product_metadata", {}).get("release"), scheme)
    hints = set()
    for evidence in record.get("install_roots", []) + record.get("executables", []) + record.get("resolution", {}).get("executables", []):
        if evidence.get("evidence") == "preexisting_path":
            continue
        key = release_key(evidence.get("realpath"), scheme) if scheme != "numeric" else None
        if key:
            hints.add(key)
    path_hint = next(iter(hints)) if len(hints) == 1 else None
    actual = metadata or path_hint
    source = "product_metadata" if metadata else "install_path_hint" if path_hint else "module_label" if label else "unknown"
    observed = actual or label
    candidates = record.get("product_metadata_candidates", [])
    metadata_keys = {release_key(m.get("release"), scheme) for m in candidates if m.get("release")}
    if scheme == "matlab" and metadata:
        # Numeric product builds also identify the release from R2023b onward.
        metadata_keys.add(metadata)
        for candidate in candidates or [record["product_metadata"]]:
            build_release = release_key(candidate.get("version"), scheme)
            if build_release:
                metadata_keys.add(build_release)
    mismatch = bool(label and actual and label != actual) or len(hints) > 1 or bool(metadata and path_hint and metadata != path_hint) or len(metadata_keys) > 1
    return observed, source, mismatch


def compare_release(record, app):
    target = release_key(app.get("latest_release"), app.get("version_scheme", "numeric"))
    observed, source, mismatch = release_observation(record, app)
    if record.get("availability") != "visible":
        status = "not_visible"
    elif record.get("show_status") != "ok" or not record.get("modulefile", {}).get("path"):
        status = "inspection_incomplete"
    elif mismatch:
        status = "version_evidence_conflict"
    elif not target or not observed:
        status = "unknown"
    else:
        status = "matches_release" if observed == target else "older_release" if observed < target else "newer_than_baseline"
    return status, source


def maintenance_number(value, scheme):
    """Only recognize an explicit update/MR number, never infer it from a release."""
    if not value or re.search(r"pre[ _-]?release|beta", value, re.I):
        return None
    if scheme == "matlab":
        m = re.search(r"(?<![a-z])update[ _.-]*(\d+)(?![0-9])", value, re.I)
    elif scheme == "tecplot":
        m = re.search(r"(?<![a-z])(?:maintenance[ _.-]*release|mr)[ _.-]*(\d+)(?![0-9])", value, re.I)
    else:
        return None
    return int(m[1]) if m else None


def format_release(key, scheme):
    if key is None:
        return None
    if scheme == "matlab":
        return f"R{key[0]}{'ab'[key[1]]}"
    if scheme == "tecplot":
        return f"{key[0]} R{key[1]}"
    return ".".join(map(str, key))


def metadata_update(metadata, scheme):
    # Older snapshots combined an absent XML description and an explicitly empty one.
    if scheme == "matlab" and metadata.get("general_release") is True:
        return 0
    return maintenance_number(metadata.get("description"), scheme)


def maintenance_assessment(record, app, release_status):
    scheme = app.get("version_scheme", "numeric")
    key, source, _ = release_observation(record, app)
    observed_release = format_release(key, scheme)
    catalog_entry = next((v for k, v in app.get("maintenance", {}).items()
                          if release_key(k, scheme) == key and key is not None), {})
    target = catalog_entry.get("latest_update")
    target_build = catalog_entry.get("latest_build")
    metadata = record.get("product_metadata", {})
    observed = metadata_update(metadata, scheme)
    evidence = "product_metadata" if observed is not None else "unknown"
    candidates = record.get("product_metadata_candidates", []) or ([metadata] if metadata else [])
    metadata_values = {metadata_update(m, scheme) for m in candidates}
    metadata_builds = {m.get("version") for m in candidates if m.get("version")}
    hints = set()
    label = record.get("module_version", "")
    label_update = maintenance_number(label, scheme)
    if label_update is not None and release_key(label, scheme) == key:
        hints.add((label_update, "module_label"))
    for item in record.get("install_roots", []) + record.get("executables", []) + record.get("resolution", {}).get("executables", []):
        if item.get("evidence") == "preexisting_path":
            continue
        path = item.get("realpath", "")
        value = maintenance_number(path, scheme)
        if value is not None and release_key(path, scheme) == key:
            hints.add((value, "install_path_hint"))
    hint_values = {n for n, _ in hints}
    conflict = (len(metadata_values) > 1 or len(metadata_builds) > 1 or len(hint_values) > 1
                or (observed is not None and bool(hint_values - {observed})))
    if observed is None and len(hint_values) == 1:
        observed = next(iter(hint_values))
        evidence = "install_path_hint" if (observed, "install_path_hint") in hints else "module_label"
    if release_status in ("not_visible", "inspection_incomplete", "version_evidence_conflict"):
        status = "release_not_resolved"
    elif conflict:
        status = "update_evidence_conflict"
    elif target is None:
        status = "target_not_verified"
    elif observed is None:
        status = "installed_update_unknown"
    else:
        status = "matches_reviewed_update" if observed == target else "older_reviewed_update" if observed < target else "newer_than_reviewed_update"
    installed_build = metadata.get("version")
    if release_status in ("not_visible", "inspection_incomplete", "version_evidence_conflict") or conflict:
        build_status = "evidence_unresolved"
    elif not target_build:
        build_status = "target_build_not_verified"
    elif not installed_build:
        build_status = "installed_build_unknown"
    else:
        build_status = "matches_reviewed_build" if installed_build == target_build else "differs_from_reviewed_build"
    return {"observed_release": observed_release, "installed_update": observed,
            "latest_build_for_release": target_build, "build_status": build_status,
            "update_evidence": evidence, "latest_update_for_release": target,
            "maintenance_status": status, "maintenance_reviewed": catalog_entry.get("reviewed"),
            "maintenance_source": catalog_entry.get("source") or app.get("maintenance_source")}


def finding_path_evidence(record, confirmed_root):
    """Use only observations saved on this host, including when rendering offline."""
    root = Path(confirmed_root) if confirmed_root else None
    sources = [("Installation root", info) for info in record.get("install_roots", [])
               if root is None or info.get("realpath") == str(root)]
    executables = record.get("executables", []) + record.get("resolution", {}).get("executables", [])
    sources.extend(("MATLAB executable", info) for info in executables
                   if info.get("executable") == "matlab" and info.get("evidence") != "preexisting_path"
                   and (root is None or root in Path(info.get("realpath") or "").parents))
    if root is None:
        sources.extend(("MATLAB executable", info) for info in record.get("unresolved_executable_paths", [])
                       if info.get("executable") == "matlab")
    active = record.get("modulefile", {})
    sources.append(("Modulefile", active))
    # A listed alias can name the active modulefile. Other files with the same
    # module name lower in MODULEPATH may describe unrelated installations.
    sources.extend(("Modulefile", info) for info in record.get("listed_files", [])
                   if active.get("realpath") and info.get("realpath") == active["realpath"])
    metadata = record.get("product_metadata_candidates") or [record.get("product_metadata", {})]
    sources.extend(("Release metadata", item.get("file", {})) for item in metadata)
    if root is None:
        sources.extend(("Release metadata", item) for item in record.get("unresolved_metadata_paths", []))

    paths = []
    seen = set()
    for kind, info in sources:
        path, resolved = info.get("path"), info.get("realpath")
        if not path or (kind, path) in seen:
            continue
        chain = info.get("symlink_chain", [])
        trace_status = info.get("symlink_trace_status", "not_collected")
        if trace_status == "not_collected" and info.get("unreadable"):
            resolved = None
        if trace_status == "not_collected" and info.get("is_symlink") and info.get("link_target"):
            chain = [{"path": path, "target": info["link_target"]}]
        if chain or info.get("is_symlink") or (resolved and resolved != path):
            observation = {"kind": kind, "path": path, "realpath": resolved,
                           "symlink_chain": chain, "symlink_trace_status": trace_status}
            if info.get("symlink_trace_error"):
                observation["symlink_trace_error"] = info["symlink_trace_error"]
            if info.get("validation_status"):
                observation["validation_status"] = info["validation_status"]
            paths.append(observation)
            seen.add((kind, path))
    return paths


def advisory_assessment(record, app, release_status, maintenance, platform):
    """Evaluate only the reviewed rules against evidence saved on the target system."""
    rules = app.get("advisories", [])
    if not rules:
        return {"security_status": "no_rules", "security_findings": []}

    metadata = record.get("product_metadata", {})
    candidates = record.get("product_metadata_candidates") or ([metadata] if metadata else [])
    root = None
    if len(candidates) == 1 and candidates[0] == metadata:
        file = metadata.get("file", {})
        xml = Path(file.get("realpath") or "")
        observed = Path(file.get("path") or file.get("realpath") or "")
        if (not file.get("unreadable") and file.get("symlink_trace_status", "complete") == "complete"
                and observed.name == "VersionInfo.xml" and xml.is_absolute() and ".." not in xml.parts):
            for item in record.get("install_roots", []):
                physical = Path(item.get("realpath") or "")
                if (not item.get("unreadable") and item.get("symlink_trace_status", "complete") == "complete"
                        and observed.parent == Path(item.get("path") or item.get("realpath") or "")
                        and physical.is_absolute() and physical != Path(physical.anchor)
                        and physical == xml.parent):
                    root = physical
                    break
    release_label = metadata.get("release") or ""
    release = release_key(release_label, "matlab") if re.fullmatch(r"R20\d\d[ab]", release_label, re.I) else None
    build = metadata.get("version") or ""
    if not re.fullmatch(r"\d+(?:\.\d+){3}", build):
        build = None
    update = maintenance["installed_update"] if maintenance["update_evidence"] == "product_metadata" else None
    uncertain = (not root or not release or release_status in
                 ("not_visible", "inspection_incomplete", "version_evidence_conflict") or
                 maintenance["maintenance_status"] == "update_evidence_conflict" or
                 re.search(r"pre[ _-]?release|beta|preview", metadata.get("description") or "", re.I))
    executables = record.get("executables", []) + record.get("resolution", {}).get("executables", [])
    has_matlab = any(e.get("executable") == "matlab" and e.get("evidence") != "preexisting_path"
                     and root in Path(e.get("realpath") or "").parents for e in executables)

    findings = []
    for rule in rules:
        if rule.get("platform") and platform and rule["platform"] != platform:
            continue
        component = rule.get("component")
        marker = None
        present = metadata.get("components", {}).get(component) == "present"
        if component and ("component_evidence" in metadata or "symlink_trace_status" in metadata.get("file", {})):
            # A new snapshot must carry a verified marker tied to the same installed release.
            saved = metadata.get("component_evidence", {}).get(component) or {}
            expected = Path(metadata.get("file", {}).get("path") or "").parent / SIMULINK_LIBRARY
            if root and saved.get("path") == str(expected):
                marker = saved
                if marker.get("status") == "verified":
                    physical = Path(marker.get("realpath") or "")
                    if (marker.get("symlink_trace_status") != "complete" or root not in physical.parents
                            or ".." in physical.parts or not isinstance(marker.get("symlink_chain"), list)):
                        marker = None
            present = bool(present and marker and marker.get("status") == "verified")
        reason = None
        if uncertain:
            reason = "Verify the installation root and consistent production release metadata."
        elif "release" in rule and release != release_key(rule["release"], "matlab"):
            continue
        elif "before_release" in rule and release >= release_key(rule["before_release"], "matlab"):
            continue
        elif "build" in rule and build and build != rule["build"]:
            continue
        elif "before_update" in rule and update is not None and update >= rule["before_update"]:
            continue
        elif rule.get("platform") and not platform:
            reason = "Recollect on the target to verify the operating system."
        elif component and not present:
            reason = "Check whether Simulink is installed in this MATLAB release."
        elif "component" not in rule and not has_matlab:
            reason = "Verify the MATLAB executable in this installation root."
        elif "build" in rule and build is None:
            reason = "Verify the exact installed build in VersionInfo.xml."
        elif "before_update" in rule and update is None:
            reason = "Verify the installed update in VersionInfo.xml."
        finding = {"id": rule["id"], "source": rule["source"],
                   "status": "review_required" if reason else "affected",
                   "action": reason or rule["action"]}
        if component:
            finding["component"] = component
            if marker:
                finding["component_evidence"] = marker
        if root and not uncertain:
            finding["install_root"] = str(root)
        findings.append(finding)
    if findings:
        paths = finding_path_evidence(record, root if not uncertain else None)
        if paths or "symlink_trace_status" in record.get("modulefile", {}):
            for finding in findings:
                finding["path_evidence"] = paths
    state = "review_required" if findings else "no_match"
    if any(f["status"] == "affected" for f in findings):
        state = "affected"
    return {"security_status": state, "security_findings": findings}


def ffmpeg_loader_finding(record, roots):
    evidence = record.get("ffmpeg_loader_evidence", {})
    refs = evidence.get("references", [])
    if not refs and not evidence.get("truncated"):
        return None
    known_roots = {Path(s["root"]) for s in roots if s.get("root")}
    external, unresolved = [], []
    for reference in refs:
        consumer = reference.get("consumer") or ""
        needed = reference.get("needed") or ""
        candidates = reference.get("candidates") or []
        home = known_roots.intersection(Path(consumer).parents)
        if not candidates and len(unresolved) < 4:
            unresolved.append({"consumer": consumer, "needed": needed})
        for candidate in candidates:
            target = Path(candidate.get("realpath") or "")
            if not home.intersection(target.parents) and len(external) < 4:
                external.append({"consumer": consumer, "needed": needed, "source": candidate.get("source"),
                                 "path": candidate.get("path"), "realpath": candidate.get("realpath")})
    reasons = []
    if external:
        reasons.append("A static search path can select an FFmpeg file outside the consumer's install root.")
    if unresolved:
        reasons.append("A declared FFmpeg dependency has no recorded file candidate.")
    if evidence.get("truncated"):
        reasons.append("Static lookup reached its evidence limit.")
    resolution = record.get("resolution") or {}
    if resolution.get("status") != "ok" or "ld_library_path" not in resolution:
        reasons.append("The module's loaded library search path is unavailable. Rerun the fleet command with --bundled-libs and check the module load result.")
    elif resolution.get("ld_library_path_omitted"):
        reasons.append("The captured module library search path is incomplete.")
    if not reasons:
        return None
    return {"id": "FFMPEG-LOADER", "component": "ffmpeg", "status": "review_required",
            "source": "Collected ELF dependencies and loader paths",
            "action": " ".join(reasons + ["Verify which file the approved site workload uses."]),
            "external_candidates": external, "unresolved_references": unresolved}


def observed_bundle_file(root, scan_status, item):
    path, target = Path(item.get("path") or ""), Path(item.get("realpath") or "")
    return (scan_status in ("complete", "partial") and item.get("status") == "observed"
            and root.is_absolute() and root != Path(root.anchor) and ".." not in root.parts
            and all(root in p.parents and ".." not in p.parts for p in (path, target)))


def observed_bundle_digest(root, scan_status, item):
    digest = item.get("sha256") or ""
    if (isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest)
            and observed_bundle_file(root, scan_status, item)):
        return digest.lower()
    return None


def ffmpeg_assessment(record, app):
    scans = record.get("bundled_libraries")
    if scans is None and app.get("version_scheme") != "tecplot":
        return None
    policy = app.get("ffmpeg_policy", {})
    affected = {v.lower() for v in policy.get("affected_sha256", [])}
    approved = {v.lower() for v in policy.get("approved_sha256", [])}
    configured = bool(affected or approved)
    roots = []
    for scan in scans or []:
        root = Path(scan.get("root") or "")
        files = []
        for item in scan.get("files", []):
            if item.get("component") != "ffmpeg":
                continue
            digest = item.get("sha256") or ""
            valid_file = observed_bundle_file(root, scan.get("status"), item)
            state = "not_configured" if valid_file and not configured else "unverified"
            observed = observed_bundle_digest(root, scan.get("status"), item)
            if observed:
                digest = observed
                state = "unmatched" if configured else "not_configured"
                if digest in affected:
                    state = "affected"
                elif digest in approved:
                    state = "approved"
            component = item.get("component_name") or ffmpeg_component(item.get("path") or "")
            artifact = {"path": item.get("path"), "realpath": item.get("realpath"), "sha256": digest,
                        "component_name": component, "observation": item.get("status"), "hash_assessment": state}
            if component == "ffmpeg" and valid_file:
                if item.get("version_hint"):
                    artifact["version_hint"] = item["version_hint"]
                probe = item.get("version_probe") or {}
                if probe.get("status"):
                    artifact["version_probe"] = probe
                if probe.get("status") == "ok" and isinstance(probe.get("version"), str) and probe["version"]:
                    release = ffmpeg_release_review(probe["version"], app.get("ffmpeg_releases"))
                    artifact["release_review"] = release
            files.append(artifact)
        roots.append({"root": scan.get("root"), "scan_status": scan.get("status", "unknown"),
                      "scope": scan.get("scope", "full"), "files": files})

    states = [item["hash_assessment"] for scan in roots for item in scan["files"]]
    incomplete = (not roots or any(scan["scan_status"] != "complete" or not scan["files"] for scan in roots)
                  or any(s in ("unmatched", "unverified") for s in states))
    # A digest identifies that exact file even when scanning a different file in the tree failed.
    findings = []
    source = (policy.get("source") if configured else None) or "Collected FFmpeg file evidence"
    if "affected" in states:
        findings.append({"id": "BUNDLED-FFMPEG", "component": "ffmpeg", "status": "affected", "source": source,
                         "action": "The recorded SHA-256 matches a file listed as affected in the site policy. "
                                   "Remediate that artifact using the approved procedure and rescan."})
    if incomplete:
        if scans is None:
            action = "Rerun the fleet command to inventory this module's FFmpeg files."
        elif not roots:
            action = "Verify this module's installation root and rerun the fleet command."
        elif not states and all(s["scope"] == "tecplot_ffmpeg" and s["scan_status"] == "complete" for s in roots):
            action = ("No FFmpeg artifact was observed in the selected Tecplot directories. "
                      "For an expected copy in a different location, inspect this system with --bundled-libs.")
        elif not states and all(s["scan_status"] == "complete" for s in roots):
            action = "No named FFmpeg files were identified in the scanned trees. Verify the vendor manifest and loader dependencies."
        elif configured:
            action = "Review incomplete coverage and unverified FFmpeg artifacts against vendor or site-approved hashes."
        else:
            action = "Review the skipped or unverified FFmpeg files and scan limits in snapshot.json."
        findings.append({"id": "BUNDLED-FFMPEG", "component": "ffmpeg", "status": "review_required",
                         "source": source, "action": action})
    for finding in findings:
        target_states = {"affected"} if finding["status"] == "affected" else {"unmatched", "unverified"}
        finding["artifact_examples"] = [f["path"] for s in roots for f in s["files"]
                                        if f["hash_assessment"] in target_states and f["path"]][:4]
    status = "review_required" if incomplete else ("approved_files" if configured else "inventory_only")
    if "affected" in states:
        status = "affected"
    review = {"status": status, "file_status": status, "source": source, "roots": roots,
              "checksum_policy": "configured" if configured else "not_configured"}
    for artifact in ffmpeg_helper_observations(review):
        release = artifact.get("release_review") or {}
        if release.get("status") != "later_security_fixes":
            continue
        findings.append({"id": "FFMPEG-RELEASE", "component": "ffmpeg", "status": "review_required",
                         "source": release["source"], "artifact_examples": [artifact["path"]],
                         "observed_version": artifact["version_probe"]["version"],
                         "action": "Bundled FFmpeg CLI {}. {}"
                                   .format(artifact["version_probe"]["version"], release["summary"])})
    loader = ffmpeg_loader_finding(record, roots)
    if loader:
        findings.append(loader)
    if findings and status != "affected":
        review["status"] = "review_required"
    return review, findings


def security_assessment(record, app, release_status, maintenance, platform):
    result = advisory_assessment(record, app, release_status, maintenance, platform)
    assessed = ffmpeg_assessment(record, app)
    if assessed is None:
        return result
    result["ffmpeg_review"], findings = assessed
    result["security_findings"].extend(findings)
    if findings:
        result["security_status"] = ("affected" if any(f["status"] == "affected" for f in result["security_findings"])
                                     else "review_required")
    elif result["security_status"] == "no_rules":
        result["security_status"] = result["ffmpeg_review"]["status"]
    return result


def local_destination(host):
    name = host.lower().rstrip(".")
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name.strip("[]")).is_loopback
    except ValueError:
        pass
    hostname = socket.gethostname().lower().rstrip(".")
    short = hostname.split(".")[0]
    if name in {hostname, short}:
        return True
    if "." in hostname or not name.startswith(short + "."):
        return False
    # A short kernel hostname can have a qualified DNS name. Bound the local
    # resolver call so stalled NSS cannot delay the rest of the fleet.
    try:
        lookup = subprocess.run([sys.executable, "-I", "-c", "import socket; print(socket.getfqdn())"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                universal_newlines=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return lookup.returncode == 0 and name == lookup.stdout.strip().lower().rstrip(".")


def ssh_options(interactive=False, debug=False):
    options = ["-T"]
    if not interactive:
        options += ["-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes"]
    if debug:
        options += ["-o", "LogLevel=DEBUG1"]
    elif interactive:
        # OpenSSH's welcome banner is INFO. Keyboard-interactive instructions
        # and prompts still go directly to the user's terminal at ERROR.
        options += ["-o", "LogLevel=ERROR"]
    return options


def inspect_fleet_route(system, site, interactive=False, debug=False):
    transport = site.get("transport", "auto")
    if transport == "local":
        return True, "local (current login, explicitly selected)", None
    destination, _ = ssh_settings(system, site)
    client = shutil.which("ssh")
    options = ssh_options(interactive, debug)
    fields = {}
    settings = {"client": os.path.abspath(client) if client else None, "destination": destination,
                "options": options, "interactive": interactive, "fields": fields}
    try:
        run = subprocess.run(["ssh", "-G"] + options + [destination], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                             errors="replace", timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        run = None
    if run is not None and run.returncode == 0:
        for line in run.stdout.split("\n"):
            key, _, value = line.partition(" ")
            if key in {"hostname", "user", "port", "hostkeyalias", "userknownhostsfile", "globalknownhostsfile",
                       "stricthostkeychecking", "batchmode"}:
                # ssh -G can render a whole list on one line without quoting spaces inside paths.
                fields[key] = value.rstrip("\r")
            elif key in {"proxyjump", "proxycommand", "knownhostscommand"}:
                fields[key] = bool(value.strip() and value.strip().lower() != "none")
    host, user, port = (fields.get(key, "") for key in ("hostname", "user", "port"))
    if (not re.fullmatch(r"[A-Za-z0-9_.:%\[\]-]+", host)
            or not re.fullmatch(r"[A-Za-z0-9_@.\\-]+", user) or not re.fullmatch(r"[0-9]+", port)):
        settings["fields"] = {}
        return False, f"SSH destination {destination} (effective settings unavailable)", settings
    effective = f"{destination} (HostName {host}, User {user}, Port {port})"
    proxied = fields.get("proxyjump") or fields.get("proxycommand")
    if transport == "auto" and port == "22" and not proxied:
        try:
            import pwd
            if user == pwd.getpwuid(os.geteuid()).pw_name and local_destination(host):
                return True, f"local via {effective}", settings
        except (ImportError, KeyError, OSError):
            pass
    return False, f"SSH destination {effective}", settings


def fleet_route(system, site):
    local, route, _ = inspect_fleet_route(system, site)
    return local, route


def print_ssh_settings(settings, local, stream):
    if settings:
        print("  SSH client (PATH): " + terminal_text(settings["client"], "not found"), file=stream)
    if local:
        print("  Local collection uses the current login. No SSH host key is checked.", file=stream)
        return
    client = settings["client"]
    fields = settings["fields"]
    print("  Collector SSH options: " + " ".join(settings["options"]), file=stream)
    for key, label in (("stricthostkeychecking", "StrictHostKeyChecking"), ("batchmode", "BatchMode")):
        print(f"  {label}: " + terminal_text(fields.get(key), "unavailable from ssh -G"), file=stream)
    alias = fields.get("hostkeyalias")
    host = fields.get("hostname")
    port = fields.get("port", "")
    if host and port.isdigit():
        host = host.strip("[]")
        lookup = alias or (host if port == "22" else f"[{host}]:{port}")
        print("  HostKeyAlias: " + terminal_text(alias, "unset"), file=stream)
        print("  Primary known_hosts lookup name: " + (lookup if lookup.isprintable() else "unavailable"), file=stream)
        for key, label in (("userknownhostsfile", "UserKnownHostsFile"), ("globalknownhostsfile", "GlobalKnownHostsFile")):
            value = fields.get(key, "")
            print(f"  {label}: " + (value if value and value.isprintable() else "unavailable from ssh -G"), file=stream)
        for key, label in (("proxyjump", "ProxyJump"), ("proxycommand", "ProxyCommand"), ("knownhostscommand", "KnownHostsCommand")):
            if fields.get(key):
                print(f"  {label}: configured", file=stream)
    else:
        print("  Effective host-key settings unavailable from ssh -G.", file=stream)
    if client and client.isprintable():
        command = [client] + ssh_options(settings["interactive"]) + [settings["destination"], "true"]
        print("  SSH test: " + " ".join(shlex.quote(token) for token in command), file=stream)


def ssh_settings(system, site):
    host = site.get("host")
    if (not isinstance(host, str) or not HOST.fullmatch(host) or host.startswith(("-", "@"))
            or host.endswith("@") or host.count("@") > 1):
        raise ValueError(f"System {system} needs a valid host (SSH alias or hostname)")
    user = site.get("username")
    if user and "@" not in host:
        if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user):
            raise ValueError(f"Invalid username for system {system}")
        host = user + "@" + host
    python = site.get("python", "python3")
    if not isinstance(python, str) or not re.fullmatch(r"(?:/[A-Za-z0-9_.+/@-]+|[A-Za-z0-9][A-Za-z0-9_.+@-]*)", python):
        raise ValueError(f"System {system} needs a Python executable name or absolute path")
    return host, python


def fleet_targets(path, requested):
    try:
        config = read_json(path)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}, line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if not isinstance(config, dict) or not isinstance(config.get("systems"), dict) or not config["systems"]:
        raise ValueError(f"{path} must contain a nonempty 'systems' object keyed by system ID")
    systems = config["systems"]
    if any(not SYSTEM.fullmatch(key) for key in systems):
        raise ValueError(f"{path} contains an invalid system ID")
    defaults = config.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ValueError(f"'defaults' in {path} must be an object")

    targets = []
    for system in dict.fromkeys(requested or systems):
        if system not in systems:
            raise ValueError(f"Unknown system ID {system!r} in {path}. Available IDs: {', '.join(systems)}")
        if not isinstance(systems[system], dict):
            raise ValueError(f"System {system} must be an object with a 'host' setting")
        site = {**defaults, **systems[system]}
        if site.get("transport", "auto") not in ("local", "ssh", "auto"):
            raise ValueError(f"System {system} transport must be auto, local or ssh")
        if "login_shell" in site and not isinstance(site["login_shell"], bool):
            raise ValueError(f"System {system} needs a boolean for login_shell")
        if site.get("transport") != "local":
            ssh_settings(system, site)
        for key in ("module_init", "site"):
            if site.get(key) is not None and not isinstance(site[key], str):
                raise ValueError(f"System {system} needs a string for {key}")
        targets.append((system, site))
    return targets


def failed(system, status, applications):
    return {"schema": SCHEMA, "system": system, "collected_at": now(), "status": status,
            "applications": {a: {"records": [], "discovery_status": status} for a in applications}}


SSH_HINTS = {
    "ssh_unavailable": "Check that the OpenSSH client is installed on this controller.",
    "ssh_startup_timeout": "Remote Python did not signal startup. Check the SSH alias, login, and configured Python.",
    "remote_collection_timeout": "Remote Python started. Check the last reported stage or increase --host-timeout.",
    "ssh_authentication_failed": "SSH authentication failed. For a password or MFA prompt, run --interactive from a terminal.",
    "ssh_host_key_unknown": "OpenSSH found no trusted key for the reported lookup name. Confirm the name and port of the destination or jump host, then obtain the verified host key or host CA from your site administrator.",
    "ssh_host_key_changed": "The presented key conflicts with trusted host information. Stop and ask your site administrator to confirm the destination or jump host and any key rotation through an independent channel before changing a trusted entry.",
    "ssh_host_key_revoked": "OpenSSH reported a revoked host key. Leave the revocation in place and contact site security about the destination or jump host before reconnecting.",
    "ssh_host_key_failed": "OpenSSH refused host-key verification. Check the destination and each jump host against your site's trusted host records. Use --ssh-debug for any additional client diagnostics.",
    "ssh_dns_failed": "SSH could not resolve a hostname. Check the displayed destination and any configured jump host.",
    "ssh_connection_failed": "The SSH connection failed. Check the displayed destination, port, network and any required gateway.",
    "remote_python_unavailable": "Check the remote startup environment and set python in systems.json to the absolute path of a working Python 3.6+ executable.",
    "remote_python_unsupported": "The remote Python version is too old. Set python in systems.json to a Python 3.6+ executable, or omit it to search PATH automatically.",
    "remote_probe_failed": "Remote Python started but the collector exited. Check the site Python and module setup.",
    "ssh_or_remote_command_failed": "Check SSH access and remote-command support using the configured Python on this host.",
    "invalid_remote_response": "The remote command returned an invalid inventory response. Check remote shell startup and Python.",
    "module_unavailable": "Set module_init in systems.json to the site's Bash module initialization script.",
    "module_init_unreadable": "Check that module_init in systems.json names a readable file on the selected host.",
    "module_init_failed": "Check that the configured module_init script works in noninteractive Bash.",
    "timeout": "Module listing timed out. Check the module environment or increase --module-timeout.",
    "shell_error": "The collector could not start Bash. Check Bash on the selected host.",
    "command_failed": "Module listing failed. Check module initialization on this host.",
}


# Only these bounded OpenSSH fields are suitable for terminal diagnostics.
# Exclude raw commands, environment, free-form server banners and key material.
SSH_NODE = r"[A-Za-z0-9_.:%\[\]-]{1,253}"
SSH_AUTH = r"(?:publickey|password|keyboard-interactive|gssapi-with-mic|gssapi-keyex|hostbased|none)"
SSH_METHODS = SSH_AUTH + "(?:," + SSH_AUTH + ")*"
SSH_REASON = (r"(?:Connection refused|Connection timed out|Operation timed out|No route to host|"
              r"Network is unreachable|Connection reset by peer|Permission denied|Broken pipe|"
              r"No such file or directory|Connection closed by remote host)")
SSH_ERROR_LINES = (
    r"(?:ssh: )?connect to host " + SSH_NODE + r" port \d{1,5}: " + SSH_REASON,
    r"(?:ssh: )?Could not resolve hostname " + SSH_NODE + r": (?:Name or service not known|"
    r"Temporary failure in name resolution|nodename nor servname provided, or not known|Unknown host|"
    r"No address associated with hostname)",
    r"(?:[A-Za-z0-9_.-]{1,64}@" + SSH_NODE + r": )?Permission denied \(" + SSH_METHODS + r"\)\.?",
    r"Host key verification failed\.?",
    r"(?:kex_exchange_identification|ssh_exchange_identification|client_loop: send disconnect): "
    r"(?:read: |write: )?" + SSH_REASON,
    r"Connection (?:closed|reset) by " + SSH_NODE + r" port \d{1,5}",
    r"(?:(?:PTY allocation|exec|shell|subsystem) request failed on channel \d{1,4}|"
    r"channel \d{1,4}: open failed: (?:administratively prohibited: open failed|connect failed: " + SSH_REASON + "))",
    r"mux_client_(?:read_packet|request_session): (?:read header failed: Broken pipe|"
    r"session request failed: Session open refused by peer|master session id request failed)",
)
SSH_DEBUG_LINES = (
    r"debug1: Connecting to " + SSH_NODE + r"(?: \[[0-9A-Fa-f:.%]+\])? port \d{1,5}\.?",
    r"debug1: (?:Connection established\.|Entering interactive session\.|No more authentication methods to try\.|"
    r"Exit status \d{1,3})",
    r"debug1: Authentications that can continue: " + SSH_METHODS,
    r"debug1: Next authentication method: " + SSH_AUTH,
    r'(?:debug1: )?Authenticated to ' + SSH_NODE + r' \((?:\[[0-9A-Fa-f:.]+\]:\d{1,5}|via proxy)\) using "'
    + SSH_AUTH + r'"\.',
)


def ssh_diagnostic_lines(diagnostics):
    for raw in diagnostics[-16384:].split(b"\n"):
        try:
            line = raw.rstrip(b"\r").decode("ascii")
        except UnicodeDecodeError:
            line = ""
        yield line if len(line) <= 512 and line.isprintable() else ""


SSH_KEY_KIND = r"(?:RSA|DSA|ECDSA(?:-SK)?|ED25519(?:-SK)?|XMSS|MLDSA44-ED25519|MLDSA87-P384)(?:-CERT)?"
SSH_KEY_FINGERPRINT = r"(?:SHA256:[A-Za-z0-9+/]{43}=?|MD5:(?:[0-9a-f]{2}:){15}[0-9a-f]{2})"
SSH_KEY_FILE = r"(?:/|~/)[A-Za-z0-9 @._/+%~-]{1,240}"
SSH_HOST_KEY_ERRORS = (
    ("ssh_host_key_revoked", r"The " + SSH_KEY_KIND + " host key for " + SSH_NODE + r" is marked as revoked\."),
    ("ssh_host_key_revoked", SSH_KEY_KIND + " host key for " + SSH_NODE + r" was revoked and you have requested strict checking\."),
    ("ssh_host_key_changed", "Host key for " + SSH_NODE + r" has changed and you have requested strict checking\."),
    ("ssh_host_key_changed", r"The " + SSH_KEY_KIND + " host key for " + SSH_NODE + " has changed,"),
    ("ssh_host_key_changed", "Warning: the " + SSH_KEY_KIND + " host key for '" + SSH_NODE +
     "' differs from the key for the IP address '" + SSH_NODE + "'"),
    ("ssh_host_key_unknown", "No " + SSH_KEY_KIND + " host key is known for " + SSH_NODE + r" and you have requested strict checking\."),
    ("ssh_host_key_failed", r"Host key verification failed\.?"),
)


def ssh_host_key_issue(diagnostics):
    """Recognize OpenSSH's explicit refusals and the fields that explain them."""
    statuses, details = set(), []
    prior_algorithm = None
    for line in ssh_diagnostic_lines(diagnostics):
        status, detail = None, None
        for kind, pattern in SSH_HOST_KEY_ERRORS:
            if re.fullmatch(pattern, line, re.I):
                status, detail = kind, line
                break
        warning = re.fullmatch(r"@+ *(WARNING: (?:REMOTE HOST IDENTIFICATION HAS CHANGED|"
                               r"POSSIBLE DNS SPOOFING DETECTED|REVOKED HOST KEY DETECTED)!) *@+", line)
        if warning:
            status = "ssh_host_key_revoked" if "REVOKED" in line else "ssh_host_key_changed"
            detail = warning.group(1)
        offending = re.fullmatch(r"Offending (?:" + SSH_KEY_KIND + r" key|key for IP) in " + SSH_KEY_FILE + r":\d{1,9}", line)
        if offending:
            status, detail = "ssh_host_key_changed", line
        revoked = re.fullmatch("Host key (" + SSH_KEY_KIND + ") (" + SSH_KEY_FINGERPRINT + ") revoked by file (" + SSH_KEY_FILE + ")", line, re.I)
        offered = re.fullmatch(r"debug1: Server host key: ((?:ssh-|ecdsa-|sk-|mldsa)[A-Za-z0-9.@_-]{1,72}) ("
                               + SSH_KEY_FINGERPRINT + ")", line, re.I)
        if revoked:
            status = "ssh_host_key_revoked"
            detail = "Peer key (unverified): {} {}. OpenSSH revocation file: {}".format(*revoked.groups())
        elif offered:
            detail = "Peer key (unverified): {} {}".format(*offered.groups())
        elif prior_algorithm and re.fullmatch(SSH_KEY_FINGERPRINT + r"\.?", line, re.I):
            detail = "Peer key (unverified): " + prior_algorithm + " " + line.rstrip(".")
        header = re.fullmatch("The fingerprint for the (" + SSH_KEY_KIND + ") key sent by the remote host is", line, re.I)
        prior_algorithm = header.group(1) if header else None
        if status:
            statuses.add(status)
        if detail and detail not in details:
            details.append(detail)
    for status in ("ssh_host_key_revoked", "ssh_host_key_changed", "ssh_host_key_unknown", "ssh_host_key_failed"):
        if status in statuses:
            return status, details[:12]
    return "", []


def print_ssh_diagnostics(code, diagnostics, debug, host_key_details=()):
    if code == 0 and not debug:
        return
    lines = []
    for line in ssh_diagnostic_lines(diagnostics):
        if not line or line in host_key_details:
            continue
        if not any(re.fullmatch(pattern, line, re.I) for pattern in SSH_ERROR_LINES):
            if not debug:
                continue
            # Config filenames and control socket paths can contain private values.
            config = re.fullmatch(r"[^:]{1,256}: (line \d{1,6}: Bad configuration option: [A-Za-z][A-Za-z0-9-]{0,31})", line, re.I)
            mux = re.fullmatch(r"Control socket connect\([^)]{1,256}\): (" + SSH_REASON + ")", line, re.I)
            if config:
                line = config.group(1)
            elif mux:
                line = "Control socket connect: " + mux.group(1)
            elif not any(re.fullmatch(pattern, line, re.I) for pattern in SSH_DEBUG_LINES):
                continue
        if line not in lines:
            lines.append(line)
    ending = "host deadline reached" if code is None else "exit " + str(code)
    if debug:
        print("  SSH debug (" + ending + ", filtered client diagnostics)", file=sys.stderr)
        for line in lines[-12:]:
            print("    " + line, file=sys.stderr)
        if not lines and not host_key_details:
            print("    No recognized SSH diagnostic in the last 16 KiB.", file=sys.stderr)
    elif host_key_details:
        print("  SSH (" + ending + ")", file=sys.stderr)
    elif lines:
        print("  SSH (" + ending + ")  " + lines[-1], file=sys.stderr)
    else:
        print("  SSH (" + ending + "). Use --ssh-debug for filtered client diagnostics.", file=sys.stderr)
    for line in host_key_details:
        print("    " + line, file=sys.stderr)


def ssh_failure_status(code, diagnostics, stage, host_key_status=None):
    if code is None:
        return "remote_collection_timeout" if stage else "ssh_startup_timeout"
    if code == 86 and stage in ("", "started"):
        return "remote_python_unsupported"
    if code == 255:
        if not stage:
            if host_key_status is None:
                host_key_status, _ = ssh_host_key_issue(diagnostics)
            if host_key_status:
                return host_key_status
        diagnostics = diagnostics.lower()
        for status, fragments in (
            ("ssh_authentication_failed", (b"permission denied (", b"permission denied, please try again",
                                           b"authentication failed", b"too many authentication failures")),
            ("ssh_dns_failed", (b"could not resolve hostname",)),
            ("ssh_connection_failed", (b"connection refused", b"connection timed out", b"operation timed out",
                                       b"connection reset", b"connection closed", b"no route to host",
                                       b"network is unreachable")),
        ):
            if any(fragment in diagnostics for fragment in fragments):
                return status
    if not stage and code in (126, 127):
        return "remote_python_unavailable"
    return "remote_probe_failed" if stage and code != 255 else "ssh_or_remote_command_failed"


@contextlib.contextmanager
def interactive_log_channel(enabled):
    if not enabled:
        yield None, None
        return
    # OpenSSH -E writes its own log into the FIFO. Native MFA instructions
    # and external authentication helpers retain the terminal on stderr.
    with contextlib.ExitStack() as resources:
        try:
            directory = resources.enter_context(tempfile.TemporaryDirectory(prefix="inventory-ssh-"))
            path = os.path.join(directory, "client-log")
            os.mkfifo(path, 0o600)
            stream = resources.enter_context(os.fdopen(os.open(path, os.O_RDWR | os.O_NONBLOCK), "rb", buffering=0))
        except OSError:
            print("  SSH diagnostic capture is unavailable. Read the native SSH warning on this terminal.",
                  file=sys.stderr, flush=True)
            yield None, None
            return
        yield path, stream


def stream_ssh(ssh, interactive, timeout, module_names, log_pipe=None, progress_timeout=SSH_IDLE_SECONDS):
    """Read live protocol lines and return frames, without relaying arbitrary remote output."""
    frames = []
    stage = ""
    diagnostics = b""
    pending = bytearray()
    start = time.monotonic()
    hard_deadline = start + (timeout if timeout is not None else max(SSH_MAX_SECONDS, progress_timeout))
    deadline = hard_deadline if timeout is not None else start + min(SSH_IDLE_SECONDS, progress_timeout)
    observed_stages = set()

    def accept_line(raw):
        nonlocal stage, deadline
        if stage == "started" and len(raw) <= 320 and raw.startswith(PYTHON_INFO.encode()):
            version, _, path = raw[len(PYTHON_INFO):].decode("ascii", "replace").partition("\t")
            if re.fullmatch(r"3\.\d{1,3}\.\d{1,3}", version):
                location = " at " + path if re.fullmatch(r"/[A-Za-z0-9_./+@ -]{1,250}", path) else ""
                print("  Using Python " + version + location, file=sys.stderr, flush=True)
        elif raw.startswith(FRAME.encode()):
            if len(frames) < 2:
                frames.append(bytes(raw[len(FRAME):]))
        elif len(raw) <= 256 and raw.startswith(STAGE.encode()):
            payload = raw[len(STAGE):].decode("ascii", "replace")
            name, separator, module = payload.partition("\t")
            name, indexed, root_index = name.partition("/")
            if indexed and (name not in ("ffmpeg", "libraries", "component_cves") or not re.fullmatch(r"[1-9][0-9]{0,3}", root_index)):
                return
            if name not in PROBE_STAGES or (not stage and name != "started"):
                return
            per_module = name in ("load", "show", "ffmpeg", "libraries", "component_cves")
            if bool(separator) != per_module or (per_module and (not NAME.fullmatch(module)
                                                                 or not module_base(module, module_names))):
                return
            key = (name, module, root_index or "1")
            if timeout is None and key not in observed_stages:
                observed_stages.add(key)
                deadline = min(hard_deadline, time.monotonic() + progress_timeout)
            stage = name
            detail = " " + module if module else ""
            if indexed:
                detail += " (install root " + root_index + ")"
            print("  " + PROBE_STAGES[name] + detail, file=sys.stderr, flush=True)

    # Give SSH a regular file for stdin so a blocked login cannot block a write of the collector.
    with open(__file__, "rb") as source, subprocess.Popen(
        ssh, stdin=source, stdout=subprocess.PIPE, stderr=None if interactive else subprocess.PIPE,
    ) as process, selectors.DefaultSelector() as streams:
        streams.register(process.stdout, selectors.EVENT_READ)
        if process.stderr is not None:
            streams.register(process.stderr, selectors.EVENT_READ)
        if log_pipe is not None:
            streams.register(log_pipe, selectors.EVENT_READ)
        try:
            while streams.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, frames, diagnostics, stage
                # The controller holds the FIFO open. Drain the last messages
                # after SSH closes stdout, then stop once the process has exited.
                if log_pipe is not None and list(streams.get_map()) == [log_pipe.fileno()]:
                    if process.poll() is not None and not streams.select(0):
                        break
                    remaining = min(remaining, 0.1)
                for key, _ in streams.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        streams.unregister(key.fileobj)
                        if key.fileobj is process.stdout and pending:
                            accept_line(pending.rstrip(b"\r"))
                        continue
                    if key.fileobj is not process.stdout:
                        diagnostics = (diagnostics + chunk)[-16384:]
                        continue
                    # Continue the search at the boundary of the previous partial line.
                    start = len(pending)
                    pending.extend(chunk)
                    end = pending.find(b"\n", start)
                    while end != -1:
                        accept_line(pending[:end].rstrip(b"\r"))
                        del pending[:end + 1]
                        end = pending.find(b"\n")
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
            return code, frames, diagnostics, stage
        except subprocess.TimeoutExpired:
            return None, frames, diagnostics, stage
        finally:
            if process.poll() is None:
                process.kill()


def remote_probe_command(config, configured_python=None, login_shell=True):
    """Select a Python on the target without consuming the probe script on stdin."""
    candidates = [configured_python] if configured_python else (
        ["python3"] + ["python3." + str(minor) for minor in range(15, 5, -1)] + ["python"]
    )
    # OpenSSH hands this command to the user's login shell. Keep the quoted
    # POSIX program on one line so csh/tcsh can pass it intact to sh or bash.
    launcher = (
        'config=$1; shift; best=5; failure=127; selected=; '
        'for candidate do '
        'command -v "$candidate" >/dev/null 2>&1 || continue; '
        'minor=$("$candidate" -E -S -c '
        "'import sys; print(sys.version_info[1] if sys.version_info[0] == 3 else 0)' "
        '</dev/null 2>/dev/null) || continue; '
        'case "$minor" in [0-9]|[0-9][0-9]) ;; *) continue ;; esac; '
        'failure=86; '
        'if [ "$minor" -gt "$best" ]; then best=$minor; selected=$candidate; fi; '
        'done; '
        '[ -n "$selected" ] || exit "$failure"; exec "$selected" - _probe "$config"'
    )
    shell = ["bash", "-lc"] if login_shell else ["/bin/sh", "-c"]
    if login_shell:
        # Login profiles can read stdin, print a greeting, or define an
        # unexported module function. Hand Python the original probe stream.
        launcher = ('for fn in module _module_raw __module_raw; do '
                    'if declare -F "$fn" >/dev/null; then export -f "$fn"; fi; done; '
                    'exec 0<&9 9<&-; ') + launcher
    arguments = shell + [launcher, "inventory", json.dumps(config, separators=(",", ":"))] + candidates
    if login_shell:
        arguments = ["/bin/sh", "-c", 'exec 9<&0 </dev/null 2>&1; exec "$@"', "inventory"] + arguments
    return " ".join(shlex.quote(argument) for argument in arguments)


def fleet_scan_options(args):
    component_cves = getattr(args, "component_cves", False)
    full = getattr(args, "bundled_libs", False) or component_cves
    timeout = getattr(args, "bundle_timeout", None)
    return {"ffmpeg_only": args.resolve and not full, "bundled_libs": full, "component_cves": component_cves,
            "bundle_timeout": timeout if timeout is not None else (300 if full else 15)}


def remote(system, site, applications, args):
    host, python = ssh_settings(system, site)
    # The remote probe only needs discovery selectors. Keep local policy digests
    # and advisory text out of the SSH command, including large private catalogs.
    selectors = {k: {f: a[f] for f in ("version_scheme", "module_names", "executables", "root_variables") if f in a}
                 for k, a in applications.items()}
    config = {"system": system, "applications": selectors, "module_init": site.get("module_init", ""),
              "resolve": args.resolve, "spider": args.spider, "timeout": args.module_timeout}
    scan_options = fleet_scan_options(args)
    if scan_options["bundled_libs"] or scan_options["ffmpeg_only"]:
        config.update(scan_options)
    login_shell = getattr(args, "login_shell", None)
    if login_shell is None:
        login_shell = site.get("login_shell", True)
    command = remote_probe_command(config, python if "python" in site else None, login_shell)
    debug = getattr(args, "ssh_debug", False)
    print("  Waiting for SSH login and remote Python startup", file=sys.stderr, flush=True)
    module_names = {name.casefold() for app in applications.values() for name in app["module_names"]}
    try:
        with interactive_log_channel(args.interactive) as (log_path, log_pipe):
            debug = debug and (not args.interactive or log_path is not None)
            ssh = ["ssh"] + ssh_options(args.interactive, debug) + [host, command]
            if log_path is not None:
                ssh[1:1] = ["-E", log_path]
            stage_timeout = max(SSH_IDLE_SECONDS, args.module_timeout + 30, config.get("bundle_timeout", 0) + 30)
            code, frames, diagnostics, stage = stream_ssh(ssh, args.interactive, args.host_timeout, module_names,
                                                         log_pipe, progress_timeout=stage_timeout)
    except OSError:
        status = "ssh_unavailable"
    else:
        host_key_status, host_key_details = ssh_host_key_issue(diagnostics) if code == 255 and not stage else ("", [])
        print_ssh_diagnostics(code, diagnostics, debug, host_key_details)
        if code != 0:
            status = ssh_failure_status(code, diagnostics, stage, host_key_status)
        else:
            try:
                result = json.loads(frames[0]) if len(frames) == 1 else None
                if not isinstance(result, dict) or result.get("schema") != SCHEMA or result.get("system") != system:
                    raise ValueError()
                if not isinstance(result.get("applications"), dict) or result.get("status") not in (
                    "ok", "module_unavailable", "module_init_unreadable", "module_init_failed",
                    "timeout", "shell_error", "load_failed", "command_failed",
                ):
                    raise ValueError()
                for app_id in applications:
                    app_data = result["applications"].get(app_id)
                    if (not isinstance(app_data, dict) or not isinstance(app_data.get("records"), list)
                            or not isinstance(app_data.get("discovery_status"), str)):
                        raise ValueError()
            except (ValueError, TypeError):
                status = "invalid_remote_response"
            else:
                result["transport"] = "ssh"
                if result["status"] in SSH_HINTS:
                    print("  " + SSH_HINTS[result["status"]], file=sys.stderr, flush=True)
                return result
    print("  " + SSH_HINTS[status], file=sys.stderr, flush=True)
    result = failed(system, status, applications)
    if config.get("bundled_libs") or config.get("ffmpeg_only"):
        result.update(bundled_libraries_requested=True, component_cves_requested=config["component_cves"],
                      library_scan_scope="tecplot_ffmpeg" if config["ffmpeg_only"] else "full")
    return result


def rows(snapshots, apps):
    for snap in snapshots:
        for app_id, app in apps.items():
            observed = snap.get("applications", {}).get(app_id)
            if not observed:
                yield {"system": snap["system"], "site": snap.get("site"), "application": app_id, "status": "not_collected", "latest_release": app.get("latest_release")}
                continue
            if not observed["records"]:
                status = "not_visible" if observed["discovery_status"] == "ok" else observed["discovery_status"]
                if status == "not_visible" and observed.get("spider_status") == "partial_or_unsupported":
                    status = "not_visible_spider_incomplete"
                yield {"system": snap["system"], "site": snap.get("site"), "application": app_id, "status": status, "latest_release": app.get("latest_release")}
            for r in observed["records"]:
                status, source = compare_release(r, app)
                resolved = r.get("resolution", {}).get("executables", [])
                executable_records = r.get("executables", []) + [p for p in resolved if p["evidence"] != "preexisting_path"]
                maintenance = maintenance_assessment(r, app, status)
                yield {
                    "system": snap["system"], "site": snap.get("site"), "application": app_id, "module": r["module"],
                    **maintenance, **security_assessment(r, app, status, maintenance, snap.get("platform")),
                    "module_version": r["module_version"], "latest_release": app.get("latest_release"),
                    "status": status, "release_evidence": source, "availability": r["availability"],
                    "default_for": "; ".join(r.get("default_for", [])),
                    "modulefile": r.get("modulefile", {}).get("path"),
                    "modulefile_realpath": r.get("modulefile", {}).get("realpath"),
                    "modulefile_sha256": r.get("modulefile", {}).get("sha256"),
                    "listed_modulepaths": "; ".join(r.get("listed_modulepaths", [])),
                    "path_dirs": "; ".join(r.get("path_dirs", [])),
                    "alias_targets": "; ".join(r.get("alias_targets", [])),
                    "install_roots": "; ".join(dict.fromkeys(p["path"] for p in r.get("install_roots", []))),
                    "install_realpaths": "; ".join(dict.fromkeys(p["realpath"] for p in r.get("install_roots", []) if p.get("realpath"))),
                    "executables": "; ".join(dict.fromkeys(p["path"] for p in executable_records)),
                    "executable_realpaths": "; ".join(dict.fromkeys(p["realpath"] for p in executable_records)),
                    "preexisting_executables": "; ".join(dict.fromkeys(p["path"] for p in resolved if p["evidence"] == "preexisting_path")),
                    "product_release": r.get("product_metadata", {}).get("release"),
                    "product_version": r.get("product_metadata", {}).get("version"),
                    "product_description": r.get("product_metadata", {}).get("description"),
                    "show_status": r.get("show_status"), "resolution_status": r.get("resolution", {}).get("status", "not_requested"),
                }


def md_cell(x):
    return str("—" if x is None or x == "" else x).replace("|", "\\|").replace("\n", " ")


def md_text_cell(value):
    text = html.escape(terminal_text(value), quote=False)
    return re.sub(r"([\\`*_\[\]()!~])", r"\\\1", text).replace("|", "&#124;")


def empty_discovery_note(snap, data):
    status = data.get("discovery_status", "not_collected")
    if status != "ok":
        return "Visibility unknown (" + status + ")."
    if data.get("records"):
        return "Listed in the module hierarchy only. Establish the module's prerequisite environment."
    count = snap.get("available_module_count")
    if count is None:
        return "No matching modules. This snapshot did not record the module count."
    if count == 0:
        return "module -t avail returned 0 recognizable module names. Check the site's module initialization and MODULEPATH."
    return (f"module -t avail listed {count} module names with no matching names for this application. "
            "Check the site's application module name against the catalog.")


MODULE_ENVIRONMENT_CHECK = ("Compare MODULEPATH and module -t avail in a normal login on this host. "
                            "If the paths differ, set module_init to the site's Bash setup script.")


def module_environment_fields(snap, apps):
    context = snap.get("module_environment")
    if not isinstance(context, dict) or not context:
        return []
    selected = [v for k, v in snap.get("applications", {}).items() if k in apps]
    if all(data.get("discovery_status") == "ok" and data.get("spider_status") != "partial_or_unsupported"
           and any(r.get("availability") == "visible" for r in data.get("records", [])) for data in selected):
        return []
    source_names = {"configured": "configured module_init script", "MODULESHOME": "$MODULESHOME/init/bash",
                    "inherited": "module command inherited by the probe", "system": "system module initialization script"}
    fields = [("Module backend", context.get("backend") or "unknown"),
              ("Initialized from", source_names.get(context.get("init_source"), "unknown"))]
    paths = context.get("modulepaths") or []
    fields.extend(("MODULEPATH", p) for p in paths or ["No absolute module search paths recorded"])
    return fields


def no_security_actions(records):
    assessments = [(r.get("security_status"), r.get("ffmpeg_review", {}).get("status")) for r in records]
    if any(status == "approved_files" for _, status in assessments):
        return "The recorded FFmpeg artifacts matched site-approved SHA-256 values. See the coverage by system below."
    if any(status == "inventory_only" for _, status in assessments):
        return "FFmpeg inventory recorded. See the bundled executable version and advisory coverage by module."
    if not any(status == "no_match" for status, _ in assessments):
        return "No installations assessed against an advisory. Check discovery and catalog coverage below."
    return "No catalog actions identified in the collected evidence. See coverage by system below."


def library_scope_notes(snapshots):
    """Describe the requested coverage independently of whether each host was reached."""
    modes = {}
    for snap in snapshots:
        scope = snap.get("library_scan_scope")
        if scope is None and snap.get("bundled_libraries_requested"):
            scope = "full"  # Snapshots predating the targeted scan used a full native inventory.
        if scope == "tecplot_ffmpeg":
            note = ("Routine scope covers Simulink evidence for MATLAB and FFmpeg in selected Tecplot directories. "
                    "Bundled ffmpeg executables report their versions for comparison with reviewed upstream releases. "
                    "Other native libraries and package-wide CVE matching require a broader scan.")
        elif scope == "full":
            note = ("Full native inventory requested. " +
                    ("Package CVE matching requested." if snap.get("component_cves_requested")
                     else "Package CVE matching was skipped."))
        else:
            continue
        modes[note] = modes.get(note, 0) + 1
    return [note if count == len(snapshots) else "{} of {} systems: {}".format(count, len(snapshots), note)
            for note, count in modes.items()]


def security_path_fields(finding):
    """Format only path evidence saved on the collecting system."""
    if finding.get("component") == "ffmpeg":
        fields = [("Observed FFmpeg path", p) for p in finding.get("artifact_examples", [])]
        for item in finding.get("external_candidates", []):
            fields.append(("External static candidate", "{} needs {}: {} via {} (resolves to {})".format(
                item["consumer"], item["needed"], item["path"], item["source"], item["realpath"])))
        for item in finding.get("unresolved_references", []):
            fields.append(("Unresolved dependency", "{} needs {}".format(item["consumer"], item["needed"])))
        return fields
    fields = []
    component = finding.get("component_evidence") or {}
    paths = finding.get("path_evidence", [])
    if finding.get("install_root"):
        fields.append(("Confirmed install root", finding["install_root"]))
    if component:
        status = component.get("status", "unknown")
        check = ("Verified" if status == "verified" else "Review required (" + status.replace("_", " ") + ")")
        if component.get("reason"):
            check += ". " + component["reason"]
        fields.append(("Simulink library check", check))
        if component.get("path"):
            fields.append(("Observed Simulink library", component["path"]))
        if component.get("realpath"):
            label = "Canonical Simulink library" if status == "verified" else "Canonical library target (unverified)"
            fields.append((label, component["realpath"]))
    elif finding.get("component") == "simulink":
        fields.append(("Simulink library evidence", "Recollect to capture the library path and verification result."))

    for info in paths:
        kind = info.get("kind")
        if kind not in ("Installation root", "MATLAB executable", "Modulefile", "Release metadata"):
            kind = "Filesystem path"
        if info.get("path"):
            fields.append((kind + " (observed)", info["path"]))
        if info.get("realpath") and info["realpath"] != info.get("path"):
            fields.append((kind + " (resolved)", info["realpath"]))
        if info.get("symlink_trace_status") == "incomplete":
            problem = (info.get("symlink_trace_error") or "unresolved").replace("_", " ")
            fields.append((kind + " link check", problem))
        elif info.get("validation_status"):
            fields.append((kind + " check", info["validation_status"].replace("_", " ")))

    # A directory symlink can appear in the traces of an executable, metadata
    # and the library. Report its exact readlink target once for this finding.
    links = set()
    incomplete = "path_evidence" not in finding and not component
    for info in ([component] if component else []) + paths:
        for hop in info.get("symlink_chain", []):
            link, target = hop.get("path"), hop.get("target")
            if link and target and (link, target) not in links:
                fields.append(("Symlink -> immediate target", link + " -> " + target))
                links.add((link, target))
        if info.get("symlink_trace_status") == "not_collected":
            incomplete = True
    if incomplete:
        fields.append(("Link evidence", "The snapshot has incomplete link history. Recollect on the target for the full chain."))
    return fields


def markdown_literal(value):
    """Render filesystem evidence literally, including links or backticks in filenames."""
    text = terminal_text(value)
    delimiter = "`" * (1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    return delimiter + " " + text + " " + delimiter


def component_cve_report_lines(snapshots, apps, summary_only=False):
    if not any(s.get("component_cves_requested") for s in snapshots):
        return "", []
    lines = ["", "## Packaged-component advisory candidates", "",
             "Grype checks identified packages against the database installed at each site when available. "
             "Review each candidate against the vendor build, backports and reachable features. "
             "Unidentified libraries and code embedded in other binaries can escape package matching."]
    status_text = {"scanner_unavailable": "Grype unavailable on the collecting host",
                   "scanner_unsupported": "Scanner integration unavailable on this platform",
                   "scanner_inside_root": "The Grype executable resolves inside the product root",
                   "database_unavailable": "Local database missing, stale or unusable",
                   "database_empty": "Local database contains no vulnerability providers; no advisory coverage",
                   "scanner_failed": "Grype failed", "invalid_output": "Scanner output incomplete or unsupported",
                   "output_limit": "Scanner output exceeded the file-size limit", "timeout": "Scanner timed out",
                   "no_packages_identified": "No components identified; vulnerability coverage unknown",
                   "no_matches": "No matches among the identified components", "candidates": "Review candidates"}
    root_count = coverage_gaps = candidates = observed_native = unidentified_native = 0
    brief = []
    for snap in snapshots:
        if not snap.get("component_cves_requested"):
            lines.extend(["", "### " + markdown_literal(snap["system"]), "", "Package scanning was not requested."])
            continue
        groups = {}
        missing = []
        for app, product in snap.get("applications", {}).items():
            if app not in apps:
                continue
            for record in product.get("records", []):
                module = record["module"]
                scans = record.get("bundled_libraries", [])
                if not scans:
                    missing.append(module)
                for scan in scans:
                    modules, _ = groups.setdefault(scan["root"], ([], scan))
                    if module not in modules:
                        modules.append(module)
        lines.extend(["", "### " + markdown_literal(snap["system"]), ""])
        if not groups:
            lines.append("No installation root with a package assessment in this snapshot.")
            if summary_only:
                brief.append("{} | No installation root assessed.".format(snap["system"]))
        coverage_gaps += len(missing) or int(not groups)
        if missing:
            lines.append("Modules without an assessed root: " + ", ".join(map(markdown_literal, missing)) + ".")
            if summary_only:
                brief.append("{} | Modules without an assessed root: {}.".format(snap["system"], ", ".join(missing)))
        for root, (modules, bundle) in groups.items():
            scan = bundle.get("component_cves", {})
            root_count += 1
            candidates += scan.get("match_count", 0)
            observed = {f["realpath"] for f in bundle.get("files", []) if f.get("status") == "observed"}
            evidence = scan.get("native_file_evidence", {}).get("packages_by_realpath", {})
            unmatched = len(observed.difference(evidence))
            observed_native += len(observed)
            unidentified_native += unmatched
            gap = (bundle.get("status") != "complete" or unmatched > 0
                   or scan.get("status") not in ("candidates", "no_matches"))
            coverage_gaps += int(gap)
            if summary_only:
                if gap or scan.get("match_count"):
                    state = status_text.get(scan.get("status"), "No package assessment")
                    brief.append("{} | {} | {} | {}".format(snap["system"], ", ".join(modules), root, state))
                    if unmatched:
                        brief.append("Files without package and version evidence: {} of {}.".format(unmatched, len(observed)))
                    if bundle.get("status") != "complete":
                        brief.append("Native file inventory incomplete.")
                    for row in scan.get("matches", [])[:5]:
                        brief.append("{}  {}  {}  {}".format(row["id"], row["package"], row["version"] or "unknown version",
                                                            row["severity"] or "unknown severity"))
                    if scan.get("match_count", 0) > 5:
                        brief.append("First five advisory candidates shown for this root. See report.md for details.")
                continue
            lines.extend(["", "- " + markdown_literal(root) + " (" + ", ".join(map(markdown_literal, modules)) + ") — "
                          + status_text.get(scan.get("status"), "No package assessment for this root") + "."])
            if observed:
                lines.append("  - Native files without direct package and version evidence: {} of {}. "
                             "See `bundled-libraries.csv` for individual paths.".format(unmatched, len(observed)))
            if bundle.get("status") != "complete":
                lines.append("  - Native file inventory incomplete. Check the root's scan status and issues in `snapshot.json`.")
            if "match_count" not in scan:
                continue
            lines.append("  - {} identified packages, {} advisory matches. Grype {}. Database build {}.".format(
                scan["identified_components"], scan["match_count"], markdown_literal(scan.get("scanner_version") or "unknown"),
                markdown_literal(scan.get("database", {}).get("built") or "unreported")))
            for row in scan["matches"][:20]:
                label = " ".join(map(markdown_literal, (row["id"], row["severity"] or "unknown severity",
                                                        row["package"], row["version"] or "unknown version")))
                fix = ", ".join(row["fix_versions"]) or row["fix_state"] or "unspecified"
                locations = ", ".join(map(markdown_literal, row["locations"])) or "unreported"
                cves = [row["id"]] if re.fullmatch(r"CVE-\d{4}-\d{4,}", row["id"]) else row["related_cves"]
                refs = " ".join("[{}](https://nvd.nist.gov/vuln/detail/{})".format(c, c) for c in cves)
                lines.append("  - " + label + ". Fix: " + markdown_literal(fix) + ". Locations: " + locations + ". " + refs)
            if scan["match_count"] > 20:
                lines.append("  - First 20 matches shown. The snapshot retained {} of {}.".format(
                    len(scan["matches"]), scan["match_count"]))
    summary = ("Package scan: {} advisory {} across {} installation {}. {} coverage {} {} review."
               .format(candidates, "candidate" if candidates == 1 else "candidates",
                       root_count, "root" if root_count == 1 else "roots", coverage_gaps,
                       "gap" if coverage_gaps == 1 else "gaps", "requires" if coverage_gaps == 1 else "require"))
    if observed_native:
        summary += " Native files without direct package and version evidence: {} of {}.".format(
            unidentified_native, observed_native)
    return summary, brief if summary_only else lines


def ffmpeg_version_evidence(item):
    """Rank measured versions before banner hints and missing versions."""
    probe = item.get("version_probe") or {}
    if probe.get("status") == "ok" and isinstance(probe.get("version"), str) and probe["version"]:
        return 0, probe["version"]
    hint = item.get("version_hint")
    if isinstance(hint, str) and hint:
        return 1, hint
    return 2, ""


def ffmpeg_version_label(item):
    rank, version = ffmpeg_version_evidence(item)
    if rank == 0:
        return "{} (-version)".format(version)
    if rank == 1:
        return "{} (embedded banner hint)".format(version)
    return "Unknown"


def ffmpeg_helper_observations(review):
    """Select the strongest evidence per resolved executable, keeping conflicting versions."""
    by_target = {}
    for scan in review.get("roots", []):
        for item in scan.get("files", []):
            if item.get("component_name") == "ffmpeg" and item.get("path"):
                target = item.get("realpath") or item["path"]
                by_target.setdefault(target, []).append(item)

    ranked = [[], [], []]
    for target, aliases in sorted(by_target.items()):
        versions = {}
        # Prefer the resolved path when aliases provide the same version evidence.
        for item in sorted(aliases, key=lambda a: (a["path"] != target, a["path"])):
            versions.setdefault(ffmpeg_version_evidence(item), item)
        strongest = min(versions)[0]
        ranked[strongest].extend(versions[key] for key in sorted(versions) if key[0] == strongest)
    return [item for group in ranked for item in group]


def ffmpeg_version_fields(review, helper_limit=4):
    """Describe the observed helpers. Pass None for complete Markdown detail."""
    fields = []
    helpers = ffmpeg_helper_observations(review)
    shown = helpers[:helper_limit]
    for item in shown:
        probe = item.get("version_probe") or {}
        release = item.get("release_review")
        fields.append(("FFmpeg CLI version", ffmpeg_version_label(item)))
        fields.append(("FFmpeg executable", item["path"]))
        if release:
            fields.append(("Release review", release["summary"]))
            fixes = release.get("later_fixes") or []
            fix_releases = release.get("fix_releases") or []
            if helper_limit is None and fixes and (len(fix_releases) > 1 or len(fixes) > 3):
                if fix_releases:
                    fields.append(("Upstream releases listing fixes", ", ".join(fix_releases)))
                fields.append(("Upstream CVEs", ", ".join(fixes)))
            if release.get("reviewed") and release["reviewed"] not in release["summary"]:
                fields.append(("Catalog reviewed", release["reviewed"]))
            if release.get("source"):
                fields.append(("Release source", release["source"]))
        elif probe.get("status"):
            fields.append(("Version check", probe["status"].replace("_", " ")))
        else:
            fields.append(("Version check", "Recollect to read this executable's -version output."))
    if len(helpers) > len(shown):
        fields.append(("More executables", "{} additional observations in assessment.json".format(len(helpers) - len(shown))))
    if not helpers:
        fields.append(("FFmpeg CLI version", "Unknown. No bundled ffmpeg executable was recorded."))
    if review.get("checksum_policy") == "not_configured":
        fields.append(("Checksum policy", "No site checksum policy configured."))
    return fields


def md_source(source, label=None):
    if isinstance(source, str) and re.fullmatch(r"https?://[^\s<>|\\]+", source):
        url = "<" + html.escape(source, quote=False) + ">"
        return "[{}]({})".format(md_text_cell(label), url) if label else url
    return md_text_cell(source)


def ffmpeg_security_cells(item, finding, vendor):
    release = item.get("release_review") or {}
    observed = "FFmpeg " + md_text_cell(ffmpeg_version_label(item))
    if item.get("path"):
        observed += "<br>" + md_text_cell(item["path"])
    if finding:
        groups = [md_text_cell(finding["id"])]
        for fixed, cves in sorted(release.get("fixes_by_release", {}).items(),
                                  key=lambda pair: ffmpeg_release_number(pair[0])):
            groups.append(md_text_cell(fixed + ": " + ", ".join(cves)))
        action = "Check the installed build for vendor or site backports. If fixes are missing, deploy a compatible patched build."
        if release.get("latest"):
            action += " Reviewed branch release {} as of {}.".format(release["latest"], release["reviewed"])
        sources = [md_source(finding["source"], "FFmpeg security fixes")]
        if vendor and release.get("upstream_base") == vendor["previous"]:
            action += " {} replaced bundled FFmpeg {} with {} for security reasons.".format(
                vendor["product_release"], vendor["previous"], vendor["replacement"])
            sources.append(md_source(vendor["source"], "Vendor release notes"))
            example = vendor.get("upstream_example_cve")
            if example:
                action += " {} identifies upstream FFmpeg {} as affected.".format(example, vendor["previous"])
                sources.append(md_source("https://nvd.nist.gov/vuln/detail/" + example, "NVD record"))
        return ["Review required", observed, "<br>".join(groups), md_text_cell(action), "<br>".join(sources)]

    if release:
        status = ("No later CVE fix listed" if release["status"] in ("matches_branch", "behind_branch")
                  else "CVE status unknown")
        return [status, observed, "—", md_text_cell(release["summary"]), md_source(release.get("source"), "FFmpeg security fixes")]
    probe = item.get("version_probe") or {}
    reason = ("Version check returned " + probe["status"].replace("_", " ") + "." if probe.get("status")
              else "No measured executable version is available for comparison.")
    return ["CVE status unknown", observed, "—", md_text_cell(reason), "—"]


def md_finding_location(finding, review, helpers):
    paths = finding.get("artifact_examples") or []
    if not paths:
        if finding["id"] == "BUNDLED-FFMPEG" and not helpers:
            return "FFmpeg CLI version unknown"
        return md_text_cell(finding.get("install_root") or "—")
    # A hash finding can include a mix of executables, aliases and shared libraries.
    # Attach a version only to paths for which the probe actually measured one.
    measured = {p: set() for p in paths}
    for scan in review.get("roots", []):
        for item in scan["files"]:
            if item.get("path") in measured and item.get("component_name") == "ffmpeg":
                if ffmpeg_version_evidence(item)[0] == 0:
                    measured[item["path"]].add(ffmpeg_version_label(item))
    locations = []
    for path in paths:
        versions = ", ".join(sorted(measured[path]))
        locations.append(md_text_cell(path + (" — FFmpeg " + versions if versions else "")))
    return "<br>".join(locations)


def markdown_security_rows(records, apps):
    action_rows, observation_rows = [], []
    for row in records:
        identity = [md_text_cell(row["system"]), md_text_cell(row.get("module"))]
        app = apps[row["application"]]
        review = row.get("ffmpeg_review") or {}
        helpers = ffmpeg_helper_observations(review)
        remaining = {(item["path"], ffmpeg_version_evidence(item)[1]): item for item in helpers}
        findings = row.get("security_findings", [])
        for finding in findings:
            paths = finding.get("artifact_examples") or []
            if finding["id"] == "FFMPEG-RELEASE" and paths:
                item = remaining.pop((paths[0], finding.get("observed_version")), None)
                if item:
                    cells = ffmpeg_security_cells(item, finding, app.get("ffmpeg_vendor_update"))
                    action_rows.append(identity + cells)
                    continue
            location = md_finding_location(finding, review, helpers)
            action_rows.append(identity + [md_text_cell(finding["status"].replace("_", " ").capitalize()), location,
                                           md_text_cell(finding["id"]), md_text_cell(finding["action"]),
                                           md_source(finding.get("source"))])
        if review and app.get("version_scheme") == "tecplot":
            for item in remaining.values():
                observation_rows.append(identity + ffmpeg_security_cells(item, None, None))
            if not helpers and not any(f["id"] == "BUNDLED-FFMPEG" for f in findings):
                observation_rows.append(identity + ffmpeg_security_cells({}, None, None))
    return ["| " + " | ".join(cells) + " |" for cells in action_rows + observation_rows]


def ffmpeg_report_lines(records):
    reviewed = [row for row in records if row.get("ffmpeg_review")]
    if not reviewed:
        return []
    lines = ["", "## Bundled FFmpeg evidence", "",
             "Each hash decision applies to one observed artifact and the site's configured policy. "
             "The file inventory is in `bundled-libraries.csv`. Full native scans also record declared "
             "dependencies and static loader candidates in `snapshot.json`. Runtime selection requires separate evidence."]
    labels = {"affected": "site-listed affected file", "unverified": "unverified file",
              "unmatched": "SHA-256 absent from the configured site policy", "approved": "site-approved SHA-256",
              "not_configured": "observed SHA-256"}
    for row in reviewed:
        review = row["ffmpeg_review"]
        heading = " · ".join(markdown_literal(value) for value in (row["system"], row["module"]))
        lines.extend(["", "### " + heading, ""])
        if row.get("observed_release"):
            lines.append("Application release " + markdown_literal(row["observed_release"]) + " (" +
                         markdown_literal(row.get("release_evidence", "unknown")) + ").")
        for label, value in ffmpeg_version_fields(review, helper_limit=None):
            lines.append("- **" + label + "** " + markdown_literal(value))
        if review.get("checksum_policy") == "configured":
            lines.append("- **Checksum policy source** " + markdown_literal(review["source"]))
        lines.append("")
        if not review["roots"]:
            lines.append("No installation root was scanned for this module.")
        for scan in review["roots"]:
            files = scan["files"]
            scope = "selected Tecplot directories" if scan.get("scope") == "tecplot_ffmpeg" else "full native inventory"
            lines.append("- " + markdown_literal(scan["root"]) + " — " + markdown_literal(scan["scan_status"])
                         + " ({}), {} FFmpeg artifact paths.".format(scope, len(files)))
            examples = sorted(files, key=lambda item: (list(labels).index(item["hash_assessment"]), item["path"] or ""))
            for item in examples[:4]:
                lines.append("  - " + markdown_literal(item["path"]) + " — " + labels[item["hash_assessment"]]
                             + (" " + markdown_literal(item["sha256"]) if item["sha256"] else ""))
            if len(files) > 4:
                lines.append("  - All {} paths and their hash decisions are in `assessment.json`.".format(len(files)))
    return lines


def summary_rows(snapshots, apps, records):
    summary = []
    for snap in snapshots:
        for app_id, app in apps.items():
            data = snap.get("applications", {}).get(app_id, {})
            subset = [r for r in records if r["system"] == snap["system"] and r["application"] == app_id]
            visible = [r for r in subset if r.get("availability") == "visible"]
            states = {r["status"] for r in visible}
            maintenance = {r.get("maintenance_status") for r in visible}
            default = [r for r in visible if r.get("default_for")]
            defaults = list(dict.fromkeys(r["module"] + ": " + r["status"] for r in default))
            if not visible:
                review = empty_discovery_note(snap, data)
            elif states == {"older_release"}:
                review = "Only older release families indicated"
            elif states == {"newer_than_baseline"}:
                review = "Refresh vendor baseline"
            elif "matches_release" in states:
                review = "Target release indicated"
            else:
                review = "Review incomplete or conflicting evidence"
            if "older_reviewed_update" in maintenance:
                review += "; older maintenance level indicated"
            if "update_evidence_conflict" in maintenance:
                review += "; conflicting update evidence"
            if maintenance & {"target_not_verified", "installed_update_unknown", "release_not_resolved"}:
                review += "; maintenance not fully verified"
            if any(r["status"] == "older_release" for r in default) and "matches_release" in states:
                review += "; default differs from vendor release"
            assessments = [r.get("security_status") for r in subset if r.get("module")]
            security_counts = []
            for key, caption in (("affected", "Affected"), ("review_required", "Review required"),
                                 ("approved_files", "Recorded FFmpeg files match site approvals"),
                                 ("inventory_only", "FFmpeg inventory recorded"),
                                 ("no_match", "No matching catalog rule"), ("no_rules", "No advisory rules configured")):
                count = assessments.count(key)
                if count:
                    security_counts.append(f"{caption} ({count})")
            security_review = ", ".join(security_counts) or "No module evidence assessed"
            summary.append({"system": snap["system"], "site": snap.get("site"), "application": app_id,
                            "target_release": app.get("latest_release"),
                            "visible_modules": len(visible) if data.get("discovery_status") == "ok" else None,
                            "defaults": "; ".join(defaults), "review": review, "security_review": security_review})
    return summary


def html_report(records, summary, apps, catalog, snapshots):
    def esc(value):
        return html.escape(str("—" if value is None or value == "" else value), quote=True)

    def badge(value):
        tone = ("good" if value in ("matches_release", "matches_reviewed_update")
                else "warn" if value in ("older_release", "older_reviewed_update", "version_evidence_conflict", "update_evidence_conflict", "affected", "review_required")
                else "neutral")
        return f'<span class="badge {tone}">{esc(value)}</span>'

    def table(headings, body):
        return ('<div class="table-wrap"><table><thead><tr>' +
                "".join(f"<th>{esc(h)}</th>" for h in headings) +
                "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in body) +
                "</tbody></table></div>")

    visible = [r for r in records if r.get("availability") == "visible"]
    metrics = [("Systems", len(snapshots)), ("Completed", sum(s["status"] == "ok" for s in snapshots)),
               ("Visible modules", len(visible)), ("Older release families", sum(r["status"] == "older_release" for r in visible)),
               ("Older maintenance indications", sum(r.get("maintenance_status") == "older_reviewed_update" for r in visible))]
    cards = "".join(f'<div class="metric"><span>{esc(k)}</span><strong>{esc(v)}</strong></div>' for k,v in metrics)
    sources = []
    for app in apps.values():
        url = app.get("source", "")
        link = f'<a href="{esc(url)}">Release source</a>' if url.startswith("https://") else esc(url)
        sources.append([esc(app.get("display")), esc(app.get("latest_release")), link])
    summaries = [[esc(r.get(k)) for k in ("system","site","application","target_release","visible_modules","defaults","review","security_review")] for r in summary]
    actions = []
    for r in records:
        for finding in r.get("security_findings", []):
            url = finding.get("source", "")
            source = (f'<a href="{esc(url)}">{esc(finding["id"])}</a>' if url.startswith("https://")
                      else f'{esc(finding["id"])} ({esc(url)})')
            fields = security_path_fields(finding)
            evidence = ("<details><summary>Filesystem evidence</summary><dl>" +
                        "".join(f"<dt>{esc(label)}</dt><dd>{esc(value)}</dd>" for label, value in fields) +
                        "</dl></details>") if fields else ""
            actions.append([esc(r["system"]), esc(r.get("module")), badge(finding["status"]), source,
                            esc(finding["action"]), evidence])
    security = (table(["System", "Module", "Assessment", "Advisory", "Action", "Filesystem evidence"], actions)
                if actions else "<p>" + esc(no_security_actions(records)) + "</p>")
    security = "".join("<p>" + esc(note) + "</p>" for note in library_scope_notes(snapshots)) + security
    package_summary, _ = component_cve_report_lines(snapshots, apps, summary_only=True)
    if package_summary:
        security = ("<p>" + esc(package_summary) + ' <a href="report.md">Review package evidence in report.md</a>.</p>'
                    + security)
    ffmpeg_rows = []
    for r in records:
        if r.get("ffmpeg_review"):
            evidence = "".join("<dt>{}</dt><dd>{}</dd>".format(esc(label), esc(value))
                               for label, value in ffmpeg_version_fields(r["ffmpeg_review"]))
            ffmpeg_rows.append([esc(r["system"]), esc(r["module"]), "<dl>" + evidence + "</dl>"])
    ffmpeg = ("<h2>Bundled FFmpeg versions</h2>" + table(["System", "Module", "Version evidence"], ffmpeg_rows)
              if ffmpeg_rows else "")
    details = []
    detail_keys = ("module_version", "default_for", "modulefile", "modulefile_realpath", "modulefile_sha256",
                   "listed_modulepaths", "alias_targets", "install_roots", "install_realpaths", "executables", "executable_realpaths",
                   "preexisting_executables", "product_release", "product_version", "product_description", "show_status", "resolution_status",
                   "latest_build_for_release", "build_status", "maintenance_reviewed", "maintenance_source")
    for r in records:
        evidence = "<details><summary>Paths &amp; evidence</summary><dl>" + "".join(f"<dt>{esc(k.replace('_',' '))}</dt><dd>{esc(r.get(k))}</dd>" for k in detail_keys) + "</dl></details>"
        details.append([esc(r.get("system")), esc(r.get("application")), esc(r.get("module")), esc(r.get("observed_release")),
                        badge(r.get("status")), esc(r.get("release_evidence")), esc(r.get("product_version")), esc(r.get("installed_update")), esc(r.get("latest_update_for_release")),
                        badge(r.get("maintenance_status")), esc(r.get("update_evidence")), badge(r.get("security_status")), evidence])
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HPC software inventory</title><style>
:root{font-family:system-ui,-apple-system,sans-serif;color:#172535;background:#f2f5f8}
body{margin:0}main{max-width:1500px;margin:auto;padding:28px}header{border-bottom:3px solid #146e79;padding-bottom:18px;margin-bottom:22px}
h1{font-size:30px;margin:0 0 6px}h2{font-size:20px;margin:28px 0 12px}p{color:#526170;line-height:1.5}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.metric{background:white;border:1px solid #dce4eb;border-radius:10px;padding:16px;display:flex;flex-direction:column;gap:8px}.metric span{font-size:13px;color:#526170}.metric strong{font-size:28px}
.table-wrap{overflow:auto;background:white;border:1px solid #dce4eb;border-radius:10px}table{border-collapse:collapse;width:100%;font-size:13px}
th{text-align:left;background:#e7eff4;color:#284454;font-size:12px;padding:12px;vertical-align:top}td{padding:12px;vertical-align:top;border-bottom:1px solid #e5ebef;overflow-wrap:anywhere}tr:last-child td{border-bottom:none}
.badge{display:inline-block;border-radius:5px;padding:4px 7px;font-size:11px;font-weight:650;overflow-wrap:anywhere}.good{background:#d9ede7;color:#12594e}.warn{background:#fff0d5;color:#8c4e17}.neutral{background:#e9eef4;color:#4c6074}
details{min-width:120px}summary{cursor:pointer;color:#146e79;font-weight:600}dl{margin:10px 0}dt{font-size:11px;text-transform:uppercase;font-weight:700;color:#526170}dd{margin:2px 0 10px;max-width:460px;white-space:pre-wrap;overflow-wrap:anywhere}a{color:#146e79}
@media print{body{background:white}main{padding:10px}.table-wrap{overflow:visible}table{font-size:10px}.metric{padding:8px}}
</style></head><body><main><header><h1>HPC software inventory</h1><p>Cross-system application release and maintenance evidence · Catalog reviewed """ + esc(catalog.get("reviewed")) + "</p></header>" + (
        '<div class="metrics">' + cards + '</div><p>Release and maintenance indicators are not patch or security certification. Labels and path hints are provisional; unknowns require review.</p>'
        + "<h2>Security actions</h2>" + security + ffmpeg
        + "<h2>Vendor release baseline</h2>" + table(["Application", "Latest release family", "Source"], sources)
        + "<h2>System review</h2>" + table(["System", "Site", "Application", "Target release", "Visible modules", "Default release evidence", "Review", "Security coverage by module"], summaries)
        + "<h2>Module and installation evidence</h2>" + table(["System", "Application", "Module", "Observed release", "Release comparison", "Release evidence", "Installed build", "Installed update", "Reviewed update for release", "Maintenance comparison", "Update evidence", "Security assessment", "Details"], details)
        + "<p>Full exports: report.txt · inventory.csv · assessment.json · snapshot.json. Missing visible modules do not prove absence.</p></main></body></html>")


# Terminal report: deliberately stdlib-only and ASCII-friendly for HPC login shells.
TERMINAL_COLORS = {"heading": "1;36", "module": "1", "good": "32", "review": "33", "error": "31", "muted": "2"}


def terminal_text(value, missing="not observed"):
    if value is None or value == "":
        return missing
    # Never pass terminal control sequences from modulefile or product metadata.
    return "".join(c if c.isprintable() else "?" for c in str(value))


def terminal_width(value=None):
    return value if value is not None else max(48, min(160, shutil.get_terminal_size(fallback=(100, 24)).columns))


def terminal_color(mode):
    if mode == "always":
        return True
    if mode == "never":
        return False
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ


def terminal_report(snapshots, apps, catalog, width=100, color=False):
    """Render collected evidence, not a filesystem probe on the viewing system."""
    lines = []
    computed = {(r["system"], r["application"], r.get("module")): r for r in rows(snapshots, apps)}
    summaries = {(r["system"], r["application"]): r for r in summary_rows(snapshots, apps, list(computed.values()))}
    successful = sum(s.get("status") == "ok" for s in snapshots)

    def add(value="", prefix="", continuation=None, tone=None):
        if not value:
            lines.append(prefix.rstrip())
            return
        wrapped = textwrap.wrap(terminal_text(value), width=width, initial_indent=prefix,
                                subsequent_indent=prefix if continuation is None else continuation,
                                break_long_words=True, break_on_hyphens=False)
        for line in wrapped:
            if color and tone:
                line = "\x1b[" + TERMINAL_COLORS[tone] + "m" + line + "\x1b[0m"
            lines.append(line)

    def field(label, value, tone=None, depth=4):
        prefix = " " * depth + f"{label:<16} "
        add(value, prefix, " " * len(prefix), tone)

    def path(label, info):
        original = info.get("path")
        if not original:
            field(label, "not observed")
            return
        resolved = info.get("realpath")
        suffix = " [symlink]" if info.get("is_symlink") else " [resolved path differs]" if resolved and resolved != original else ""
        if info.get("unreadable"):
            suffix += " [unreadable/missing]"
        field(label, terminal_text(original) + suffix)
        if resolved and resolved != original:
            field("", "-> " + terminal_text(resolved), tone="muted")
        elif info.get("link_target") and info.get("is_symlink"):
            field("", "-> " + terminal_text(info["link_target"]), tone="muted")

    def distinct_paths(items):
        unique = {}
        for info in items:
            if info.get("path"):
                unique.setdefault(info["path"], info)
        # The canonical target is already printed beneath its alias. Keep all
        # distinct symlinks and independent paths; avoid printing it twice.
        targets = {i["realpath"] for i in unique.values()
                   if i.get("realpath") and i["realpath"] != i["path"]}
        return [i for p, i in unique.items() if p not in targets or i.get("is_symlink")]

    release_status = {"matches_release": ("Matches vendor release", "good"),
                      "older_release": ("Older release family", "review"),
                      "newer_than_baseline": ("Newer than reviewed catalog", "review"),
                      "version_evidence_conflict": ("Release evidence conflicts", "error"),
                      "inspection_incomplete": ("Module inspection incomplete", "review"),
                      "not_visible": ("Not currently visible", "review"),
                      "unknown": ("Release unknown", "review")}
    update_status = {"matches_reviewed_update": ("Matches reviewed update", "good"),
                     "older_reviewed_update": ("Older update indicated", "review"),
                     "newer_than_reviewed_update": ("Newer than reviewed update", "review"),
                     "target_not_verified": ("Vendor update target unverified", "review"),
                     "installed_update_unknown": ("Installed update unknown", "review"),
                     "update_evidence_conflict": ("Update evidence conflicts", "error"),
                     "release_not_resolved": ("Release not resolved", "review")}
    evidence_name = {"product_metadata": "product metadata", "install_path_hint": "path hint",
                     "module_label": "module label", "unknown": "unknown"}
    add("HPC SOFTWARE INVENTORY", tone="heading")
    add("=" * width, tone="heading")
    add(f"Systems: {len(snapshots)}  |  Collected: {successful}/{len(snapshots)}  |  Catalog: {terminal_text(catalog.get('reviewed'), 'unreviewed')}")
    add("Release and update comparisons are evidence-based; unknowns are not patch certification.", tone="muted")
    add()
    add("SECURITY ACTIONS", tone="heading")
    for note in library_scope_notes(snapshots):
        add(note)
    package_summary, package_details = component_cve_report_lines(snapshots, apps, summary_only=True)
    if package_summary:
        add(package_summary + " See the packaged-component evidence in report.md.")
        for line in package_details:
            add(line, prefix="  ")
    actions = [(r, finding) for r in computed.values() for finding in r.get("security_findings", [])]
    for r, finding in actions:
        tone = "error" if finding["status"] == "affected" else "review"
        label = finding["status"].replace("_", " ").upper()
        add(f"{label}  {r['system']}  |  {r['module']}  |  {finding['id']}", tone=tone)
        field("Action", finding["action"], tone=tone)
        for caption, value in security_path_fields(finding):
            field(caption, value)
        field("Source", finding.get("source"))
    if not actions:
        add(("Catalog review: " if package_summary else "") + no_security_actions(computed.values()))

    for snap in snapshots:
        system = snap["system"]
        label = "SYSTEM " + terminal_text(system)
        if snap.get("site"):
            label += "  |  " + terminal_text(snap["site"])
        status = snap.get("status")
        add()
        add(label, tone="heading")
        add("-" * width, tone="heading")
        add("Collection: " + ("discovery complete" if status == "ok" else terminal_text(status)), tone="good" if status == "ok" else "error")
        if snap.get("transport") == "ssh":
            field("Transport", "Remote Python completed over SSH.", depth=2)
        elif snap.get("transport") == "local":
            field("Transport", "Collected on this machine.", depth=2)
        if status != "ok":
            hint = SSH_HINTS.get(status)
            if hint:
                field("Next check", hint, depth=2, tone="review")
        environment = module_environment_fields(snap, apps)
        for caption, value in environment:
            field(caption, value, depth=2)
        if environment:
            field("Compare on host", MODULE_ENVIRONMENT_CHECK, depth=2)
        if snap.get("collected_at"):
            add("Collected:  " + terminal_text(snap["collected_at"]), tone="muted")

        for app_id, app in apps.items():
            observed = snap.get("applications", {}).get(app_id, {})
            records = observed.get("records", [])
            system_summary = summaries[(system, app_id)]
            count = system_summary["visible_modules"]
            hidden = sum(r.get("availability") != "visible" for r in records)
            display = app.get("display", app_id)
            vendor = terminal_text(app.get("latest_release"), "unverified")
            add()
            visibility = f"{count} visible" if observed.get("discovery_status") == "ok" else "visibility unknown"
            add(f"{display}  |  {visibility}" + (f" + {hidden} hierarchy-only" if hidden else "") + f"  |  Vendor release: {vendor}",
                tone="heading")
            field("Security coverage", system_summary["security_review"], depth=2)
            if not records:
                add(system_summary["review"], "  ", tone="review")
                continue
            trees = list(dict.fromkeys(p for record in records for p in record.get("listed_modulepaths", [])))
            for i, tree in enumerate(trees):
                field("Module tree" if i == 0 else "", tree, depth=2)
            if not trees:
                field("Module tree", "not observed", depth=2)
            field("Review", system_summary["review"], depth=2, tone="muted")

            for record in records:
                r = computed[(system, app_id, record["module"])]
                module = terminal_text(record["module"])
                flags = []
                if record.get("default_for"):
                    flags.append("DEFAULT TARGET")
                if record.get("alias_targets"):
                    flags.append("ALIAS")
                if record.get("availability") != "visible":
                    flags.append("HIERARCHY ONLY")
                add()
                add(module + "".join("  [" + flag + "]" for flag in flags), "  ", tone="module")
                if record.get("availability") != "visible":
                    field("Inspection", "not visible in current module context")
                    continue
                label_value = terminal_text(r.get("module_version"), "unversioned")
                observed_value = terminal_text(r.get("observed_release"), "unknown")
                source = evidence_name.get(r.get("release_evidence"), "unknown")
                field("Module label", label_value)
                if record.get("default_for"):
                    field("Default for", ", ".join(record["default_for"]))
                field("Release", f"{observed_value} ({source})")
                verdict, tone = release_status.get(r.get("status"), (terminal_text(r.get("status")), "review"))
                if r.get("status") == "older_release":
                    verdict = f"Release upgrade available to {vendor}"
                field("Release review", verdict, tone=tone)
                kind = "MR" if app.get("version_scheme") == "tecplot" else "Update"
                installed = r.get("installed_update")
                target = r.get("latest_update_for_release")
                installed_text = f"{kind} {installed} ({evidence_name.get(r.get('update_evidence'), 'unknown')})" if installed is not None else "unknown"
                target_text = f"{kind} {target}" if target is not None else "unverified"
                field("Installed update", installed_text)
                field("Reviewed target", target_text + (f" for {observed_value}" if target is not None else " for this release"))
                verdict, tone = update_status.get(r.get("maintenance_status"), (terminal_text(r.get("maintenance_status")), "review"))
                if r.get("maintenance_status") == "older_reviewed_update":
                    verdict = f"Maintenance update available for {observed_value} ({target_text})"
                field("Update review", verdict, tone=tone)
                field("Product build", terminal_text(r.get("product_version"), "unknown"))
                if r.get("ffmpeg_review"):
                    for label, value in ffmpeg_version_fields(r["ffmpeg_review"]):
                        field(label, value)
                if r.get("latest_build_for_release"):
                    field("Reviewed build", r["latest_build_for_release"])
                    field("Build review", terminal_text(r.get("build_status")).replace("_", " "))
                for alias in record.get("alias_targets", []):
                    field("Module alias", "-> " + terminal_text(alias))
                modulefile = record.get("modulefile", {})
                path("Modulefile", modulefile)
                for listed in record.get("listed_files", []):
                    if listed.get("path") != modulefile.get("path"):
                        path("Listed file", listed)
                install = distinct_paths(record.get("install_roots", []))
                if install:
                    for root in install:
                        path("Install root", root)
                else:
                    field("Install root", "not resolved")
                    for directory in record.get("path_dirs", []):
                        field("Module PATH", directory)
                resolved = record.get("resolution", {})
                exe = distinct_paths(record.get("executables", []) + [
                    e for e in resolved.get("executables", []) if e.get("evidence") != "preexisting_path"])
                if exe:
                    for executable in exe:
                        path("Executable", executable)
                else:
                    field("Executable", "not observed in inspected paths")
                product = record.get("product_metadata", {})
                for metadata in record.get("product_metadata_candidates", []) or ([product] if product else []):
                    info = metadata.get("file", {})
                    if info.get("path"):
                        path("Version metadata", info)
                    # If multiple files disagree, present each candidate instead
                    # of hiding the conflicting build behind one displayed value.
                    if len(record.get("product_metadata_candidates", [])) > 1:
                        field("Metadata value", " | ".join(terminal_text(metadata.get(k), "unknown") for k in ("release", "description", "version")))
                if record.get("show_status") != "ok":
                    field("Module show", terminal_text(record.get("show_status")), tone="review")
                if resolved and resolved.get("status") != "ok":
                    field("Load check", terminal_text(resolved.get("status")), tone="review")
                elif not resolved:
                    field("Load check", "not requested; static module evidence only", tone="muted")

    add()
    add("=" * width, tone="heading")
    add("Reports retain full paths and raw evidence. An unobserved module or path does not prove software is absent.", tone="muted")
    return "\n".join(lines) + "\n"


def positive_seconds(value):
    seconds = int(value)
    if seconds < 1:
        raise argparse.ArgumentTypeError("timeout must be a positive number of seconds")
    return seconds


def width_arg(value):
    width = int(value)
    if not 48 <= width <= 240:
        raise argparse.ArgumentTypeError("width must be between 48 and 240")
    return width


def write_bundled_manifest(path, snapshots, apps):
    fields = ("system application module root scan_status kind component path realpath "
              "file_status sha256 version_hint symlink_target soname needed rpath runpath elf_status "
              "package_evidence_status versioned_packages scan_scope ffmpeg_cli_version ffmpeg_version_probe_status").split()
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for snapshot in snapshots:
            for app_id in apps:
                for record in snapshot.get("applications", {}).get(app_id, {}).get("records", []):
                    for scan in record.get("bundled_libraries", []):
                        common = {"system": snapshot["system"], "application": app_id, "module": record["module"],
                                  "root": scan.get("root"), "scan_status": scan.get("status"),
                                  "scan_scope": scan.get("scope", "full")}
                        evidence = scan.get("component_cves", {}).get("native_file_evidence", {}).get("packages_by_realpath")
                        for item in scan.get("files", []):
                            elf = item.get("elf", {})
                            row = {k: item.get(k) for k in (
                                "kind", "component", "path", "realpath", "sha256", "version_hint", "symlink_target")}
                            row.update(common, file_status=item.get("status"), elf_status=elf.get("status"),
                                       soname=elf.get("soname"))
                            if item.get("component_name") == "ffmpeg":
                                probe = item.get("version_probe") or {}
                                row["ffmpeg_version_probe_status"] = probe.get("status")
                                if probe.get("status") == "ok":
                                    row["ffmpeg_cli_version"] = probe.get("version")
                            packages = []
                            row["package_evidence_status"] = "unassessed"
                            if item.get("status") == "observed" and evidence is not None:
                                packages = evidence.get(item["realpath"], [])
                                row["package_evidence_status"] = "direct_versioned_package" if packages else "no_direct_package_evidence"
                            row["versioned_packages"] = json.dumps(packages, ensure_ascii=False)
                            for key in ("needed", "rpath", "runpath"):
                                row[key] = json.dumps(elf.get(key, []), ensure_ascii=False)
                            writer.writerow(row)


def report(snapshots, apps, catalog, dest, show_terminal=False, width=None, color=False):
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    fields = ("system site application module security_status security_findings ffmpeg_review module_version latest_release status release_evidence observed_release installed_update update_evidence latest_update_for_release latest_build_for_release build_status maintenance_status maintenance_reviewed maintenance_source availability default_for modulefile modulefile_realpath modulefile_sha256 listed_modulepaths path_dirs alias_targets install_roots install_realpaths executables executable_realpaths preexisting_executables product_release product_version product_description show_status resolution_status").split()
    records = list(rows(snapshots, apps))
    write_bundled_manifest(dest / "bundled-libraries.csv", snapshots, apps)
    summary = summary_rows(snapshots, apps, records)
    with (dest / "inventory.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in records:
            writer.writerow(dict(row, security_findings=json.dumps(row.get("security_findings", []), ensure_ascii=False),
                                 ffmpeg_review=json.dumps(row["ffmpeg_review"], ensure_ascii=False) if "ffmpeg_review" in row else ""))
    lines = ["# Application module inventory", "", "Vendor release baseline reviewed: " + catalog.get("reviewed", "unknown"), "",
             "Release and maintenance comparisons use the reviewed vendor baselines. Security findings use the advisory rules in the catalog. Module labels and installation-path hints are provisional."]
    has_tecplot = any(r.get("ffmpeg_review") and apps[r["application"]].get("version_scheme") == "tecplot"
                     for r in records)
    lines.extend(["", "## Security actions", ""])
    for note in library_scope_notes(snapshots):
        lines.extend([note, ""])
    package_summary, package_lines = component_cve_report_lines(snapshots, apps)
    if package_summary:
        lines.extend([package_summary + " [Package scan evidence](#packaged-component-advisory-candidates).", ""])
    actions = [(r, finding) for r in records for finding in r.get("security_findings", [])]
    if not actions:
        lines.extend([("Catalog review: " if package_summary else "") + no_security_actions(records), ""])
    security_rows = markdown_security_rows(records, apps)
    if security_rows:
        lines += ["| System | Module | Assessment | Observed component or path | Advisory / upstream fixes by release | Action or assessment basis | Source |",
                  "|---|---|---|---|---|---|---|"] + security_rows
    for r, finding in actions:
        if finding["id"] != "FFMPEG-RELEASE":
            fields = security_path_fields(finding)
            if fields:
                identity = " · ".join(markdown_literal(v) for v in (r["system"], r.get("module"), finding["id"]))
                lines.extend(["", "### Filesystem evidence for " + identity, ""])
                for label, value in fields:
                    lines.append("- **" + label + "** " + markdown_literal(value))
    lines.extend(ffmpeg_report_lines(records))
    lines.extend(package_lines)
    lines += ["", "## Vendor release baseline", "", "| Application | Vendor release | Source |", "|---|---|---|"]
    for a in apps.values():
        lines.append("| " + " | ".join(map(md_cell, [a.get("display"), a.get("latest_release"), a.get("source")])) + " |")
    lines += ["", "## Cross-system review", "",
              "| System | Application | Target release | Visible modules | Default release evidence | Review | Security coverage by module |",
              "|---|---|---|---:|---|---|---|"]
    for r in summary:
        lines.append("| " + " | ".join(md_cell(r.get(k)) for k in ("system", "application", "target_release", "visible_modules", "defaults", "review", "security_review")) + " |")
    environments = [(snap["system"], module_environment_fields(snap, apps)) for snap in snapshots]
    if any(fields for _, fields in environments):
        lines += ["", "## Module search paths for incomplete discovery", "", MODULE_ENVIRONMENT_CHECK]
        for system, fields in environments:
            if fields:
                lines.extend(["", "### " + markdown_literal(system), ""])
                lines.extend("- **" + label + "** " + markdown_literal(value) for label, value in fields)
    lines += ["", "## Module detail", "", "| System | Application | Module | Observed release | Release comparison | Release evidence | Installed update | Reviewed update | Maintenance comparison | Update evidence | Security assessment | Install path |"
              + (" FFmpeg CLI version |" if has_tecplot else ""),
              "|---|---|---|---|---|---|---:|---:|---|---|---|---|" + ("---|" if has_tecplot else "")]
    for r in records:
        cells = [md_cell(r.get(f)) for f in ("system", "application", "module", "observed_release", "status", "release_evidence", "installed_update", "latest_update_for_release", "maintenance_status", "update_evidence", "security_status", "install_realpaths")]
        if has_tecplot:
            version = "—"
            if r.get("ffmpeg_review") and apps[r["application"]].get("version_scheme") == "tecplot":
                helpers = ffmpeg_helper_observations(r["ffmpeg_review"])
                version = ", ".join(dict.fromkeys(ffmpeg_version_label(item) for item in helpers)) or "Unknown"
            cells.append(md_text_cell(version))
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "See report.txt for terminal review, report.html for a browser-friendly review, inventory.csv for all paths, assessment.json for machine-readable comparisons, and snapshot.json for raw evidence. Missing visible modules do not prove software is absent."]
    (dest / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (dest / "report.html").write_text(html_report(records, summary, apps, catalog, snapshots), encoding="utf-8")
    write_json(dest / "assessment.json", {"schema": SCHEMA, "catalog_reviewed": catalog.get("reviewed"), "summary": summary, "records": records})
    write_json(dest / "snapshot.json", {"schema": SCHEMA, "catalog": {"reviewed": catalog.get("reviewed"), "applications": apps}, "snapshots": snapshots})
    width = terminal_width(width)
    plain = terminal_report(snapshots, apps, catalog, width=width)
    (dest / "report.txt").write_text(plain, encoding="utf-8")
    if show_terminal:
        print(terminal_report(snapshots, apps, catalog, width=width, color=color), end="")
        print("Saved reports: " + str(dest / "report.txt"))
    else:
        print(dest / "report.txt")


def load_snapshots(paths):
    results = {}
    for p in paths:
        p = Path(p)
        if p.is_dir():
            p = p / "snapshot.json"
        data = read_json(p)
        for snap in data.get("snapshots", [data]):
            if snap.get("schema") != SCHEMA or not isinstance(snap.get("applications"), dict):
                raise ValueError("Unsupported snapshot: " + str(p))
            if snap["system"] in results:
                raise ValueError("Duplicate snapshot for " + snap["system"])
            results[snap["system"]] = snap
    return list(results.values())


def fingerprint(record, compare_components=True, compare_links=True):
    # Compare concrete evidence, not timestamps of collection or directory mtime.
    def path_fields(info, is_file=True):
        keys = ("path", "realpath", "link_target", "unreadable")
        if is_file:
            keys += ("sha256", "size", "mtime_ns")
        if compare_links:
            keys += ("symlink_chain", "symlink_trace_status", "symlink_trace_error")
        result = {k: info.get(k) for k in keys}
        if not compare_links and info.get("unreadable"):
            # Older snapshots kept a guessed realpath even for dangling links.
            result["realpath"] = None
        return result

    def files(items):
        return [path_fields(info) for info in items]

    def metadata(value):
        # The XML fingerprint already covers its general-release description.
        data = {k: v for k, v in value.items() if k not in ("general_release", "component_evidence", "components")}
        if "file" in data:
            data["file"] = path_fields(data["file"])
        if compare_components and "components" in value:
            data["components"] = value["components"]
            if compare_links and "component_evidence" in value:
                data["component_evidence"] = value["component_evidence"]
        return data
    primary = record.get("product_metadata", {})
    roots = [path_fields(info, is_file=False) for info in record.get("install_roots", [])]
    return {"modulefile": files([record["modulefile"]]) if record.get("modulefile") else [],
            "listed_files": files(record.get("listed_files", [])),
            "alias_targets": record.get("alias_targets", []),
            "default_for": record.get("default_for", []),
            "install_roots": roots,
            "executables": files(record.get("executables", [])),
            "unresolved_executable_paths": files(record.get("unresolved_executable_paths", [])) if compare_links else [],
            "unresolved_metadata_paths": files(record.get("unresolved_metadata_paths", [])) if compare_links else [],
            "loaded_executables": files([e for e in record.get("resolution", {}).get("executables", []) if e["evidence"] != "preexisting_path"]),
            "product_metadata": metadata(primary),
            "product_metadata_candidates": [metadata(m) for m in record.get("product_metadata_candidates", [primary] if primary else [])]}


def bundle_hash_diff(left, right):
    def observed(scans):
        files = {}
        for scan in scans:
            root = Path(scan.get("root") or "")
            for item in scan.get("files", []):
                digest = observed_bundle_digest(root, scan.get("status"), item)
                if digest:
                    files[(str(root), item["path"])] = {"root": str(root), "path": item["path"],
                                                        "realpath": item["realpath"], "sha256": digest}
        return files

    before, after = observed(left), observed(right)
    common = before.keys() & after.keys()
    # Missing files or digests can reflect a different scan budget or collector.
    # Only two direct observations at the same path can establish a replacement.
    changed = sorted(key for key in common if before[key]["sha256"] != after[key]["sha256"])
    def scope(scans):
        return {(scan.get("root"), scan.get("scope", "full"),
                 tuple(sorted(scan.get("searched_directories", []))) if scan.get("scope") == "tecplot_ffmpeg" else ())
                for scan in scans}

    complete = (before.keys() == after.keys() and scope(left) == scope(right)
                and all(scan.get("status") == "complete" for scans in (left, right) for scan in scans))
    coverage = {"status": ("not_comparable" if not common else "compared" if complete else "partial"),
                "before_hashed_paths": len(before), "after_hashed_paths": len(after), "compared_paths": len(common)}
    return coverage, [before[key] for key in changed], [after[key] for key in changed]


def diff(before, after):
    old = {s["system"]: s for s in before}
    new = {s["system"]: s for s in after}
    changes = []
    for system in sorted(set(old) | set(new)):
        a, b = old.get(system), new.get(system)
        if not a or not b or a["status"] != "ok" or b["status"] != "ok":
            changes.append({"system": system, "status": "not_comparable"})
            continue
        for app in sorted(set(a["applications"]) | set(b["applications"])):
            x, y = a["applications"].get(app), b["applications"].get(app)
            if not x or not y or x["discovery_status"] != "ok" or y["discovery_status"] != "ok" or a.get("resolution_enabled") != b.get("resolution_enabled") or a.get("spider_requested") != b.get("spider_requested") or x.get("spider_status") == "partial_or_unsupported" or y.get("spider_status") == "partial_or_unsupported":
                changes.append({"system": system, "application": app, "status": "not_comparable"})
                continue
            left, right = ({r["module"]: r for r in z["records"]} for z in (x, y))
            for module in sorted(set(left) | set(right)):
                l, r = left.get(module), right.get(module)
                item = {"system": system, "application": app, "module": module}
                if not l:
                    item["status"] = "newly_listed"
                elif not r:
                    item["status"] = "no_longer_listed"
                elif l.get("show_status") != "ok" or r.get("show_status") != "ok" or (a.get("resolution_enabled") and (l.get("resolution", {}).get("status") != "ok" or r.get("resolution", {}).get("status") != "ok")):
                    item["status"] = "inspection_incomplete"
                else:
                    # An older collector never checked for the block library.
                    components_collected = all("components" in row.get("product_metadata", {}) for row in (l, r))
                    links_collected = a.get("symlink_traces_collected") and b.get("symlink_traces_collected")
                    m, n = (fingerprint(row, components_collected, links_collected) for row in (l, r))
                    if "bundled_libraries" in l or "bundled_libraries" in r:
                        coverage, old_files, new_files = bundle_hash_diff(l.get("bundled_libraries") or [],
                                                                          r.get("bundled_libraries") or [])
                        item["bundled_hash_comparison"] = coverage
                        m["bundled_file_sha256"], n["bundled_file_sha256"] = old_files, new_files
                    fields = [k for k in m if m[k] != n[k]]
                    item.update(status="evidence_changed" if fields else "no_observed_change",
                                changed_fields=fields)
                    if fields:
                        item.update(before={k: m[k] for k in fields}, after={k: n[k] for k in fields})
                changes.append(item)
    return changes


FFMPEG_RELEASE = re.compile(r"([0-9]{1,3})\.([0-9]{1,3})(?:\.([0-9]{1,4}))?")


def ffmpeg_release_number(value):
    match = FFMPEG_RELEASE.fullmatch(value) if isinstance(value, str) else None
    if match:
        return tuple(int(part or 0) for part in match.groups())
    return None


def validate_ffmpeg_releases(baseline):
    if not isinstance(baseline, dict) or not isinstance(baseline.get("branches"), dict) or not baseline["branches"]:
        raise ValueError("Missing FFmpeg release branches")
    date = baseline.get("reviewed")
    if not isinstance(date, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
        raise ValueError("Missing FFmpeg release review date")
    dt.datetime.strptime(date, "%Y-%m-%d")
    for field in ("source", "releases_source"):
        if not isinstance(baseline.get(field), str) or not baseline[field].strip() or not baseline[field].isprintable():
            raise ValueError("Missing FFmpeg release source: " + field)
    for branch, data in baseline["branches"].items():
        if not isinstance(data, dict) or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}", branch):
            raise ValueError("Invalid FFmpeg release branch")
        latest = ffmpeg_release_number(data.get("latest"))
        if (not latest or latest[:2] != ffmpeg_release_number(branch)[:2]
                or not isinstance(data.get("security_fixes"), dict)
                or ("listed_on_downloads" in data and type(data["listed_on_downloads"]) is not bool)):
            raise ValueError("Invalid FFmpeg baseline for branch " + branch)
        for release, cves in data["security_fixes"].items():
            fixed = ffmpeg_release_number(release)
            if (not fixed or fixed[:2] != latest[:2] or fixed > latest or not isinstance(cves, list)
                    or not cves or any(not isinstance(c, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", c) for c in cves)):
                raise ValueError("Invalid FFmpeg security-fix entry for " + release)


def ffmpeg_release_review(version, baseline):
    """Review a helper's reported upstream tag against dated same-branch release notes."""
    baseline = baseline or {}
    result = {"reviewed": baseline.get("reviewed"), "source": baseline.get("source")}
    # Preserve the reported build string. Only compare a clearly identifiable
    # upstream base, including static builds and typical distro package revisions.
    token = version[1:] if version.startswith("n") else version
    tag, _, suffix = token.partition("-")
    packaged = re.fullmatch(r"static|[0-9]+(?:ubuntu[0-9]|[+~.]deb[0-9]|\.el[0-9]|\.fc[0-9])[a-zA-Z0-9.+~]*", suffix)
    observed = ffmpeg_release_number(tag) if not suffix or packaged else None
    if observed is None:
        result.update(status="unrecognized_build", summary="Custom build or snapshot. Check the distributor's advisories and backports.")
        return result
    branch = "{}.{}".format(*observed[:2])
    data = baseline.get("branches", {}).get(branch)
    if not data:
        result.update(status="no_baseline", summary="No reviewed upstream baseline for FFmpeg " + branch + ".")
        return result
    latest = ffmpeg_release_number(data["latest"])
    result.update(latest=data["latest"], releases_source=baseline.get("releases_source"), upstream_base=tag)
    later = sorted((v for v in data["security_fixes"] if ffmpeg_release_number(v) > observed),
                   key=ffmpeg_release_number)
    if later:
        fixes = sorted({c for v in later for c in data["security_fixes"][v]})
        sample = ", ".join(fixes[:3])
        if len(fixes) > 3:
            sample += " and {} more".format(len(fixes) - 3)
        result.update(status="later_security_fixes", later_fixes=fixes, fix_releases=later,
                      fixes_by_release={v: sorted(set(data["security_fixes"][v])) for v in later},
                      summary="Upstream lists later {} security fixes ({}), starting in {}. Check this build for vendor backports.".format(
                          branch, sample, later[0]))
    elif observed < latest:
        result.update(status="behind_branch", summary="An upstream maintenance update is available. No later CVE fixes are listed for this branch in the reviewed data.")
    elif observed == latest:
        result.update(status="matches_branch", summary="Matches the reviewed upstream branch release. Build-specific CVE exposure remains unverified.")
    else:
        result.update(status="newer_than_catalog", summary="This build reports a release newer than the reviewed branch baseline. Refresh the release data.")
    if packaged:
        result["summary"] = "Reported upstream base {}. ".format(tag) + result["summary"]
    if data.get("listed_on_downloads") is False:
        result["summary"] += " This branch appears only in the upstream archive. Confirm continued support for this build."
    result["summary"] += " Branch baseline {} as of {}.".format(data["latest"], baseline["reviewed"])
    return result


def select_apps(catalog, names):
    apps = catalog["applications"]
    if names:
        apps = {a: apps[a] for a in names}
    for app in apps.values():
        if "ffmpeg_policy" in app:
            validate_ffmpeg_policy(app["ffmpeg_policy"])
        if "ffmpeg_releases" in app:
            validate_ffmpeg_releases(app["ffmpeg_releases"])
        if "ffmpeg_vendor_update" in app:
            vendor = app["ffmpeg_vendor_update"]
            if (not isinstance(vendor, dict)
                    or not all(ffmpeg_release_number(vendor.get(k)) for k in ("previous", "replacement"))
                    or not all(isinstance(vendor.get(k), str) and vendor[k].strip() and vendor[k].isprintable()
                               for k in ("product_release", "source"))
                    or ("upstream_example_cve" in vendor and not re.fullmatch(
                        r"CVE-[0-9]{4}-[0-9]{4,}", str(vendor["upstream_example_cve"])))):
                raise ValueError("Invalid FFmpeg vendor update")
        for rule in app.get("advisories", []):
            validate_advisory(rule, app.get("version_scheme"))
        for value in app["module_names"] + app["executables"]:
            if not NAME.fullmatch(value) or "/" in value:
                raise ValueError("Invalid application name or executable: " + value)
        seen = set()
        for release, entry in app.get("maintenance", {}).items():
            key = release_key(release, app.get("version_scheme", "numeric"))
            update = entry.get("latest_update")
            if not key or key in seen or (update is not None and (type(update) is not int or update < 0)):
                raise ValueError("Invalid maintenance target: " + release)
            seen.add(key)
        for value in app.get("root_variables", []):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
                raise ValueError("Invalid root variable: " + value)
    return apps


def validate_ffmpeg_policy(policy):
    if not isinstance(policy, dict) or set(policy) - {"source", "affected_sha256", "approved_sha256"}:
        raise ValueError("Invalid ffmpeg_policy or unsupported selector")
    source = policy.get("source")
    if not isinstance(source, str) or not source.strip() or not source.isprintable():
        raise ValueError("ffmpeg_policy requires a source identifying the vendor or site review")
    digests = set()
    for key in ("affected_sha256", "approved_sha256"):
        entries = policy.get(key, [])
        if not isinstance(entries, list) or any(not isinstance(v, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", v)
                                                for v in entries):
            raise ValueError("ffmpeg_policy " + key + " must list exact SHA-256 values")
        values = {v.lower() for v in entries}
        if digests.intersection(values):
            raise ValueError("A single FFmpeg hash cannot be both affected and approved")
        digests.update(values)


def validate_advisory(rule, scheme):
    # Reject unsupported selectors. Ignoring one could broaden a removal recommendation.
    fields = {"id", "source", "action", "release", "before_release", "before_update",
              "build", "component", "platform"}
    if not isinstance(rule, dict) or scheme != "matlab" or rule.keys() - fields:
        raise ValueError("Invalid MATLAB advisory or unsupported selector")
    if any(not isinstance(rule.get(k), str) or not rule[k].strip() for k in ("id", "source", "action")):
        raise ValueError("An advisory requires an ID, source and action")
    bounds = rule.keys() & {"release", "before_release"}
    if len(bounds) != 1 or not re.fullmatch(r"R20\d\d[ab]", str(rule[next(iter(bounds))])):
        raise ValueError("Specify one MATLAB release or exclusive before_release for " + rule["id"])
    if "before_update" in rule and ("release" not in rule or type(rule["before_update"]) is not int or rule["before_update"] < 1):
        raise ValueError("before_update requires an exact release and a positive integer")
    if "build" in rule and ("release" not in rule or not re.fullmatch(r"\d+(?:\.\d+){3}", str(rule["build"]))):
        raise ValueError("build requires an exact release and full dotted build number")
    if "component" in rule and rule["component"] != "simulink":
        raise ValueError("Unsupported advisory component")
    if "platform" in rule and rule["platform"] not in ("linux", "darwin", "win32"):
        raise ValueError("Unsupported advisory platform")


def add_ssh_mode(parser):
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--interactive", dest="interactive", action="store_true",
                      help="use your normal OpenSSH settings (default when stdin is a terminal)")
    mode.add_argument("--batch", dest="interactive", action="store_false",
                      help="require pretrusted host keys and suppress SSH prompts (default without a terminal)")
    parser.set_defaults(interactive=sys.stdin.isatty())


class FleetScanMode(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if option_string in ("--bundled-libs", "--component-cves"):
            namespace.bundled_libs = True
        if option_string == "--component-cves":
            namespace.component_cves = True


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command")
    sub.required = True
    for name in ("local", "collect", "fleet", "report", "terminal"):
        q = sub.add_parser(name)
        q.add_argument("--catalog", default=str(HERE / "catalog.json"))
        q.add_argument("--app", action="append", help="catalog application ID; repeat to select multiple")
        if name != "terminal":
            q.add_argument("--out", required=True, help="local report directory")
            q.add_argument("--no-terminal", action="store_true", help="write reports without printing the full terminal view")
        q.add_argument("--width", type=width_arg, help="terminal columns (48-240; otherwise detect terminal width)")
        q.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="terminal styling; report.txt is always plain text")
        if name in ("collect", "fleet"):
            q.set_defaults(resolve=True, bundled_libs=False, component_cves=False)
            scan = q.add_mutually_exclusive_group()
            scan.add_argument("--discovery-only", dest="resolve", action="store_false",
                              help="read module definitions without loading modules or scanning installation trees")
            scan.add_argument("--resolve", "--bundled-libs", "--component-cves", action=FleetScanMode,
                              nargs=0, dest="scan_mode",
                              help="--resolve keeps the default Simulink and focused Tecplot FFmpeg checks; "
                                   "--bundled-libs inventories both native trees; --component-cves also runs Grype")
        elif name == "local":
            q.add_argument("--resolve", action="store_true", help="load selected modules in isolated child shells; never run apps")
            q.add_argument("--bundled-libs", action="store_true",
                           help="inventory native libraries and FFmpeg files in observed product installs")
            q.add_argument("--component-cves", action="store_true",
                           help="also run the site's installed Grype with its local database; implies --bundled-libs")
        if name not in ("report", "terminal"):
            q.add_argument("--bundle-timeout", type=positive_seconds, default=60 if name == "local" else None,
                           help="seconds per install root for each scan (default 60)" if name == "local" else
                                "seconds per install root for each scan (default 15 for focused checks, 300 for full audits)")
            q.add_argument("--spider", action="store_true", help="also discover Lmod hidden hierarchy names")
            q.add_argument("--module-timeout", type=int, default=30)
        if name == "local":
            q.add_argument("--system", required=True)
            q.add_argument("--module-init", default="")
            q.add_argument("--site", help="optional descriptive center/site label in reports")
        elif name in ("collect", "fleet"):
            q.add_argument("--systems", default=str(HERE / "systems.json"), help="private JSON file with explicit SSH aliases; default systems.json next to the tool")
            q.add_argument("--system", action="append", help="select configured system ID; repeat as needed")
            add_ssh_mode(q)
            q.add_argument("--ssh-debug", action="store_true",
                           help="print bounded, filtered OpenSSH connection diagnostics to stderr")
            startup = q.add_mutually_exclusive_group()
            startup.add_argument("--login-shell", dest="login_shell", action="store_true",
                                 help="load the remote Bash login profile (default)")
            startup.add_argument("--no-login-shell", dest="login_shell", action="store_false",
                                 help="use the remote command environment without Bash login startup")
            q.set_defaults(login_shell=None)
            q.add_argument("--host-timeout", type=positive_seconds,
                           help="override progress-based SSH timeouts with a whole-host time limit in seconds")
        else:
            q.add_argument("snapshots", nargs="+", help="snapshot.json files or report directories")
    q = sub.add_parser("diff")
    q.add_argument("before")
    q.add_argument("after")
    q.add_argument("--out", required=True, help="JSON file for observed changes")
    q = sub.add_parser("check-config", help="validate the selected fleet entries offline and show the effective SSH settings")
    q.add_argument("--systems", default=str(HERE / "systems.json"), help="path to the private JSON file")
    q.add_argument("--system", action="append", help="system ID from that file; repeat as needed")
    add_ssh_mode(q)
    return p


def main():
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "_probe":
        def progress(stage, module=""):
            suffix = "\t" + module if len(module) <= 128 and NAME.fullmatch(module) else ""
            print("\n" + STAGE + stage + suffix, flush=True)

        progress("started")
        executable = sys.executable if re.fullmatch(r"/[A-Za-z0-9_./+@ -]{1,250}", sys.executable or "") else ""
        print(PYTHON_INFO + ".".join(str(n) for n in sys.version_info[:3]) + "\t" + executable, flush=True)
        if sys.version_info < (3, 6):
            return 86
        result = collect(**json.loads(sys.argv[2]), progress=progress)
        print("\n" + FRAME + json.dumps(result, separators=(",", ":")), flush=True)
        return 0
    args = parser().parse_args()
    try:
        if args.command == "check-config":
            print("Offline configuration check. No SSH session is opened or server key verified.")
            print(f"Systems file: {Path(args.systems).resolve()}")
            for system, site in fleet_targets(args.systems, args.system):
                local, route, settings = inspect_fleet_route(system, site, args.interactive)
                python = sys.executable if local else site.get("python", "auto (selected on the remote host)")
                print(f"{system}  {route}  Python: {python}")
                print_ssh_settings(settings, local, sys.stdout)
            return 0
        if args.command == "diff":
            changes = diff(load_snapshots([args.before]), load_snapshots([args.after]))
            write_json(args.out, {"schema": SCHEMA, "changes": changes})
            print(args.out)
            return 0
        catalog = read_json(args.catalog)
        apps = select_apps(catalog, args.app)
        if args.command == "local":
            if not SYSTEM.fullmatch(args.system):
                raise ValueError("Invalid system ID")
            snaps = [collect(args.system, apps, args.module_init, args.resolve, args.spider, args.module_timeout,
                             bundled_libs=args.bundled_libs, component_cves=args.component_cves, bundle_timeout=args.bundle_timeout)]
            if args.site:
                snaps[0]["site"] = args.site
        elif args.command in ("collect", "fleet"):
            snaps = []
            print(f"Systems file: {Path(args.systems).resolve()}", file=sys.stderr, flush=True)
            for system, site in fleet_targets(args.systems, args.system):
                local, route, settings = inspect_fleet_route(system, site, args.interactive, args.ssh_debug)
                print(f"Collecting {system}... {route}", file=sys.stderr, flush=True)
                if args.ssh_debug:
                    print_ssh_settings(settings, local, sys.stderr)
                if local:
                    snapshot = collect(system, apps, site.get("module_init"), args.resolve, args.spider, args.module_timeout,
                                       **fleet_scan_options(args))
                    snapshot["transport"] = "local"
                else:
                    snapshot = remote(system, site, apps, args)
                detail = snapshot["status"]
                if detail == "ok":
                    visible = sum(r.get("availability") == "visible" for a in snapshot["applications"].values() for r in a["records"])
                    detail = f"module discovery completed, {visible} matching visible module(s)"
                    if "available_module_count" in snapshot:
                        detail += f" out of {snapshot['available_module_count']} listed"
                print(f"{system}: {detail}", file=sys.stderr, flush=True)
                if site.get("site"):
                    snapshot["site"] = site["site"]
                snaps.append(snapshot)
        else:
            snaps = load_snapshots(args.snapshots)
        if args.command == "terminal":
            print(terminal_report(snaps, apps, catalog, width=terminal_width(args.width), color=terminal_color(args.color)), end="")
        else:
            report(snaps, apps, catalog, args.out, show_terminal=not args.no_terminal,
                   width=args.width, color=terminal_color(args.color))
        return 0 if all(s["status"] == "ok" for s in snaps) else 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("Inventory: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
