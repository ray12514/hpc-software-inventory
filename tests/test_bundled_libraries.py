import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


def elf_image(wide=True, endian="<", executable=False):
    """A loadable header and dynamic string table with no executable code."""
    header = struct.Struct(endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
    ph = struct.Struct(endian + ("IIQQQQQQ" if wide else "IIIIIIII"))
    dyn = struct.Struct(endian + ("qQ" if wide else "iI"))
    phoff = 16 + header.size
    phnum = 3 if executable else 2
    doff = phoff + phnum * ph.size
    soff = doff + 7 * dyn.size
    names = b"\0libavcodec.so.60\0libexample.so.1\0$ORIGIN/lib:/opt/custom\0$ORIGIN/private\0"
    size = soff + len(names)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if endian == "<" else 2, 1]) + bytes(9)

    def segment(kind, offset, length):
        if wide:
            return ph.pack(kind, 4, offset, 0x1000 + offset, 0, length, length, 8)
        return ph.pack(kind, offset, 0x1000 + offset, 0, length, length, 4, 8)

    value = ident + header.pack(3, 62 if wide else 3, 1, 0, phoff, 0, 0, phoff, ph.size, phnum, 0, 0, 0)
    value += segment(1, 0, size) + segment(2, doff, 7 * dyn.size)
    if executable:
        value += segment(3, 0, 0)
    values = [(5, 0x1000 + soff), (10, len(names)), (1, names.index(b"libavcodec")),
              (14, names.index(b"libexample")), (15, names.index(b"$ORIGIN/lib")),
              (29, names.index(b"$ORIGIN/private")), (0, 0)]
    return value + b"".join(dyn.pack(k, v) for k, v in values) + names


class StaticBundleTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "Tecplot 360"
        self.root.mkdir()

    def scan(self):
        return inventory.scan_bundled_libraries(self.root)

    def test_static_dynamic_tags_and_program_classification(self):
        for wide in (False, True):
            for endian in ("<", ">"):
                with self.subTest(wide=wide, endian=endian):
                    data = elf_image(wide, endian, executable=True)
                    elf = inventory.elf_dynamic_metadata(io.BytesIO(data), len(data))
                    self.assertEqual(elf, {"status": "ok", "object": "executable", "soname": "libexample.so.1",
                                           "needed": ["libavcodec.so.60"], "rpath": ["$ORIGIN/lib", "/opt/custom"],
                                           "runpath": ["$ORIGIN/private"]})

    def test_bad_or_truncated_headers_never_produce_dependencies(self):
        data = elf_image()
        malformed = bytearray(data)
        struct.pack_into("<Q", malformed, 32, 2 ** 60)
        for value in (data[:5], data[:-7], malformed):
            result = inventory.elf_dynamic_metadata(io.BytesIO(value), len(value))
            self.assertEqual(result["status"], "invalid")
            self.assertEqual(result["needed"], [])
        excessive = bytearray(data)
        struct.pack_into("<H", excessive, 56, 9999)
        self.assertEqual(inventory.elf_dynamic_metadata(io.BytesIO(excessive), len(excessive))["status"], "limit")

    def test_alias_fingerprint_large_helper_and_consumer(self):
        lib = self.root / "libavcodec.so.60.2"
        lib.write_bytes(elf_image())
        alias = self.root / "libavcodec.so"
        alias.symlink_to(lib.name)
        extra = self.root / "private.mexa64"
        extra.write_bytes(elf_image())
        hidden = self.root / ".plugins"
        hidden.mkdir()
        (hidden / "extensionless").write_bytes(elf_image())
        (self.root / "tec360").write_bytes(elf_image(executable=True))
        tool = self.root / "ffmpeg"
        payload = b"#!/bin/sh\nexit 91\n" + b"#" * (inventory.MAX_FILE + 1)
        tool.write_bytes(payload)
        tool.chmod(0o755)
        result = self.scan()
        self.assertEqual(result["status"], "complete", result["issues"])
        files = {Path(i["path"]).name: i for i in result["files"]}
        self.assertEqual(set(files), {lib.name, alias.name, tool.name, extra.name, "tec360", "extensionless"})
        self.assertEqual(files[alias.name]["symlink_target"], lib.name)
        self.assertEqual(files[alias.name]["realpath"], str(lib))
        self.assertEqual(files[alias.name]["sha256"], hashlib.sha256(lib.read_bytes()).hexdigest())
        self.assertEqual(files[tool.name]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(files[extra.name]["kind"], "shared_library")
        self.assertEqual(files["extensionless"]["elf"]["needed"], ["libavcodec.so.60"])
        self.assertEqual(files["tec360"]["elf"]["needed"], ["libavcodec.so.60"])

    def test_links_limits_and_license_exclusions(self):
        outside = self.root.parent / "private.so"
        outside.write_bytes(b"private")
        (self.root / "libavutil.so.2").symlink_to(outside)
        (self.root / "libavcodec.so.3").symlink_to("missing.so")
        (self.root / "dir-alias").symlink_to(self.root.parent)
        (self.root / "libswscale.so.3").symlink_to("secret.lic")
        (self.root / "secret.lic").write_bytes(elf_image())
        result = self.scan()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["excluded_license_entries"], 1)
        files = {Path(i["path"]).name: i for i in result["files"]}
        self.assertEqual(files["libavutil.so.2"]["status"], "outside_root")
        self.assertEqual(files["libavcodec.so.3"]["status"], "dangling")
        self.assertEqual(files["libswscale.so.3"]["status"], "excluded_license_target")
        self.assertFalse(any("sha256" in i or "elf" in i for i in files.values()))
        self.assertNotIn("secret.lic", files)
        self.assertIn({"path": str(self.root / "dir-alias"), "reason": "outside_root"}, result["issues"])
        with patch.object(inventory, "BUNDLE_MAX_ENTRIES", 1):
            limited = self.scan()
        self.assertTrue(any(i["reason"] == "entry_or_record_limit" for i in limited["issues"]))
        self.assertEqual(inventory.scan_bundled_libraries(self.root, timeout=0)["status"], "partial")
        for broad in ("/", "/usr", "/usr/bin", "relative"):
            self.assertEqual(inventory.scan_bundled_libraries(broad)["status"], "unsafe_root")

    def test_budget_and_unsafe_artifact(self):
        tool = self.root / "ffmpeg"
        tool.write_bytes(b"Fake FFmpeg helper")
        os.mkfifo(str(self.root / "libavcodec.so"))
        with patch.object(inventory, "BUNDLE_MAX_HASH_BYTES", 1):
            result = self.scan()
        self.assertEqual(result["status"], "partial")
        self.assertEqual({i["reason"] for i in result["issues"]}, {"hash_byte_limit", "non_regular"})
        self.assertEqual({i["kind"] for i in result["files"]}, {"ffmpeg_tool", "shared_library"})
        self.assertTrue(all("sha256" not in i for i in result["files"]))

    def test_upstream_banner_hint_only_for_unambiguous_elf_command(self):
        tool = self.root / "ffmpeg"
        image = elf_image(executable=True)
        # Split the start of the literal across two digest chunks.
        prefix = image.ljust(1024 * 1024 - 4, b"x")
        credit = b"\x00 Copyright (c) %d-%d the FFmpeg developers\x00"
        literal = b"\x00%s version 4.4.3\x00"
        for data, hint in ((prefix + literal + credit, "4.4.3"),
                           (image + b"\x00ffmpeg version 7.1\x00" + credit, "7.1"),
                           (image + literal + b"\x00%s version 5.1\x00" + credit, None),
                           (image + literal, None),
                           (image + b"\x00%s version %s\x004.4.3\x00" + credit, None),
                           (b"#!/bin/sh\n" + literal + credit, None),
                           (elf_image() + literal + credit, None)):
            with self.subTest(size=len(data), hint=hint):
                tool.write_bytes(data)
                item, = self.scan()["files"]
                self.assertEqual(item.get("version_hint"), hint)


if __name__ == "__main__":
    unittest.main()
