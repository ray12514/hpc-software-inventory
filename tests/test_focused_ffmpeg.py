import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import inventory
from test_bundled_libraries import elf_image


class FocusedFfmpegTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve() / "tecplot"
        self.root.mkdir()

    def scan(self, **options):
        return inventory.scan_bundled_libraries(self.root, ffmpeg_only=True, **options)

    def test_walk_visits_runtime_and_module_directories_and_hashes_replacement(self):
        runtime = self.root / "bin.linux64" / "private"
        loader = self.root / "site-selected" / "custom"
        examples = self.root / "examples"
        for parent in (runtime, loader, examples):
            parent.mkdir(parents=True)
        for i in range(40):
            (examples / str(i)).touch()
        (examples / "ffmpeg").touch()
        installed = runtime / "libavcodec.so.60"
        installed.write_bytes(elf_image())
        alias = runtime / "libavcodec.so"
        alias.symlink_to(installed.name)
        private = loader / "private.engine"
        private.write_bytes(elf_image().replace(b"libexample.so.1", b"libavutil.so.57"))
        (loader / "instructions.txt").write_text("not a candidate")
        options = {"runtime_dirs": [str(loader), str(self.root.parent)]}
        with patch.object(inventory.os, "scandir", wraps=inventory.os.scandir) as walk:
            scan = self.scan(**options)
        self.assertEqual(scan["scope"], "tecplot_ffmpeg")
        self.assertEqual(set(scan["searched_directories"]),
                         {str(self.root), str(runtime.parent), str(runtime), str(loader)})
        self.assertEqual(walk.call_count, 4)
        self.assertLess(scan["examined_entries"], 20)
        files = {f["path"]: f for f in scan["files"]}
        self.assertEqual(set(files), {str(installed), str(alias), str(private)})
        self.assertEqual(files[str(private)]["component_name"], "libavutil")
        self.assertEqual(files[str(alias)]["realpath"], str(installed))
        with installed.open("ab") as f:
            f.write(b"site repair")
        updated = {f["path"]: f for f in self.scan(**options)["files"]}
        for name in (str(alias), str(installed)):
            self.assertNotEqual(files[name]["sha256"], updated[name]["sha256"])
            self.assertEqual(updated[name]["sha256"], hashlib.sha256(installed.read_bytes()).hexdigest())

    def test_named_artifacts_still_checked_after_optional_probe_budget(self):
        lib = self.root / "lib64"
        lib.mkdir()
        for i in range(80):
            (lib / ("unrelated-%03d.so" % i)).write_bytes(b"linker script")
        (lib / "libavutil.so.57").write_bytes(elf_image())
        with patch.object(inventory, "elf_dynamic_metadata", wraps=inventory.elf_dynamic_metadata) as parse:
            result = self.scan()
        self.assertLessEqual(parse.call_count, inventory.FFMPEG_MAX_ELF_PROBES + 1)
        self.assertEqual(parse.call_args_list[0][0][1], len(elf_image()))
        self.assertIn("soname_probe_limit", [i["reason"] for i in result["issues"]])
        self.assertEqual(result["status"], "complete")
        self.assertTrue(any(f.get("sha256") and f["component"] == "ffmpeg" for f in result["files"]))

    def test_native_consumer_adds_in_root_runpath(self):
        binary = self.root / "sys" / "linux64" / "tec360"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(elf_image(executable=True).replace(b"$ORIGIN/private", b"$ORIGIN/customs"))
        custom = binary.parent / "customs"
        custom.mkdir()
        (custom / "ffmpeg").write_bytes(b"site utility")
        scan = self.scan()
        self.assertIn(str(custom), scan["searched_directories"])
        self.assertEqual({f["path"] for f in scan["files"]}, {str(binary), str(custom / "ffmpeg")})

    def test_scoped_links_stay_within_product_and_license_exclusions(self):
        utility = self.root / "lib.hidden"
        utility.mkdir()
        (utility / "ffmpeg").write_bytes(b"identifiable")
        (self.root / "private").symlink_to(utility)
        (utility / "libavcodec.so").symlink_to(self.root.parent / "elsewhere")
        license_dir = self.root / "licenses"
        license_dir.mkdir()
        (license_dir / "ffmpeg").write_bytes(b"sensitive")
        result = self.scan(runtime_dirs=[str(license_dir)])
        self.assertEqual(result["searched_directories"].count(str(utility)), 1)
        self.assertNotIn(str(license_dir), result["searched_directories"])
        self.assertEqual(result["status"], "partial")
        outside, = [f for f in result["files"] if f["path"].endswith("libavcodec.so")]
        self.assertEqual(outside["status"], "outside_root")
        self.assertNotIn("sha256", outside)
