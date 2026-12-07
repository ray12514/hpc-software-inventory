import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import inventory
from test_bundled_libraries import elf_image


class FfmpegVersionProbeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "tecplot"
        self.root.mkdir()
        self.tool = self.root / "ffmpeg"
        self.tool.write_bytes(elf_image(executable=True))
        self.tool.chmod(0o755)

    def scan(self, **kwargs):
        return inventory.scan_bundled_libraries(self.root, ffmpeg_only=True, **kwargs)["files"]

    def test_scan_probes_only_the_helper_and_deduplicates_aliases(self):
        (self.root / "tecplot-ffmpeg").symlink_to(self.tool.name)
        (self.root / "libavcodec.so.61").write_bytes(elf_image())
        (self.root / "ffprobe").write_bytes(self.tool.read_bytes())
        probe = {"status": "ok", "version": "n7.1.2-3+site1"}
        with patch.object(inventory, "ffmpeg_version_probe", return_value=probe) as version:
            self.assertFalse(any("version_probe" in row for row in self.scan()))
            files = self.scan(probe_ffmpeg=True)
            version.assert_called_once()
        self.assertTrue(all("sha256" in f for f in files))
        self.assertEqual({Path(f["path"]).name for f in files if f.get("version_probe") == probe},
                         {"ffmpeg", "tecplot-ffmpeg"})

    def test_rejects_nonexecutables_scripts_setid_and_shared_objects(self):
        with patch.object(subprocess, "Popen") as launch:
            for contents, mode in ((elf_image(executable=True), 0o644), (b"#!/bin/sh\nexit 2\n", 0o755),
                                   (elf_image(executable=True), 0o4755), (elf_image(), 0o755)):
                self.tool.write_bytes(contents)
                self.tool.chmod(mode)
                self.assertEqual(self.scan(probe_ffmpeg=True)[0]["version_probe"]["status"], "ineligible_executable")
            launch.assert_not_called()

    def test_full_scan_inventories_example_without_running_it(self):
        examples = self.root / "examples"
        examples.mkdir()
        destination = examples / self.tool.name
        self.tool.rename(destination)
        with patch.object(inventory, "ffmpeg_version_probe") as launch:
            example, = inventory.scan_bundled_libraries(self.root, probe_ffmpeg=True)["files"]
            launch.assert_not_called()
            self.assertEqual(example["version_probe"]["status"], "outside_runtime_directories")
            self.assertIn("sha256", example)

    def run_child(self, program, timeout=1):
        # Exercise real subprocess I/O, signal and time limits on non-Linux dev machines.
        # Only kernel execution of this synthetic ELF descriptor is substituted.
        launch = subprocess.Popen
        builtins_open = open
        header = self.tool.read_bytes()[:20]

        def open_proc(path, mode):
            return io.BytesIO(header) if path == "/proc/self/exe" else builtins_open(path, mode)

        def launch_fixture(args, **options):
            self.assertEqual(args, [str(self.tool), "-version"])
            self.assertEqual(options.pop("executable"), "/proc/self/fd/" + str(options["pass_fds"][0]))
            self.assertEqual(options["env"]["LD_LIBRARY_PATH"], "/opt/site/lib:/opt/other")
            self.assertNotIn("LD_PRELOAD", options["env"])
            self.assertNotIn("PATH", options["env"])
            return launch([sys.executable, "-c", program], **options)

        with self.tool.open("rb") as stream, patch("builtins.open", side_effect=open_proc), \
                patch.object(sys, "platform", "linux"), patch.object(subprocess, "Popen", side_effect=launch_fixture):
            return inventory.ffmpeg_version_probe(stream, str(self.tool), {"status": "ok", "object": "executable"},
                                                  ["/opt/site/lib", "", ".", "/lib:/bad", "/opt/other"], timeout)

    def test_exact_version_and_bounded_failure_modes(self):
        self.assertEqual(self.run_child("print('ffmpeg version n7.1.2-3+site1 Copyright (c) FFmpeg')"),
                         {"status": "ok", "version": "n7.1.2-3+site1"})
        self.assertEqual(self.run_child("print('FFmpeg 8.1.1 appears in help')")["status"], "unrecognized_output")
        self.assertEqual(self.run_child("print('ffmpeg version 8.1.1'); exit(1)")["status"], "command_failed")
        self.assertEqual(self.run_child("import os; os.write(1, b'x'*65536)")["status"], "output_limit")
        self.assertEqual(self.run_child("import time; time.sleep(5)", timeout=0.1)["status"], "timeout")

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("cc"), "requires native Linux cc")
    def test_linux_kernel_executes_observed_elf(self):
        source = self.root / "version.c"
        source.write_text('#include <stdio.h>\n#include <string.h>\n'
                          'int main(int argc, char **argv) {\n'
                          '  if (argc != 2 || strcmp(argv[1], "-version")) return 1;\n'
                          '  puts("ffmpeg version N-108880-g2701b6+site"); return 0;\n}\n')
        subprocess.check_call(["cc", str(source), "-o", str(self.tool)])
        file, = self.scan(probe_ffmpeg=True)
        self.assertEqual(file["version_probe"], {"status": "ok", "version": "N-108880-g2701b6+site"})
