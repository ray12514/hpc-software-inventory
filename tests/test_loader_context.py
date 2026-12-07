import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class LoaderContextTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.init = Path(temp.name) / "modules.sh"
        self.app = {"module_names": ["tecplot"], "executables": []}

    def load(self, body, capture=True):
        self.init.write_text("module() {\n" + body + "\n}\n")
        with patch.dict(os.environ, {"LD_LIBRARY_PATH": "/shared/original"}):
            return inventory.resolve_module("tecplot/2026R1", self.app, str(self.init), 5,
                                            loader_context=capture)

    def test_paths_belong_to_the_selected_module_environment(self):
        body = """export LD_LIBRARY_PATH='/site/fix:/product/lib;/shared/original:/site/fix'"""
        result = self.load(body)
        self.assertEqual(result["ld_library_path"], ["/site/fix", "/product/lib", "/shared/original"])
        self.assertEqual(result["ld_library_path_added"], ["/site/fix", "/product/lib"])
        self.assertFalse(result["ld_library_path_omitted"])
        self.assertNotIn("ld_library_path", self.load(body, False))
        self.assertNotIn("ld_library_path", self.load("return 1"))

    def test_relative_dynamic_empty_and_unexported_components(self):
        result = self.load("""export LD_LIBRARY_PATH='relative::/patched:$ORIGIN:/other/$LIB'""")
        self.assertEqual(result["ld_library_path"], ["/patched"])
        self.assertTrue(result["ld_library_path_omitted"])
        result = self.load("unset LD_LIBRARY_PATH\nLD_LIBRARY_PATH=/shell/only")
        self.assertEqual(result["ld_library_path"], [])
        self.assertFalse(result["ld_library_path_omitted"])

    def test_large_module_path_list_reports_truncation(self):
        paths = ":".join("/path-{}".format(i) for i in range(65))
        result = self.load("export LD_LIBRARY_PATH='" + paths + "'")
        self.assertEqual(len(result["ld_library_path"]), 64)
        self.assertTrue(result["ld_library_path_omitted"])
