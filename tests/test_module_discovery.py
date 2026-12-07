import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class ModuleDiscoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tree = Path(tmp.name) / "modules"
        self.init = Path(tmp.name) / "init.sh"
        self.apps = inventory.read_json(inventory.HERE / "catalog.json")["applications"]

    def test_namespaced_modules_defaults_versions_and_counts(self):
        matlab = "science/Math/MATLAB/25.2"
        tecplot = "viz/Tecplot-360/2025R2"
        for name in (matlab, tecplot):
            path = self.tree / name
            path.parent.mkdir(parents=True)
            path.write_text("#%Module\n")
        self.init.write_text(f'''
module() {{
    case "$*" in
        "-t avail")
            printf '%s\\n' '{self.tree}:' 'science/Math/MATLAB/' '{matlab} (default) [L]' \
                '{tecplot}<F>' 'gcc/12' 'extras/matlab-runtime/R2025b' 'tools/nomatlab/1' \
                'plugins/matlab/reader/1' 'matlab/tecplot/1' '/shadow:' '{matlab}' ;;
        "-t spider")
            printf '%s\\n' 'science/Math/MATLAB/R2026a' ;;
        "show science/Math/MATLAB"|"show {matlab}")
            printf '%s:\\n' '{self.tree / matlab}' ;;
        "show viz/Tecplot-360"|"show {tecplot}")
            printf '%s:\\n' '{self.tree / tecplot}' ;;
        "load {matlab}") export LOADEDMODULES='science/Math/other/1:{matlab}' ;;
        *) return 1 ;;
    esac
}}
''')
        snap = inventory.collect("fixture", self.apps, str(self.init), resolve=True, spider=True)
        self.assertEqual(snap["status"], "ok")
        self.assertEqual(snap["available_module_count"], 7)
        app = snap["applications"]["matlab"]
        self.assertEqual([r["name"] for r in app["defaults"]], ["science/Math/MATLAB"])
        actual, hidden = app["records"]
        self.assertEqual((actual["module"], actual["module_version"]), (matlab, "25.2"))
        self.assertEqual(actual["default_for"], ["science/Math/MATLAB"])
        self.assertEqual(actual["resolution"]["matching_loaded_labels"], [matlab])
        self.assertEqual(hidden["availability"], "spider_only")
        self.assertEqual(hidden["module_version"], "R2026a")
        row, = snap["applications"]["tecplot"]["records"]
        self.assertEqual((row["module"], row["module_version"]), (tecplot, "2025R2"))
        for other in ("gcc/12", "extras/matlab-runtime", "tools/nomatlab", "plugins/matlab/reader",
                      "matlab/tecplot/1", "science/Math/other"):
            self.assertNotIn(other, json.dumps(snap))

    def test_terse_aliases_and_decorations(self):
        output = "\x1b[32mMath/MATLAB/stable(@Math/MATLAB/25.2) (default) <s> [L]\x1b[0m\nMath/MATLAB"
        entries = inventory.parse_avail(output, ["matlab"])
        self.assertEqual(set(entries), {"Math/MATLAB", "Math/MATLAB/stable"})
        self.assertEqual(entries["Math/MATLAB/stable"]["alias_targets"], ["Math/MATLAB/25.2"])
        self.assertEqual(inventory.module_base("Math/MATLAB", ["matlab"]), "Math/MATLAB")
        self.assertEqual(inventory.module_base("gcc/12.2/debug", ["gcc"]), "gcc")
        self.assertIsNone(inventory.module_base("plugin/matlab/io/1.2", ["matlab"]))
        self.assertIsNone(inventory.module_base("apps/matlab/matlab/1", ["matlab"]))
        self.assertIsNone(inventory.module_base("science/../matlab/1.0", ["matlab"]))

    def test_explicit_init_overrides_inherited_function_and_reports_failure(self):
        self.init.write_text("module() { return 0; }\n")
        with patch.dict(os.environ, {"BASH_FUNC_module%%": "() { echo inherited/1; }"}):
            snapshot = inventory.collect("fixture", self.apps, str(self.init))
            self.assertEqual(snapshot["available_module_count"], 0)
            self.init.write_text("return 7\n")
            failed = inventory.collect("fixture", self.apps, str(self.init))
            self.assertEqual(failed["status"], "module_init_failed")
            self.assertNotIn("available_module_count", failed)
            self.init.unlink()
            failed = inventory.collect("fixture", self.apps, str(self.init))
            self.assertEqual(failed["status"], "module_init_unreadable")
            self.assertNotIn("available_module_count", failed)
