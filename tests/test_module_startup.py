import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class ModuleStartupTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.site_init = self.root / "site modules" / "init" / "bash"
        self.site_init.parent.mkdir(parents=True)
        # A generic executable can successfully list a minimal distro environment.
        generic = self.root / "module"
        generic.write_text('#!/bin/sh\nfor n in 1 2 3 4 5 6 7 8 9; do echo "base/$n"; done\n')
        generic.chmod(0o755)
        self.apps = inventory.read_json(inventory.HERE / "catalog.json")["applications"]
        self.env = {"PATH": str(self.root) + os.pathsep + os.defpath,
                    "MODULESHOME": str(self.site_init.parent.parent), "MODULEPATH": "/cray/core:/site/apps",
                    "LOADEDMODULES": "unrelated-loaded-product", "HOME": str(self.root)}

    def test_site_tcl_init_replaces_generic_nine_module_listing(self):
        with patch.dict(os.environ, self.env, clear=True):
            self.assertEqual(inventory.collect("fixture", self.apps)["available_module_count"], 9)
            self.site_init.write_text("""
echo site-startup-banner
export MODULES_CMD=/site/lib/modulecmd.tcl
site_modules() {
    case "$*" in
        "-t avail") printf '%s\\n' matlab/R2024a tecplot/2025.1 >&2 ;;
        "show "*) return 0 ;;
        "load "*) export LOADEDMODULES="$2" ;;
    esac
}
alias module=site_modules
""")
            snap = inventory.collect("fixture", self.apps, resolve=True)
        self.assertEqual(snap["available_module_count"], 2)
        self.assertEqual(snap["module_environment"], {"init_source": "MODULESHOME",
                         "backend": "Environment Modules (Tcl)", "modulepaths": ["/cray/core", "/site/apps"]})
        for name, label in (("matlab", "matlab/R2024a"), ("tecplot", "tecplot/2025.1")):
            row, = snap["applications"][name]["records"]
            self.assertEqual(row["resolution"]["matching_loaded_labels"], [label])
        self.assertNotIn("unrelated-loaded-product", json.dumps(snap))

    def test_configured_init_always_wins_and_path_evidence_is_bounded(self):
        self.site_init.write_text("return 23\n")
        configured = self.root / "configured.sh"
        configured.write_text('module() { printf "%s\\n" tecplot/2025.1; }\nexport LMOD_CMD=/site/lmod\n')
        self.env["MODULEPATH"] = "/apps:/apps:relative:/bad\x1b[31m:" + ":".join("/d%d" % i for i in range(100))
        with patch.dict(os.environ, self.env, clear=True):
            context = inventory.collect("fixture", self.apps, str(configured))["module_environment"]
        self.assertEqual(context["init_source"], "configured")
        self.assertEqual(context["backend"], "Lmod")
        self.assertEqual(context["modulepaths"][:2], ["/apps", "/d0"])
        self.assertLess(len(context["modulepaths"]), 100)

    def test_missing_products_show_module_environment_once_per_host_in_both_reports(self):
        for status, count in (("ok", 9), ("command_failed", None)):
            with self.subTest(status=status):
                snap = inventory.failed("remote-a", status, self.apps)
                snap["module_environment"] = {"backend": "Environment Modules (Tcl)", "init_source": "MODULESHOME",
                                              "modulepaths": ["/cray/core", "/site/pe"]}
                if count is not None:
                    snap["available_module_count"] = count
                inventory.report([snap], self.apps, {}, self.root, width=120)
                for name in ("report.txt", "report.md"):
                    text = (self.root / name).read_text()
                    self.assertEqual(text.count("/cray/core"), 1)
                    self.assertEqual(text.count("/site/pe"), 1)
                    for value in ("Environment Modules (Tcl)", "$MODULESHOME/init/bash", "MODULEPATH", "module_init"):
                        self.assertIn(value, text)
                    self.assertNotIn("--login-shell", text)
