import contextlib
import io
import json
import re
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory as inv


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tree = self.root / "modules"
        self.tree.mkdir()
        self.other = self.root / "shadow"
        self.other.mkdir()
        for d in (self.tree, self.other):
            (d / "MATLAB").mkdir()
        self.mat = self.root / "MATLAB" / "R2025b"
        self.new_mat = self.root / "MATLAB" / "R2026b"
        self.tec = self.root / "Tecplot" / "2026R1"
        for r, name in ((self.mat, "matlab"), (self.new_mat, "matlab"), (self.tec, "tec360")):
            (r / "bin").mkdir(parents=True)
            p = r / "bin" / name
            p.write_text("#!/bin/sh\nexit 91\n")
            p.chmod(0o755)
        self.metadata = self.mat / "VersionInfo.xml"
        self.metadata.write_text("<root><release>R2025b</release><version>25.2.0.123</version><description>Update 2</description></root>")
        (self.new_mat / "VersionInfo.xml").write_text("<root><release>R2026b</release><version>26.2.0.456</version><description>Update 1</description></root>")
        self.current = self.root / "matlab-current"
        self.current.symlink_to(self.mat, target_is_directory=True)
        self.mfile = self.tree / "MATLAB" / "R2025b.lua"
        self.mfile.write_text("-- test modulefile\n")
        (self.other / "MATLAB" / "R2025b.lua").write_text("-- shadowed modulefile\n")
        (self.tree / "MATLAB" / "stable.lua").symlink_to(self.mfile)
        (self.tree / "tecplot").mkdir()
        (self.tree / "tecplot" / "2026R1").write_text("#%Module\n")
        # Fixture represents actual terse/show outputs and changes a child-shell PATH.
        self.init = self.root / "module-init.sh"
        self.init.write_text(f'''
module() {{
    case "$*" in
        "-t avail")
            cat >&2 <<'EOF'
{self.tree}:
MATLAB/
MATLAB/R2025b(D)
MATLAB/stable(@MATLAB/R2025b)
tecplot/
tecplot/2026R1
{self.other}:
MATLAB/R2025b
matlab-runtime/R2026b
EOF
            ;;
        "-t spider")
            printf 'MATLAB/R2025b\\nMATLAB/R2026b\\n' >&2 ;;
        "show MATLAB"|"show MATLAB/R2025b"|"show MATLAB/stable")
            cat >&2 <<'EOF'
-----
{self.mfile}:
prepend_path("PATH","{self.current}/bin")
setenv("MATLAB_ROOT","{self.current}")
setenv("MLM_LICENSE_FILE","secret-license-value")
------
EOF
            ;;
        "show tecplot"|"show tecplot/2026R1")
            cat >&2 <<'EOF'
-----
{self.tree}/tecplot/2026R1:
prepend-path PATH {self.tec}/bin
setenv TECPLOT_HOME {self.tec}
-----
EOF
            ;;
        "load MATLAB/R2025b"|"load MATLAB/stable")
            export PATH="{self.current}/bin:$PATH"
            export MATLAB_ROOT="{self.current}"
            export LOADEDMODULES=MATLAB/R2025b ;;
        "load tecplot/2026R1") return 1 ;;
        *) return 1 ;;
    esac
}}
''')
        self.catalog = inv.read_json(inv.HERE / "catalog.json")
        self.apps = self.catalog["applications"]

    def collect(self, **kw):
        return inv.collect("test", self.apps, str(self.init), **kw)

    def test_collect_paths_defaults_metadata_shadow_and_no_license_data(self):
        s = self.collect(resolve=True)
        ars = s["applications"]["matlab"]["records"]
        self.assertEqual([r["module"] for r in ars], ["MATLAB/R2025b", "MATLAB/stable"])
        r = ars[0]
        self.assertEqual(r["modulefile"]["path"], str(self.mfile))
        self.assertEqual(len(r["listed_files"]), 2)
        self.assertEqual(r["default_for"], ["MATLAB"])
        self.assertEqual(r["product_metadata"]["description"], "Update 2")
        self.assertEqual(inv.compare_release(r, self.apps["matlab"]), ("older_release", "product_metadata"))
        self.assertEqual(r["resolution"]["executables"][0]["evidence"], "loaded_path_changed")
        self.assertEqual(ars[1]["listed_files"][0]["link_target"], str(self.mfile))
        self.assertEqual(ars[1]["alias_targets"], ["MATLAB/R2025b"])
        self.assertNotIn("secret-license-value", json.dumps(s))
        self.assertEqual(s["applications"]["tecplot"]["records"][0]["resolution"]["status"], "load_failed")
        self.assertEqual(inv.compare_release(s["applications"]["tecplot"]["records"][0], self.apps["tecplot"]), ("matches_release", "install_path_hint"))

    def test_retarget_same_label_and_update_metadata(self):
        before = self.collect()
        self.current.unlink()
        self.current.symlink_to(self.new_mat, target_is_directory=True)
        after = self.collect()
        r = after["applications"]["matlab"]["records"][0]
        self.assertEqual(r["module_version"], "R2025b")
        self.assertEqual(r["product_metadata"]["release"], "R2026b")
        self.assertEqual(inv.compare_release(r, self.apps["matlab"])[0], "version_evidence_conflict")
        changes = inv.diff([before], [after])
        first = next(c for c in changes if c.get("module") == "MATLAB/R2025b")
        self.assertEqual(first["status"], "evidence_changed")
        self.assertIn("product_metadata", first["changed_fields"])
        self.assertIn("install_roots", first["changed_fields"])
        unchanged = inv.diff([after], [after])
        self.assertTrue(all(c["status"] == "no_observed_change" for c in unchanged))

    def test_patch_same_release(self):
        before = self.collect()
        self.metadata.write_text("<root><release>R2025b</release><description>Update 3</description></root>")
        after = self.collect()
        self.assertIn("product_metadata", inv.diff([before], [after])[0]["changed_fields"])

    def test_advisory_paths_stay_bound_to_collected_module_and_installation(self):
        middle = self.root / "supported"
        middle.symlink_to(self.mat.relative_to(self.root))
        self.current.unlink()
        self.current.symlink_to(middle.name)
        library = self.mat / "toolbox/simulink/blocks/library/simulink.slx"
        library.parent.mkdir(parents=True)
        physical = self.mat / "library-data.slx"
        with zipfile.ZipFile(str(physical), "w") as archive:
            for entry in ("[Content_Types].xml", "simulink/blockdiagram.xml"):
                archive.writestr(entry, "<fixture/>")
        library.symlink_to(os.path.relpath(str(physical), str(library.parent)))
        before = self.collect(resolve=True)
        # Rerender on a gateway after the site alias already points elsewhere.
        self.current.unlink()
        self.current.symlink_to(self.new_mat)
        decisions = {row["module"]: row["security_findings"] for row in inv.rows([before], self.apps)}
        finding, = decisions["MATLAB/stable"]
        self.assertEqual(finding["status"], "affected")
        self.assertEqual(finding["install_root"], str(self.mat.resolve()))
        paths = {info["path"]: info for info in finding["path_evidence"]}
        hops = paths[str(self.current)]["symlink_chain"]
        self.assertIn({"path": str(self.root.resolve() / self.current.name), "target": middle.name}, hops)
        self.assertIn({"path": str(self.root.resolve() / middle.name), "target": str(self.mat.relative_to(self.root))}, hops)
        self.assertIn(str(self.tree / "MATLAB/stable.lua"), paths)
        self.assertNotIn(str(self.other / "MATLAB/R2025b.lua"), paths)
        self.assertEqual(finding["component_evidence"]["realpath"], str(physical.resolve()))
        self.assertEqual(finding["component_evidence"]["status"], "verified")

    def test_changing_an_intermediate_link_is_compared_only_when_captured(self):
        first, second = self.root / "first", self.root / "second"
        first.symlink_to(second.name)
        second.symlink_to(self.mat)
        self.current.unlink()
        self.current.symlink_to(first.name)
        before = self.collect()
        first.unlink()
        first.symlink_to(self.mat)
        after = self.collect()
        changed = next(c for c in inv.diff([before], [after]) if c["module"] == "MATLAB/R2025b")
        self.assertIn("install_roots", changed["changed_fields"])
        self.assertEqual(before["applications"]["matlab"]["records"][0]["install_roots"][0]["realpath"],
                         after["applications"]["matlab"]["records"][0]["install_roots"][0]["realpath"])
        before.pop("symlink_traces_collected")
        legacy = next(c for c in inv.diff([before], [after]) if c["module"] == "MATLAB/R2025b")
        self.assertEqual(legacy["status"], "no_observed_change")

    def test_broken_launcher_in_advertised_path_is_review_evidence(self):
        location = self.root / "commands"
        location.mkdir()
        launcher = location / "matlab"
        launcher.symlink_to("../retired/bin/matlab")
        self.init.write_text(self.init.read_text().replace(str(self.current / "bin"), str(location))
                             .replace('setenv("MATLAB_ROOT","' + str(self.current) + '")', ""))
        snap = self.collect()
        finding, = next(inv.rows([snap], self.apps))["security_findings"]
        self.assertEqual(finding["status"], "review_required")
        self.assertNotIn("install_root", finding)
        info, = (p for p in finding["path_evidence"] if p["path"] == str(launcher))
        self.assertEqual(info["symlink_trace_error"], "dangling")
        self.assertEqual(info["symlink_chain"][-1]["target"], "../retired/bin/matlab")
        self.assertFalse(info["realpath"])

    def test_base_update_requires_explicit_product_metadata(self):
        root = "<release>R2025b</release><version>25.2.0.123</version>"
        for description, expected in (("<description/>", 0), ("", None),
                                      ("<description>Prerelease</description>", None)):
            self.metadata.write_text("<root>" + root + description + "</root>")
            metadata, = inv.matlab_metadata_candidates([self.mat])
            self.assertEqual(inv.metadata_update(metadata, "matlab"), expected)
        self.assertIsNone(inv.metadata_update({"description": "", "version": "25.2.0.123"}, "matlab"))

    def test_diff_handles_older_collectors_without_component_probe(self):
        current = self.collect()
        historical = json.loads(json.dumps(current))
        for record in historical["applications"]["matlab"]["records"]:
            for meta in [record["product_metadata"], *record["product_metadata_candidates"]]:
                meta.pop("components")
                meta.pop("general_release")
        self.assertTrue(all(row["status"] == "no_observed_change" for row in inv.diff([historical], [current])))

    def test_unrecognized_advisory_constraints_do_not_broaden_a_rule(self):
        app = self.apps["matlab"]
        for changes in ({"fixed_version": "25.2"}, {"before_update": 2},
                        {"platform": "unix"}, {"component": "uninspected-toolbox"}):
            rule = dict(app["advisories"][0], **changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                inv.validate_advisory(rule, "matlab")

    def test_default_simulink_advisory_bound_to_installed_component(self):
        marker = self.mat / "toolbox/simulink/blocks/library/simulink.slx"
        marker.parent.mkdir(parents=True)
        with zipfile.ZipFile(marker, "w") as library:
            library.writestr("[Content_Types].xml", "<Types/>")
            library.writestr("simulink/blockdiagram.xml", "<ModelInformation/>")
        snap = self.collect()
        self.assertEqual(snap["platform"], sys.platform)
        row = next(inv.rows([snap], self.apps))
        finding = next(f for f in row["security_findings"] if f["id"] == "CVE-2026-105043")
        self.assertEqual(finding["status"], "affected")
        self.assertEqual(finding["install_root"], str(self.mat.resolve()))
        self.assertFalse(finding["action"].lower().startswith("remove"))
        tecplot = next(r for r in inv.rows([snap], self.apps) if r["application"] == "tecplot")
        self.assertNotIn("CVE-2026-105043", [f["id"] for f in tecplot["security_findings"]])

        record = snap["applications"]["matlab"]["records"][0]
        # A historical snapshot can lack component evidence, even when today's filesystem has it.
        metadata = record["product_metadata"]
        metadata.pop("components")
        snap.pop("platform")
        pending = next(inv.rows([snap], self.apps))["security_findings"]
        self.assertEqual(next(f["status"] for f in pending if f["id"] == finding["id"]), "review_required")
        self.current.unlink()
        self.current.symlink_to(self.new_mat, target_is_directory=True)
        # Use the version-neutral alias to avoid the intentionally conflicting R2025b module label.
        fixed = next(r for r in inv.rows([self.collect()], self.apps) if r.get("module") == "MATLAB/stable")
        self.assertNotIn(finding["id"], [f["id"] for f in fixed["security_findings"]])

    def test_site_removal_rule_requires_all_selectors_and_consistent_evidence(self):
        rule = {"id": "SITE-EXAMPLE", "release": "R2025b", "before_update": 3,
                "build": "25.2.0.123", "platform": "linux",
                "source": "https://example.org/site-advisory", "action": "Remove this installation under the site retirement policy."}
        self.apps["matlab"]["advisories"] = [rule]
        apps = inv.select_apps(self.catalog, ["matlab"])
        snap = self.collect()
        snap["platform"] = "linux"
        row = next(inv.rows([snap], apps))
        self.assertEqual(row["security_status"], "affected")
        self.assertEqual(row["security_findings"][0]["action"], rule["action"])
        self.assertEqual(row["security_findings"][0]["install_root"], str(self.mat.resolve()))

        record = snap["applications"]["matlab"]["records"][0]
        metadata = record["product_metadata"]
        cases = (
            ("fixed_update", metadata, {"description": "Update 3"}, "no_match"),
            ("different_build", metadata, {"version": "25.2.0.777"}, "no_match"),
            ("different_platform", snap, {"platform": "darwin"}, "no_match"),
            ("unknown_platform", snap, {"platform": None}, "review_required"),
            ("unknown_build", metadata, {"version": None}, "review_required"),
            ("unknown_update", metadata, {"description": ""}, "review_required"),
            ("conflicting_label", record, {"module_version": "R2024a"}, "review_required"),
            ("incomplete_show", record, {"show_status": "failed"}, "review_required"),
            ("conflicting_metadata", record, {"product_metadata_candidates": [metadata, dict(metadata, version="25.2.0.777")]}, "review_required"),
            ("unrelated_executable", record, {"executables": [dict(record["executables"][0], realpath="/elsewhere/bin/matlab")]}, "review_required"),
        )
        for case, section, changes, expected in cases:
            with self.subTest(case=case), patch.dict(section, changes):
                result = next(inv.rows([snap], apps))
                self.assertEqual(result["security_status"], expected)
                if expected == "review_required":
                    self.assertEqual(result["security_findings"][0]["status"], expected)
                    self.assertFalse(result["security_findings"][0]["action"].lower().startswith("remove"))
                else:
                    self.assertEqual(result["security_findings"], [])
        with patch.dict(metadata, description=""), patch.dict(record, module_version="R2025b-Update2"):
            result = next(inv.rows([snap], apps))
            self.assertEqual(result["update_evidence"], "module_label")
            self.assertEqual(result["security_status"], "review_required")

    def test_spider_not_visible_and_partial(self):
        s = self.collect(spider=True)
        r = next(x for x in s["applications"]["matlab"]["records"] if x["module"] == "MATLAB/R2026b")
        self.assertEqual(r["availability"], "spider_only")
        self.assertEqual(inv.compare_release(r, self.apps["matlab"])[0], "not_visible")
        self.assertEqual(s["applications"]["tecplot"]["spider_status"], "ok")
        self.init.write_text(self.init.read_text().replace('"-t spider")', '"-t unsupported")'))
        self.assertEqual(self.collect(spider=True)["applications"]["tecplot"]["spider_status"], "partial_or_unsupported")

    def test_report_and_diff_unreachable(self):
        s = self.collect()
        failed = inv.failed("test", "ssh_timeout", self.apps)
        self.assertEqual(inv.diff([s], [failed]), [{"system": "test", "status": "not_comparable"}])
        out = self.root / "report"
        inv.report([s, inv.failed("offline", "ssh_timeout", self.apps)], self.apps, self.catalog, out)
        self.assertIn("ssh_timeout", (out / "report.md").read_text())
        self.assertIn("modulefile_realpath", (out / "inventory.csv").read_text())
        self.assertEqual(len(inv.load_snapshots([out / "snapshot.json"])), 2)

    def test_fake_ssh_protocol(self):
        # A local transport stub runs the streamed script; no SSH to real systems.
        bin_dir = self.root / "fake-bin"
        bin_dir.mkdir()
        ssh = bin_dir / "ssh"
        ssh.write_text('#!/bin/bash\nfor arg in "$@"; do cmd=$arg; done\nprintf "fixture banner\\n"\nexec bash -c "$cmd"\n')
        ssh.chmod(0o755)
        args = inv.parser().parse_args(["collect", "--systems", "unused", "--out", "unused", "--resolve"])
        with patch.dict(os.environ, {"PATH": str(bin_dir) + ":" + os.environ["PATH"]}):
            result = inv.remote("test", {"host": "fixture-host", "python": sys.executable, "module_init": str(self.init)}, self.apps, args)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["applications"]["matlab"]["records"]), 2)

    def test_release_and_maintenance_are_independent(self):
        snap = self.collect()
        r = snap["applications"]["matlab"]["records"][0]
        app = self.apps["matlab"]
        status, _ = inv.compare_release(r, app)
        self.assertEqual(status, "older_release")
        app["maintenance"]["R2025b"].update(latest_update=None, latest_build=None)
        unknown = inv.maintenance_assessment(r, app, status)
        self.assertEqual(unknown["observed_release"], "R2025b")
        self.assertEqual(unknown["installed_update"], 2)
        self.assertEqual(unknown["maintenance_status"], "target_not_verified")
        # Synthetic reviewed targets test logic, not claims about vendor releases.
        app["maintenance"]["R2025b"].update(latest_update=3, latest_build="25.2.0.456")
        older = inv.maintenance_assessment(r, app, status)
        self.assertEqual(older["latest_update_for_release"], 3)
        self.assertEqual(older["maintenance_status"], "older_reviewed_update")
        self.assertEqual(older["build_status"], "differs_from_reviewed_build")
        app["maintenance"]["R2025b"].update(latest_update=2, latest_build="25.2.0.123")
        current = inv.maintenance_assessment(r, app, status)
        self.assertEqual(current["maintenance_status"], "matches_reviewed_update")
        self.assertEqual(current["build_status"], "matches_reviewed_build")
        r["product_metadata_candidates"].append({"release": "R2025b", "version": "25.2.0.777", "description": "Update 3"})
        self.assertEqual(inv.maintenance_assessment(r, app, status)["maintenance_status"], "update_evidence_conflict")

    def test_tecplot_maintenance_hint_not_assumed_zero(self):
        app = self.apps["tecplot"]
        r = {"module_version": "2025R2-MR1", "availability": "visible", "show_status": "ok",
             "modulefile": {"path": "/test/tecplot/2025R2-MR1.lua"}}
        s, _ = inv.compare_release(r, app)
        m = inv.maintenance_assessment(r, app, s)
        self.assertEqual(m["installed_update"], 1)
        self.assertEqual(m["latest_update_for_release"], 2)
        self.assertEqual(m["maintenance_status"], "older_reviewed_update")
        self.assertEqual(m["update_evidence"], "module_label")
        r["module_version"] = "2025R2"
        self.assertEqual(inv.maintenance_assessment(r, app, s)["maintenance_status"], "installed_update_unknown")
        self.assertIsNone(inv.maintenance_number("", "matlab"))

    def test_html_and_json_assessment(self):
        snap = self.collect()
        snap["site"] = "<test-site>"
        out = self.root / "report2"
        inv.report([snap], self.apps, self.catalog, out)
        doc = (out / "report.html").read_text()
        self.assertIn("&lt;test-site&gt;", doc)
        self.assertNotIn("<test-site>", doc)
        self.assertIn("Installed update", doc)
        self.assertIn("target_not_verified", doc)
        summary = inv.read_json(out / "assessment.json")
        self.assertEqual(summary["records"][0]["installed_update"], 2)
        self.assertEqual(summary["records"][0]["product_version"], "25.2.0.123")
        self.assertEqual(summary["summary"][0]["site"], "<test-site>")

    def test_fleet_explicit_hosts_and_usernames(self):
        config = self.root / "systems.json"
        inv.write_json(config, {"defaults": {"username": "testuser"}, "systems": {
            "first": {"host": "host-a", "site": "center A"},
            "second": {"host": "host-b", "username": "otheruser", "site": "center B"}
        }})
        out = self.root / "fleet"
        targets = []
        def fake(system, site, apps, args):
            targets.append((system, site["host"], site["username"]))
            return inv.failed(system, "ssh_timeout", apps) if system == "first" else inv.collect(system, apps, str(self.init))
        with patch.object(inv, "remote", side_effect=fake), patch.object(sys, "argv", ["inventory.py", "fleet", "--systems", str(config), "--out", str(out)]):
            self.assertEqual(inv.main(), 2)
        self.assertEqual(targets, [("first", "host-a", "testuser"), ("second", "host-b", "otheruser")])
        raw = (out / "snapshot.json").read_text()
        self.assertIn("center A", raw)
        self.assertIn("center B", raw)
        self.assertNotIn("testuser", raw)
        self.assertNotIn("otheruser", raw)
        self.assertNotIn("host-a", raw)
        self.assertEqual(len(inv.load_snapshots([out / "snapshot.json"])), 2)

    def test_ssh_username_handling(self):
        args = inv.parser().parse_args(["fleet", "--out", "unused"])
        for host, user, expected in [("fixture-host", "myuser", "myuser@fixture-host"), ("siteuser@fixture-host", "myuser", "siteuser@fixture-host")]:
            with patch.object(inv, "stream_ssh", return_value=(1, [], b"", "")) as run:
                inv.remote("a", {"host": host, "username": user}, self.apps, args)
                self.assertEqual(run.call_args[0][0][-2], expected)

    def test_terminal_report_paths_and_updates(self):
        snap = self.collect(resolve=True)
        rendered = inv.terminal_report([snap], self.apps, self.catalog, width=240)
        for value in ("HPC SOFTWARE INVENTORY", "SYSTEM test", "MATLAB/R2025b", "Tecplot 360",
                      "Module tree", "DEFAULT TARGET", "ALIAS", "Module alias", "Modulefile",
                      "Install root", "Version metadata", "Update 2 (product metadata)", "25.2.0.123",
                      str(self.current), os.path.realpath(str(self.mat)), str(self.mfile),
                      "[symlink]", "-> " + os.path.realpath(str(self.mat)), "load_failed"):
            self.assertIn(value, rendered)
        self.assertIn("Product build", rendered)
        self.assertIn("Vendor update target unverified", rendered)
        self.assertNotIn("secret-license-value", rendered)
        self.assertNotIn(chr(27), rendered)

    def test_terminal_width_color_and_control_data(self):
        snap = self.collect()
        snap["site"] = "sample" + chr(27) + "[31m"
        text = inv.terminal_report([snap], self.apps, self.catalog, width=60)
        self.assertTrue(all(len(line) <= 60 for line in text.splitlines()))
        self.assertIn("sample?[31m", text)
        self.assertNotIn(chr(27), text)
        color = inv.terminal_report([snap], self.apps, self.catalog, width=60, color=True)
        self.assertIn(chr(27) + "[1;36m", color)
        self.assertEqual(re.sub(r"\x1b\[[0-9;]+m", "", color), text)

    def test_terminal_cli_reuses_snapshot_without_collection(self):
        snap = self.collect()
        out = self.root / "saved"
        inv.report([snap], self.apps, self.catalog, out, width=100, color=True)
        saved = (out / "report.txt").read_text()
        self.assertIn("HPC SOFTWARE INVENTORY", saved)
        self.assertNotIn(chr(27), saved)
        capture = io.StringIO()
        with patch.object(inv, "collect", side_effect=AssertionError("unexpected collection")), \
             patch.object(inv, "remote", side_effect=AssertionError("unexpected SSH")), \
             patch.object(sys, "argv", ["inventory.py", "terminal", str(out), "--width", "100", "--color", "never"]), \
             contextlib.redirect_stdout(capture):
            self.assertEqual(inv.main(), 0)
        self.assertEqual(capture.getvalue(), saved)

    def test_terminal_default_and_no_terminal_flag(self):
        for flags in ([], ["--no-terminal"]):
            out = self.root / ("quiet" if flags else "normal")
            capture = io.StringIO()
            argv = ["inventory.py", "local", "--system", "test", "--module-init", str(self.init),
                    "--out", str(out), "--color", "never"] + flags
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(capture):
                self.assertEqual(inv.main(), 0)
            displayed = capture.getvalue()
            self.assertEqual("HPC SOFTWARE INVENTORY" in displayed, not flags)
            self.assertTrue((out / "report.txt").exists())
            self.assertTrue((out / "report.html").exists())

    def test_terminal_failure_and_hierarchy_only(self):
        snap = self.collect(spider=True)
        nohost = inv.failed("offline", "ssh_timeout", self.apps)
        text = inv.terminal_report([snap, nohost], self.apps, self.catalog)
        self.assertIn("[HIERARCHY ONLY]", text)
        self.assertIn("not visible in current module context", text)
        self.assertIn("SYSTEM offline", text)
        self.assertIn("ssh_timeout", text)
        self.assertNotIn("uninstalled", text)

    def test_generic_versions_and_unrecognized(self):
        self.assertEqual(inv.release_key("1.2.0", "numeric"), (1, 2))
        self.assertIsNone(inv.release_key("latest", "numeric"))
        self.assertGreater(inv.release_key("2026 R2", "tecplot"), inv.release_key("2025R10", "tecplot"))
        self.assertIsNone(inv.release_key("2026", "tecplot"))
        self.assertEqual(inv.release_key("25.2", "matlab"), inv.release_key("R2025b", "matlab"))


if __name__ == "__main__":
    unittest.main()
