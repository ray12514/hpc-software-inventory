import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import refresh_ffmpeg_releases as updater


class ReleaseRefreshTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.catalog = self.base / "catalog.json"
        self.catalog.write_text('{"applications":{"tecplot":{"ffmpeg_policy":{"source":"local"}},"other":{}}}')
        self.catalog.chmod(0o640)
        self.download = '<html><h3 id="release_8.1">FFmpeg 8.1.10 "Hoare"</h3></html>'
        self.archive = "<html>" + "".join('<a href="ffmpeg-{}.tar.xz">source</a>'.format(v)
                                          for v in ("8.1.2", "8.1.10", "4.3.9")) + "</html>"
        self.security = """<html>
<h2>FFmpeg git master</h2><pre>CVE-2026-99999</pre>
<h2>FFmpeg 8.1</h2><h3>8.1.2</h3><pre>
CVE-2026-10001, first fix
CVE-2026-10001, backport
CVE-2026-10002, never affected a release
CVE-2026-10003, duplicate CVE#
Report without identifier
</pre>
<h2>FFmpeg 4.3</h2><h3>4.3.9</h3><pre>CVE-2025-22222, earlier fix</pre>
</html>"""
        self.write_pages()

    def write_pages(self):
        for name, data in (("security", self.security), ("download", self.download), ("archive", self.archive)):
            (self.base / (name + ".html")).write_text(data)

    def test_same_branch_fixes_archived_releases_and_repeat_refresh(self):
        cmd = [sys.executable, str(ROOT / "scripts/refresh_ffmpeg_releases.py"), "--html-dir", str(self.base),
               "--catalog", str(self.catalog), "--reviewed", "2026-12-07"]
        subprocess.check_output(cmd)
        first = self.catalog.read_bytes()
        subprocess.check_output(cmd)
        self.assertEqual(self.catalog.read_bytes(), first)
        self.assertEqual(stat.S_IMODE(self.catalog.stat().st_mode), 0o640)
        apps = json.loads(first)["applications"]
        self.assertEqual(apps["other"], {})
        self.assertEqual(apps["tecplot"]["ffmpeg_policy"], {"source": "local"})
        releases = apps["tecplot"]["ffmpeg_releases"]["branches"]
        self.assertEqual(releases["8.1"], {"latest": "8.1.10", "listed_on_downloads": True,
                                           "security_fixes": {"8.1.2": ["CVE-2026-10001"]}})
        self.assertEqual(releases["4.3"], {"latest": "4.3.9", "listed_on_downloads": False,
                                           "security_fixes": {"4.3.9": ["CVE-2025-22222"]}})

    def test_invalid_inputs_preserve_catalog(self):
        original = self.catalog.read_bytes()
        for invalid in (self.security.replace("<h3>8.1.2", "<h3>8.0.2"),
                        self.security.replace("<h3>8.1.2", "<h3>8.1.11"), self.security[:-7],
                        "<html><p>Temporarily unavailable</p></html>"):
            (self.base / "security.html").write_text(invalid)
            with self.assertRaises(ValueError):
                updater.refresh(self.catalog, self.base, "2026-12-07")
            self.assertEqual(self.catalog.read_bytes(), original)

    def test_guard_existing_branches_and_review_date(self):
        updater.refresh(self.catalog, self.base, "2026-12-07")
        original = self.catalog.read_bytes()
        with self.assertRaises(ValueError):
            updater.refresh(self.catalog, self.base, "2026-11-01")
        self.security = self.security.split("<h2>FFmpeg 4.3")[0] + "</html>"
        self.write_pages()
        with self.assertRaises(ValueError):
            updater.refresh(self.catalog, self.base, "2026-12-08")
        self.assertEqual(self.catalog.read_bytes(), original)
