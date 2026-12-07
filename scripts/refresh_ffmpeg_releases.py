#!/usr/bin/env python3
"""Refresh the offline Tecplot FFmpeg catalog from upstream release and security pages."""
import argparse
from datetime import datetime
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.request import urlopen


SECURITY = "https://ffmpeg.org/security.html"
DOWNLOAD = "https://ffmpeg.org/download.html"
ARCHIVE = "https://ffmpeg.org/releases/"
SOURCES = {"security.html": SECURITY, "download.html": DOWNLOAD, "archive.html": ARCHIVE}
VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?"
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
EXCLUDED = re.compile(r"never affected a release|duplicate CVE|\brejected\b|\bwithdrawn\b", re.I)
LIMIT = 8 * 1024 * 1024


class ReleasePage(HTMLParser):
    """Collect release headings, their preformatted CVE records, and archive links."""

    def __init__(self, document):
        super().__init__()
        self.blocks = []
        self.links = []
        self.tag = None
        self.parts = []
        self.complete = False
        self.feed(document)
        self.close()
        if not self.complete:
            raise ValueError("Incomplete upstream HTML document")

    def handle_starttag(self, tag, attrs):
        if tag in ("h2", "h3", "pre"):
            self.tag = tag
            self.parts = []
        if tag == "a":
            self.links.append(dict(attrs).get("href") or "")

    def handle_data(self, data):
        if self.tag:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == self.tag:
            self.blocks.append((tag, "".join(self.parts).strip()))
            self.tag = None
        if tag == "html":
            self.complete = True


def key(version):
    return tuple(int(n) for n in version.split("."))


def branch(version):
    return ".".join(version.split(".")[:2])


def release_catalog(security, download, archive, reviewed):
    """Store same-branch fix releases. Upstream lists fixes, not affected ranges."""
    published = set()
    tarball = re.compile(r"ffmpeg-(" + VERSION + r")\.tar\.(?:xz|bz2|gz)")
    for link in ReleasePage(archive).links:
        match = tarball.fullmatch(link)
        if match and key(match.group(1)) >= (4, 3):
            published.add(match.group(1))

    active = {}
    for tag, title in ReleasePage(download).blocks:
        match = re.fullmatch(r'FFmpeg (' + VERSION + r')(?:\s+".*")?', title)
        if tag == "h3" and match:
            version = match.group(1)
            if key(version) >= (4, 3):
                active[branch(version)] = version
    if not active or not all(version in published for version in active.values()):
        raise ValueError("Official release headings and published tarballs do not agree")

    fixes = {}
    family = version = None
    for tag, value in ReleasePage(security).blocks:
        if tag == "h2":
            match = re.fullmatch(r"FFmpeg (\d+\.\d+)", value)
            family = match.group(1) if match and key(match.group(1)) >= (4, 3) else None
            version = None
        elif family and tag == "h3":
            if not re.fullmatch(VERSION, value) or branch(value) != family or value not in published:
                raise ValueError("Unrecognized security fix release in {}: {}".format(family, value))
            version = value
        elif version and tag == "pre":
            ids = {cve for line in value.splitlines() if not EXCLUDED.search(line)
                   for cve in CVE.findall(line)}
            if ids:
                fixes.setdefault(family, {}).setdefault(version, set()).update(ids)
    if not fixes or not (active.keys() & fixes.keys()):
        raise ValueError("No recognized security fix records for active releases")

    branches = {}
    for family in sorted(set(active) | set(fixes), key=key, reverse=True):
        latest = max((v for v in published if branch(v) == family), key=key)
        if family in active and latest != active[family]:
            raise ValueError("Download page and archive disagree on latest " + family)
        releases = fixes.get(family, {})
        branches[family] = {"latest": latest, "listed_on_downloads": family in active, "security_fixes": {
            v: sorted(releases[v]) for v in sorted(releases, key=key, reverse=True)}}
    return {"reviewed": reviewed, "source": SECURITY, "releases_source": DOWNLOAD,
            "archive_source": ARCHIVE, "branches": branches}


def read_page(filename, html_dir):
    source = (html_dir / filename).open("rb") if html_dir else urlopen(SOURCES[filename], timeout=30)
    with source:
        data = source.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Page exceeded size limit: " + filename)
    return data.decode("utf-8")


def refresh(catalog_path, html_dir, reviewed):
    pages = [read_page(name, html_dir) for name in ("security.html", "download.html", "archive.html")]
    releases = release_catalog(*pages, reviewed=reviewed)
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    tecplot = catalog["applications"]["tecplot"]
    previous = tecplot.get("ffmpeg_releases", {})
    if previous.get("reviewed", "") > reviewed:
        raise ValueError("The existing FFmpeg review is newer than the supplied sources")
    for family, data in previous.get("branches", {}).items():
        if family not in releases["branches"] or key(data["latest"]) > key(releases["branches"][family]["latest"]):
            raise ValueError("Previously published branch or release missing: " + family)
        if data.get("security_fixes") and not releases["branches"][family]["security_fixes"]:
            raise ValueError("Previously indexed security fixes missing for " + family)
    tecplot["ffmpeg_releases"] = releases
    mode = stat.S_IMODE(catalog_path.stat().st_mode)
    with tempfile.TemporaryDirectory(dir=str(catalog_path.parent)) as work:
        tmp = Path(work) / "catalog.json"
        tmp.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.chmod(mode)
        os.replace(str(tmp), str(catalog_path))
    return len(releases["branches"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).resolve().parents[1] / "catalog.json")
    parser.add_argument("--html-dir", type=Path, help="offline directory containing security.html, download.html and archive.html")
    parser.add_argument("--reviewed", help="UTC date of source review (YYYY-MM-DD), required for offline pages")
    args = parser.parse_args()
    if args.html_dir and not args.reviewed:
        parser.error("--html-dir requires --reviewed")
    date = args.reviewed or datetime.utcnow().strftime("%Y-%m-%d")
    try:
        if datetime.strptime(date, "%Y-%m-%d").strftime("%Y-%m-%d") != date:
            raise ValueError("Use YYYY-MM-DD for the review date")
        count = refresh(args.catalog.resolve(), args.html_dir, date)
    except (OSError, KeyError, ValueError) as exc:
        parser.exit(1, "FFmpeg catalog refresh failed: {}\n".format(exc))
    print("Updated {} FFmpeg release branches in {}".format(count, args.catalog))


if __name__ == "__main__":
    main()
