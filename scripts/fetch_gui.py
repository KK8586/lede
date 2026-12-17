#!/usr/bin/env python3
"""Fetch genuine FreshTomato GUI sources at one immutable Git revision."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import urllib.request
import time

REPO = "FreshTomato-Project/freshtomato-arm"
BRANCH = "arm-master"
SOURCE = "release/src-rt-6.x.4708/router/www"
ROOT = Path(__file__).resolve().parents[1]


def download(url):
    headers = {"User-Agent": "lede-freshtomato-port", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=45) as response:
                return response.read()
        except OSError:
            if attempt == 3:
                raise
            time.sleep(attempt + 1)


def api(path):
    return json.loads(download("https://api.github.com/" + path))


def fetch(ref=BRANCH, destination=None):
    package = ROOT / "package/freshtomato-ui"
    destination = Path(destination) if destination else ROOT / ".upstream/www-raw"
    if not re.fullmatch(r"[A-Za-z0-9_.\-/]{1,160}", ref):
        raise ValueError("Invalid upstream reference")
    revision = api(f"repos/{REPO}/commits/{ref}")["sha"]
    files = api(f"repos/{REPO}/contents/{SOURCE}?ref={revision}")
    destination.mkdir(parents=True, exist_ok=True)

    def obtain(entry):
        if entry["type"] != "file":
            return None
        name = entry["name"]
        if PurePosixPath(name).name != name or name.startswith("."):
            raise ValueError("Unsafe upstream filename")
        # PHP applications and build utilities are not part of the router GUI runtime.
        if Path(name).suffix not in {".asp", ".jsx", ".js", ".css", ".png", ".gif", ".svg", ".ico", ".html", ".txt"}:
            return None
        cached = destination / name
        data = cached.read_bytes() if cached.exists() else b""
        digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if digest != entry["sha"]:
            data = download(f"https://raw.githubusercontent.com/{REPO}/{revision}/{SOURCE}/{name}")
        digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if digest != entry["sha"]:
            raise ValueError("Upstream blob checksum mismatch: " + name)
        (destination / name).write_bytes(data)
        return {"path": name, "git_blob": digest, "sha256": hashlib.sha256(data).hexdigest()}

    with ThreadPoolExecutor(max_workers=8) as pool:
        manifest = sorted(filter(None, pool.map(obtain, files)), key=lambda item: item["path"])
    license_text = download(f"https://raw.githubusercontent.com/{REPO}/{revision}/LICENSE.md")
    defaults = download(f"https://raw.githubusercontent.com/{REPO}/{revision}/release/src-rt-6.x.4708/router/shared/defaults.c")
    package.mkdir(parents=True, exist_ok=True)
    (package / "upstream-license.md").write_bytes(license_text)
    (destination / "defaults.c").write_bytes(defaults)
    record = {"repository": REPO, "revision": revision, "source": SOURCE, "files": manifest}
    (package / "upstream.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"Fetched {len(manifest)} verified GUI files at {revision}")
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref", default=BRANCH)
    parser.add_argument("--destination")
    args = parser.parse_args()
    fetch(args.ref, args.destination)
