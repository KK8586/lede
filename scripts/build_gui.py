#!/usr/bin/env python3
"""Resolve upstream's feature sections and preserve original UI resources/notices."""
import argparse
import ast
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
OFF = {"REMOVE", "BCMARM-NO", "RTNPLUS", "RTAC", "RTAC5300", "BCMWL6", "BCMWL6A",
       "MIPSR1", "PARAGON", "TUXERA", "TUXERAHFS", "MICROSD", "EMF", "GMAC3", "CTF",
       "BCM7", "BCM714", "TCONFIG_BCMARM"}


def preprocess(text):
    # Match complete marker lines, not words in strings or expressions.
    stack = []
    output = []
    marker = re.compile(r"^\s*(?:/\*|<!--|//)?\s*([A-Z][A-Z0-9_-]*)-(BEGIN|END)\s*(?:\*/|-->)?\s*$")
    for line in text.splitlines(keepends=True):
        found = marker.match(line.strip())
        if found:
            feature, action = found.groups()
            if action == "BEGIN":
                enabled = feature not in OFF
                if feature.endswith("-NO") and feature != "BCMARM-NO":
                    enabled = feature[:-3] in OFF
                stack.append((feature, enabled))
            else:
                if not stack or stack[-1][0] != feature:
                    raise ValueError("Unbalanced upstream feature section: " + feature)
                stack.pop()
            continue
        if all(enabled for _, enabled in stack):
            output.append(line)
    if stack:
        raise ValueError("Unclosed upstream feature section: " + str(stack))
    return "".join(output)


def build(source=None):
    package = ROOT / "package/freshtomato-ui"
    source = Path(source) if source else ROOT / ".upstream/www-raw"
    destination = package / "upstream-www"
    destination.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((package / "upstream.json").read_text())
    for record in manifest["files"]:
        name = record["path"]
        if Path(name).suffix in {".asp", ".jsx", ".js", ".css", ".svg", ".html", ".txt"}:
            text = preprocess((source / name).read_text(encoding="utf-8"))
            text = text.replace("@GIT_HASH@", manifest["revision"][:7])
            if name == "status-overview.asp":
                text = text.replace("+'-core)'", "+' MHz'").replace("suffix: ' <small>(dual-core)<\\/small>'", "suffix: ''")
                text = text.replace("Bootloader (CFE)", "Bootloader").replace("Flash Size", "Root Filesystem Size")
            if name == "tools-shell.asp":
                text = text.replace("var working_dir = '/www';", "var working_dir = '/';")
                text = text.replace("runCommand('mymotd');", "runCommand('cat /etc/banner');")
            (destination / name).write_text(text, encoding="utf-8", newline="\n")
        else:
            shutil.copyfile(source / name, destination / name)
    defaults = {}
    for key, value in re.findall(r'\{\s*("(?:[^"\\]|\\.)*")\s*,\s*("(?:[^"\\]|\\.)*")', (source / "defaults.c").read_text(encoding="utf-8")):
        defaults[ast.literal_eval(key)] = ast.literal_eval(value)
    # Enumerate upstream fields so read-only pages still receive string values.
    for path in destination.glob("*"):
        if path.suffix in {".asp", ".jsx", ".js"}:
            for group in re.findall(r'<%\s*nvram\("([^"]*)"\)', path.read_text(encoding="utf-8")):
                for key in group.split(","):
                    defaults.setdefault(key.strip(), "")
    (destination / "defaults.json").write_text(json.dumps(defaults, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    # Upstream selects one implementation under the menu's public filename.
    shutil.copyfile(destination / 'advanced-adblock-v2.asp', destination / 'advanced-adblock.asp')
    print(f"Prepared {len(manifest['files'])} UI files and {len(defaults)} default values")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source")
    args = parser.parse_args()
    build(args.source)
