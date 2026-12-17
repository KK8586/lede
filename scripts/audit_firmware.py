#!/usr/bin/env python3
"""Fail a build with LuCI packages/files or a missing management service."""
import argparse
from pathlib import Path
import re


def audit(tree):
    tree = Path(tree)
    manifests = list((tree / "bin/targets/x86/64").glob("*.manifest"))
    if not manifests:
        raise RuntimeError("Firmware package manifest missing")
    for path in manifests:
        names = [line.split()[0] for line in path.read_text().splitlines() if line.strip()]
        forbidden = [name for name in names if name.startswith(("luci", "libluci")) or "-luci" in name or name == "default-settings"]
        if forbidden:
            raise RuntimeError("LuCI packages in image: " + ", ".join(forbidden))
        if "freshtomato-ui" not in names:
            raise RuntimeError("FreshTomato UI missing from image")
    roots = [path for path in (tree / "build_dir").glob("target-*/root-x86") if path.is_dir()]
    if not roots:
        raise RuntimeError("No actual x86 root filesystem found; audit cannot pass")
    for root in roots:
        forbidden = []
        for path in root.rglob("*"):
            relative = path.relative_to(root).as_posix()
            if re.search(r"(^|/)(?:luci(?:[-./]|$)|libluci|rpcd-mod-luci)", relative):
                forbidden.append(relative)
        if forbidden:
            raise RuntimeError("LuCI files left in rootfs: " + ", ".join(forbidden[:30]))
        for relative in ("usr/lib/freshtomato/server.py", "usr/lib/freshtomato/port.js", "usr/share/freshtomato/www/tomato.js", "etc/init.d/freshtomato"):
            if not (root / relative).is_file():
                raise RuntimeError("Missing runtime file: " + relative)
        print("Audited actual root filesystem:", root)
    print("PASS: package manifests and root filesystem contain no LuCI")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path)
    audit(parser.parse_args().tree)
