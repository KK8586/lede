#!/usr/bin/env python3
"""Apply the UI package and eliminate LuCI defaults before Kconfig runs."""
import argparse
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {"default-settings"}


def prepare(tree):
    tree = Path(tree)
    # Only remove package names, leaving the platform's other defaults intact.
    for relative in ("include/target.mk", "target/linux/x86/Makefile"):
        path = tree / relative
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"(?<![\w/-])luci(?:-[\w+.-]+)?(?=[\s\\]|$)", "", text)
        for name in EXCLUDED:
            text = re.sub(r"(?<![\w/-])" + re.escape(name) + r"(?=[\s\\]|$)", "", text)
        path.write_text(text, encoding="utf-8", newline="\n")
    feeds = tree / "feeds.conf.default"
    feeds.write_text("\n".join(line for line in feeds.read_text().splitlines()
                               if not re.match(r"\s*src-\S+\s+luci\s", line)) + "\n", encoding="utf-8")
    autocore = tree / "package/lean/autocore/Makefile"
    if autocore.exists():
        autocore.write_text("\n".join(line for line in autocore.read_text().splitlines()
                                     if not any(word in line for word in (
                                         "index.htm $(1)", "60-autocore-reload-rpcd",
                                         "luci-mod-status-autocore.json $(1)"))) + "\n", encoding="utf-8")
    destination = tree / "package/freshtomato-ui"
    if destination.exists():
        raise RuntimeError("Destination package already exists; use a fresh LEDE checkout")
    shutil.copytree(ROOT / "package/freshtomato-ui", destination,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (tree / ".config").write_text((ROOT / "config/x86_64.config").read_text(), encoding="utf-8")
    print("Prepared LEDE defaults, feeds, autocore and FreshTomato UI package")


def check_config(tree):
    selected = re.findall(r"^CONFIG_PACKAGE_([^=]+)=[ym]$", (Path(tree) / ".config").read_text(), re.M)
    forbidden = [name for name in selected if name.startswith(("luci", "libluci")) or "-luci" in name or name in EXCLUDED]
    if forbidden:
        raise RuntimeError("LuCI selected by a dependency: " + ", ".join(forbidden))
    if "freshtomato-ui" not in selected:
        raise RuntimeError("FreshTomato UI package missing from resolved config")
    print("Resolved config contains FreshTomato UI and no LuCI packages")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tree", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    (check_config if args.check else prepare)(args.tree)
