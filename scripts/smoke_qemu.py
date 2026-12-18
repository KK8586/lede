#!/usr/bin/env python3
"""Boot a disposable snapshot; require real target HTTPS, auth and GUI rendering."""
import argparse
import gzip
import http.cookiejar
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def smoke(images, log):
    image = next(iter(sorted(Path(images).glob("*ext4-combined.img.gz"))), None)
    if image is None:
        raise RuntimeError("BIOS ext4 combined image not found")
    log = Path(log)
    log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ft-qemu-") as temp, log.open("wb") as output:
        disk = Path(temp) / "router.img"
        with gzip.open(image, "rb") as source, disk.open("wb") as destination:
            shutil.copyfileobj(source, destination)
        command = ["qemu-system-x86_64", "-machine", "q35", "-m", "1024", "-smp", "2", "-nographic", "-no-reboot", "-snapshot",
                   "-drive", f"file={disk},format=raw,if=virtio",
                   "-netdev", "user,id=lan,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:8443-192.168.1.1:443",
                   "-device", "virtio-net-pci,netdev=lan", "-netdev", "user,id=wan", "-device", "virtio-net-pci,netdev=wan"]
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        try:
            context = ssl._create_unverified_context()  # Locally generated router certificate.
            cookies = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies), urllib.request.HTTPSHandler(context=context))
            base = "https://127.0.0.1:8443"
            login = None
            # This loop waits for a newly booting guest, not a CI job status.
            for attempt in range(120):
                if process.poll() is not None:
                    raise RuntimeError("QEMU exited before HTTPS was available")
                try:
                    with opener.open(base + "/login", timeout=2) as response:
                        login = response.read().decode()
                    break
                except (OSError, urllib.error.URLError):
                    time.sleep(2)
            if not login:
                raise RuntimeError("Target HTTPS never became available; see QEMU log")
            token = re.search(r'name="_http_id" value="([^"]+)"', login)[1]
            password = "Qemu-Only-" + str(time.time_ns())
            with opener.open(base + "/login", urllib.parse.urlencode({"_http_id": token, "password": password, "confirm": password}).encode(), timeout=20) as response:
                overview = response.read().decode()
            if "status-data.jsx" not in overview:
                raise RuntimeError("Initial password setup/login or overview rendering failed")
            with opener.open(base + "/basic-ident.asp", timeout=10) as response:
                page = response.read().decode()
            token = re.search(r"'http_id':'([^']+)'", page)[1]
            data = urllib.parse.urlencode({"_http_id": token, "router_name": "ft-qemu", "_ajax": "1"}).encode()
            with opener.open(base + "/tomato.cgi", data, timeout=10) as response:
                if "@msg:" not in response.read().decode():
                    raise RuntimeError("Target configuration save failed")
            with opener.open(base + "/basic-ident.asp", timeout=10) as response:
                if "'router_name':'ft-qemu'" not in response.read().decode():
                    raise RuntimeError("Saved hostname did not round-trip through real UCI")
            for page in ("status-data.jsx", "wireless.jsx", "basic-network.asp", "basic-static.asp", "forward-basic.asp", "port-status.asp",
                         "basic-ddns.asp", "forward-dmz.asp", "forward-upnp.asp", "advanced-routing.asp",
                         "advanced-mac.asp", "advanced-firewall.asp", "bwlimit.asp", "restrict.asp",
                         "restrict-edit.asp", "nas-samba.asp", "basic-ipv6.asp", "admin-scripts.asp",
                         "admin-log.asp", "admin-sched.asp", "zh-cn.js", "upnp.cgi"):
                with opener.open(base + "/" + page, timeout=15) as response:
                    if response.status != 200 or b"<%" in response.read():
                        raise RuntimeError("Unrendered/failed target page: " + page)
            print("PASS: QEMU HTTPS, root password setup, authenticated GUI and real UCI save")
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("images")
    parser.add_argument("--log", default="build/qemu.log")
    args = parser.parse_args()
    smoke(args.images, args.log)
