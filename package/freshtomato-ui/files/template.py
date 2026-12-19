"""Small allowlisted interpreter for FreshTomato's ASP data directives."""
import ast
import datetime
import html
import math
import os
from pathlib import Path
import re
import time

from uci_backend import read_text


def js(value):
    """Use Tomato decodeData's literal grammar, including single-quoted strings."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(int(value)) if math.isfinite(value) else "0"
    if isinstance(value, dict):
        return "{" + ",".join(js(str(k)) + ":" + js(v) for k, v in value.items()) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(js(v) for v in value) + "]"
    result = ""
    for char in str(value):
        number = ord(char)
        if char in "'\\<>&\"" or number < 32 or number in {127, 0x2028, 0x2029}:
            result += ("\\x%02x" if number <= 255 else "\\u%04x") % number
        else:
            result += char
    return "'" + result + "'"


def assignment(name, value):
    return "\n" + name + "=" + js(value) + ";\n"


def duration(seconds):
    seconds = max(int(seconds), 0)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    return (str(days) + " days, " if days else "") + f"{hours:02d}:{minutes:02d}:{seconds:02d}"


class Renderer:
    SAFE_PAGES = {"status-overview.asp", "status-devices.asp", "status-log.asp", "bwm-realtime.asp", "basic-ident.asp", "basic-network.asp", "basic-time.asp", "basic-static.asp", "basic-ddns.asp", "basic-ipv6.asp", "advanced-routing.asp", "advanced-mac.asp", "advanced-firewall.asp", "advanced-ctnf.asp", "advanced-adblock.asp", "admin-access.asp", "qos-settings.asp", "bwlimit.asp", "restrict.asp", "restrict-edit.asp", "nas-samba.asp", "nas-media.asp", "admin-nfs.asp", "admin-scripts.asp", "admin-log.asp", "forward-basic.asp", "forward-dmz.asp", "forward-upnp.asp", "tools-shell.asp", "tools-ping.asp", "tools-trace.asp", "tools-wol.asp", "about.asp", "admin-sched.asp"}
    def __init__(self, backend, www):
        self.backend = backend
        self.www = Path(www)

    def constants(self):
        return "\nMAX_BRIDGE_ID=3; MAX_VLAN_ID=15; MAXWAN_NUM=4; MAX_PORT_ID=0; OVPN_CLIENT_COUNT=2; OVPN_SERVER_COUNT=2; WG_INTERFACE_COUNT=3;\n" + assignment("xifs", [["wan", "wan2", "wan3", "wan4", "lan", "lan1", "lan2", "lan3"], ["WAN0", "WAN1", "WAN2", "WAN3", "LAN0", "LAN1", "LAN2", "LAN3"]])

    def sysinfo(self):
        memory = {key: int(value) * 1024 for key, value in re.findall(r"^(\w+):\s+(\d+)", read_text("/proc/meminfo"), re.M)}
        cpu = read_text("/proc/cpuinfo")
        model = re.search(r"model name\s*:\s*(.*)", cpu)
        clock = re.search(r"cpu MHz\s*:\s*(.*)", cpu)
        uptime = float(read_text("/proc/uptime", "0").split()[0])
        loads = list(os.getloadavg()) if hasattr(os, "getloadavg") else [0, 0, 0]
        total = memory.get("MemTotal", 0)
        available = memory.get("MemAvailable", memory.get("MemFree", 0))
        return {"uptime": int(uptime), "uptime_s": duration(uptime), "loads": [int(x * 65536) for x in loads],
                "totalram": total, "freeram": memory.get("MemFree", 0), "totalfreeram": available,
                "bufferram": memory.get("Buffers", 0), "cached": memory.get("Cached", 0),
                "totalswap": memory.get("SwapTotal", 0), "freeswap": memory.get("SwapFree", 0),
                "procs": len(list(Path("/proc").glob("[0-9]*"))) if Path("/proc").exists() else 0,
                "flashsize": int(os.statvfs('/').f_blocks * os.statvfs('/').f_frsize / 1048576) if hasattr(os, 'statvfs') else 0,
                "systemtype": model[1] if model else "x86_64 / preview",
                "cpuclk": clock[1].split(".")[0] if clock else "unavailable",
                "cputemp": "unavailable", "cfeversion": "BIOS / UEFI",
                "jiffies": read_text("/proc/stat").splitlines()[0][4:] if read_text("/proc/stat") else "",
                "wlsense": ""}

    def netdev(self):
        data = {}
        for line in read_text("/proc/net/dev").splitlines():
            if ":" not in line:
                continue
            name, values = line.split(":", 1)
            values = values.split()
            if len(values) >= 9 and name.strip() != "lo":
                data[name.strip()] = {"rx": int(values[0]), "tx": int(values[8])}
        return data

    def neighbors(self):
        arp, leases = [], []
        for line in read_text("/proc/net/arp").splitlines()[1:]:
            parts = line.split()
            if len(parts) == 6:
                arp.append([parts[0], parts[3].upper(), parts[5]])
        for line in read_text("/tmp/dhcp.leases").splitlines():
            parts = line.split()
            if len(parts) >= 4:
                expiry, mac, address, name = parts[:4]
                if ":" not in address:
                    leases.append(["" if name == "*" else name, address, mac.upper(), duration(int(expiry) - time.time()) if expiry != "0" else "non-expiring"])
        return arp, leases

    def devlist(self, nv):
        arp, leases = self.neighbors()
        return self.constants() + assignment("nvram", nv) + assignment("arplist", arp) + assignment("dhcpd_lease", leases) + assignment("wldev", []) + assignment("wlnoise", []) + assignment("gc_time", 60)

    def directive(self, name, args, nv, params):
        backend = self.backend
        if name == "nvram":
            return self.constants() + assignment("nvram", nv)
        if name == "nvramseq":
            variable, pattern, first, last = args
            if not re.fullmatch(r"[A-Za-z_]\w*", variable):
                raise ValueError("Invalid upstream variable name")
            return assignment(variable, [nv.get(pattern % i, "") for i in range(int(first), min(int(last), int(first) + 100) + 1)])
        if name == "jsdefaults":
            return self.constants()
        if name in {"nv", "ident"}:
            return html.escape(nv.get(str(args[0]), "") if args else nv["router_name"], quote=True)
        if name == "version":
            return "OpenWrt port 0.1 (development)"
        if name == "build_time":
            return "GitHub Actions"
        if name == "css":
            return '<link rel="stylesheet" href="default.css">'
        if name == "time":
            return html.escape(datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"))
        if name == "anonupdate":
            return assignment("anonupdate", {"update": "no", "version": "", "url": ""})
        if name == "nvstat":
            # Tomato labels this as NVRAM; on this port it is not a physical NVRAM area.
            return assignment("nvstat", {"size": 0, "free": 0})
        if name == "sysinfo":
            return assignment("sysinfo", self.sysinfo())
        if name == "etherstates":
            return assignment("etherstates", {"port0": "disabled"}) + assignment("etherwans", [])
        if name in {"wlifaces", "wlbands", "wlstats", "wlnoise"}:
            return assignment({"wlifaces": "wl_ifaces", "wlbands": "wl_bands"}.get(name, name), [])
        if name in {"wlchannels", "wlcountries", "wlcountry", "wlscan"}:
            return ""
        if name == "devlist":
            return self.devlist(nv)
        if name == "arplist":
            return assignment("arplist", self.neighbors()[0])
        if name == "netdev":
            return assignment("netdev", self.netdev())
        if name in {"dns", "wanup", "wanstatus", "dhcpc_time", "link_uptime"}:
            status = backend.interface_status("wan")
            up = bool(status.get("up"))
            value = {"dns": [status.get("dns-server", [])] + [[], [], []],
                     "wanup": [int(up), 0, 0, 0], "wanstatus": ["Connected" if up else "Disconnected"] + ["Disabled"] * 3,
                     "dhcpc_time": ["Unavailable"] * 4,
                     "link_uptime": [duration(status.get("uptime", 0)) if up else "-"] + ["-"] * 3}[name]
            return ",".join(js(v) for v in value)
        if name == "lanip":
            return nv["lan_ipaddr"].rsplit(".", 1)[0] + "." if args and str(args[0]) == "1" else nv["lan_ipaddr"]
        if name == "psup":
            running = set()
            for path in Path('/proc').glob('[0-9]*/comm'):
                running.add(read_text(path).strip())
            return ''.join(assignment('isup.' + key, int(process in running)) for key, process in {
                'dnsmasq': 'dnsmasq', 'ntpd': 'ntpd', 'sshd': 'dropbear', 'upnp': 'miniupnpd'}.items())
        if name == "ddnsx":
            return assignment("nvram", nv) + assignment("ddnsx_msg", [""] * 2) + assignment("ddnsx_last", [""] * 2)
        if name == "statfs":
            return assignment(str(args[1]) if len(args) > 1 else "statfs", {"mounted": 0, "size": 0, "free": 0})
        if name in {"notice", "ntp", "resmsg", "upnpinfo", "vpnstatus", "wgstatus", "nginx_version"}:
            return ""
        # Unported screens are labelled read-only. Empty collections initialize
        # their original controls; they are not representations of OpenWrt state.
        if name in {"layer7", "iptraffic", "usbdevices", "pptpd_userol"}:
            return assignment({"usbdevices": "usbdev", "pptpd_userol": "pptpd_userol"}.get(name, name), [])
        if name in {"stubby_presets", "dnscrypt_presets", "compmac", "resreset"}:
            return ""
        if name == "wlclient":
            return "0"
        if name == "mmcid":
            return assignment("mmcid", {"type": "", "size": 0})
        if name == "rrule":
            return assignment("rrule", "") + assignment("rruleN", -1)
        if name == "qrate":
            return assignment("qrates_in", [[0] * 11 for _ in range(5)]) + assignment("qrates_out", [[0] * 11 for _ in range(5)]) + assignment("nfmarks", [0] * 11)
        if name == "bandwidth":
            kind = str(args[0]) if args else "speed"
            return assignment({"speed": "speed_history", "daily": "daily_history", "monthly": "monthly_history"}.get(kind, "speed_history"), {} if kind == "speed" else [])
        if name == "cgi_get":
            return "".join(html.escape(params.get(str(arg), ""), quote=True) for arg in args)
        if name == "activeroutes":
            routes = []
            for line in read_text("/proc/net/route").splitlines()[1:]:
                p = line.split()
                if len(p) >= 8:
                    import socket
                    import struct
                    address = lambda s: socket.inet_ntoa(struct.pack("<I", int(s, 16)))
                    routes.append([p[0], address(p[1]) if int(p[1], 16) else "default", address(p[2]), address(p[7]), int(p[6])])
            return assignment("activeroutes", routes)
        raise ValueError("尚未实现的 FreshTomato 模板接口：" + name)

    def render(self, path, csrf="", params=None, data_only=False):
        source = (self.www / path).read_text(encoding="utf-8")
        if data_only:
            # Upstream's strict Ajax decoder accepts data literals, not C comments.
            # Remove comments from the template before inserting any user strings.
            source = re.sub(r'/\*[\s\S]*?\*/', '', source)
        nv = self.backend.nvram()
        nv["http_id"] = csrf
        params = params or {}

        def replace(match):
            expression = match[1].strip().rstrip(";")
            function = re.fullmatch(r"([A-Za-z_]\w*)\s*\((.*)\)", expression, re.S)
            if not function:
                raise ValueError("Unsupported ASP expression: " + expression)
            name, arguments = function.groups()
            # Parse literals and upstream's occasional bare key, never execute templates.
            args = []
            if arguments.strip():
                for argument in re.findall(r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,]+''', arguments):
                    argument = argument.strip()
                    if argument.startswith(("'", '"')):
                        args.append(ast.literal_eval(argument))
                    elif re.fullmatch(r"-?\d+", argument):
                        args.append(int(argument))
                    elif re.fullmatch(r"[A-Za-z_]\w*", argument):
                        args.append(argument)
                    else:
                        raise ValueError("Unsupported ASP argument")
            return self.directive(name, args, nv, params)

        rendered = re.sub(r"<%([\s\S]*?)%>", replace, source)
        if path.endswith(".asp"):
            supported = path in self.SAFE_PAGES
            rendered = re.sub(r'(<html\b[^>]*\blang=")[^"]*(")', r'\1zh-CN\2', rendered, count=1)
            rendered = rendered.replace("</head>", '<meta name="ft-port-mode" content="' + ("partial" if supported else "readonly") + '"><script src="/zh-cn.js"></script></head>', 1)
            notice = "开发移植版 · " + ("此页面的部分功能已接通，详见移植状态。" if supported else "此页面后端尚未移植；仅供查看，不能应用配置。")
            banner = '<div style="padding:12px;background:#fff2c6;color:#402d00;border:1px solid #dec36b">' + notice + ' <a href="/port-status.asp">移植状态</a> · <a href="/account.asp">管理密码</a> · <a href="/logout">退出</a></div>'
            rendered = re.sub(r'(<td\b[^>]*\bid="content"[^>]*>)', lambda m: m[0] + banner, rendered, count=1)
        return rendered
