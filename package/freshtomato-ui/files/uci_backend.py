"""Validated FreshTomato settings -> native UCI. No LuCI or fake NVRAM store."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import threading


class Unsupported(ValueError):
    pass


def run(argv, *, timeout=15, input=None):
    return subprocess.run(argv, input=input, text=True, encoding="utf-8", errors="replace",
                          capture_output=True, timeout=timeout, check=True).stdout


def read_text(path, default=""):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return default


def scalar(value):
    return " ".join(value) if isinstance(value, list) else str(value)


def parse_export(text):
    packages = {}
    package = None
    section = None
    counts = {}
    for line in text.splitlines():
        parts = shlex.split(line, comments=True)
        if not parts:
            continue
        if parts[0] == "package":
            package = packages.setdefault(parts[1], {})
            counts = {}
        elif parts[0] == "config" and package is not None:
            kind = parts[1]
            index = counts.get(kind, 0)
            counts[kind] = index + 1
            name = parts[2] if len(parts) > 2 else f"@{kind}[{index}]"
            section = package.setdefault(name, {".type": kind})
        elif parts[0] in {"option", "list"} and section is not None and len(parts) == 3:
            if parts[0] == "list":
                section.setdefault(parts[1], []).append(parts[2])
            else:
                section[parts[1]] = parts[2]
    return packages


def q(value):
    value = str(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("配置值含有不允许的控制字符")
    return "'" + value.replace("'", "'\\''") + "'"


def integer(value, minimum=0, maximum=65535):
    if not re.fullmatch(r"-?\d{1,10}", str(value)) or not minimum <= int(value) <= maximum:
        raise ValueError(f"数值必须在 {minimum} 到 {maximum} 之间")
    return str(int(value))


def ipv4(value):
    return str(ipaddress.IPv4Address(value))


def hostname(value):
    if len(value) > 253 or (value and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", value)):
        raise ValueError("主机名或域名格式不正确")
    return value


def portlist(value):
    result = []
    for part in value.replace(":", "-").split(","):
        bounds = part.split("-")
        if len(bounds) not in {1, 2}:
            raise ValueError("端口范围格式不正确")
        numbers = [integer(n, 1, 65535) for n in bounds]
        if int(numbers[-1]) < int(numbers[0]):
            raise ValueError("端口范围顺序不正确")
        result.append("-".join(numbers))
    return result


class Uci:
    def __init__(self, config_dir="/etc/config"):
        self.config_dir = Path(config_dir)

    def load(self):
        return parse_export(run(["uci", "-q", "-c", str(self.config_dir), "export"]))

    def apply(self, commands, packages):
        # All parsing and validation happen on private copies. Never share uci deltas
        # with SSH/other services, and don't let a partial validation change live files.
        with tempfile.TemporaryDirectory(prefix="ft-uci-") as temp:
            stage = Path(temp)
            (stage / ".delta").mkdir()
            original = {}
            for package in packages:
                source = self.config_dir / package
                original[package] = source.read_bytes() if source.exists() else None
                if source.exists():
                    shutil.copy2(source, stage / package)
                else:
                    (stage / package).touch(mode=0o600)
            script = "\n".join(commands + ["commit " + p for p in sorted(packages)]) + "\n"
            run(["uci", "-q", "-c", str(stage), "-t", str(stage / ".delta"), "batch"], input=script)
            # Refuse to overwrite another administrator's concurrent edit.
            for package, before in original.items():
                path = self.config_dir / package
                if (path.read_bytes() if path.exists() else None) != before:
                    raise ValueError("配置已被其他进程更改，请刷新页面后重试")
            written = []
            try:
                for package in sorted(packages):
                    dest = self.config_dir / package
                    fd, name = tempfile.mkstemp(prefix=".ft-", dir=self.config_dir)
                    try:
                        with os.fdopen(fd, "wb") as output:
                            output.write((stage / package).read_bytes())
                            output.flush()
                            os.fsync(output.fileno())
                        os.chmod(name, 0o600)
                        os.replace(name, dest)
                    finally:
                        if os.path.exists(name):
                            os.unlink(name)
                    written.append(package)
            except Exception:
                for package in written:
                    path = self.config_dir / package
                    if original[package] is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_bytes(original[package])
                raise


DEMO = """package network
config interface 'lan'
 option proto 'static'
 option device 'br-lan'
 option ipaddr '192.168.1.1'
 option netmask '255.255.255.0'
config device 'br_lan'
 option type 'bridge'
 option name 'br-lan'
 list ports 'eth0'
config interface 'wan'
 option device 'eth1'
 option proto 'dhcp'
package dhcp
config dnsmasq
 option domain 'lan'
 option local '/lan/'
config dhcp 'lan'
 option interface 'lan'
 option start '100'
 option limit '150'
 option leasetime '12h'
package system
config system
 option hostname 'OpenWrt'
 option timezone 'CST-8'
 option zonename 'Asia/Shanghai'
config timeserver 'ntp'
 option enabled '1'
 list server 'ntp1.aliyun.com'
package firewall
config defaults
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
"""


class Backend:
    def __init__(self, defaults=None, uci=None, demo=False):
        self.defaults = defaults or {}
        self.uci = uci or Uci()
        self.demo = demo
        self.lock = threading.RLock()
        self.config = parse_export(DEMO) if demo else self.uci.load()
        self.status_cache = {}

    def refresh(self):
        self.status_cache = {}
        if not self.demo:
            self.config = self.uci.load()

    def sections(self, package, kind):
        return [(name, data) for name, data in self.config.get(package, {}).items() if data.get(".type") == kind]

    def first(self, package, kind):
        sections = self.sections(package, kind)
        return sections[0][0] if sections else ""

    def get(self, package, section, option, default=""):
        return scalar(self.config.get(package, {}).get(section, {}).get(option, default))

    def interface_status(self, interface):
        if interface in self.status_cache:
            return self.status_cache[interface]
        if self.demo:
            return {"up": False, "l3_device": "br-lan" if interface == "lan" else "eth1"}
        try:
            status = json.loads(run(["ubus", "call", "network.interface." + interface, "status"], timeout=4))
        except (OSError, ValueError, subprocess.SubprocessError):
            status = {}
        self.status_cache[interface] = status
        return status

    def nvram(self):
        nv = dict(self.defaults)
        for key, value in list(nv.items()):
            for prefix, first, count in (("vpnc_", 1, 2), ("vpns_", 1, 2), ("wg_", 0, 3)):
                if key.startswith(prefix):
                    for index in range(first, first + count):
                        nv.setdefault(prefix[:-1] + str(index) + "_" + key[len(prefix):], value)
        system = self.first("system", "system")
        dnsmasq = self.first("dhcp", "dnsmasq")
        name = self.get("system", system, "hostname", "OpenWrt")
        nv.update({"router_name": name, "wan_hostname": self.get("network", "wan", "hostname", name),
                   "wan_domain": self.get("dhcp", dnsmasq, "domain", "lan"),
                   "t_model_name": "LEDE x86_64", "t_features": "0", "mwan_num": "1",
                   "tomatoanon_enable": "0", "tomatoanon_answer": "1", "os_version": "OpenWrt port 0.1",
                   "web_css": "default", "web_mx": "0", "web_pb": "0", "web_svg": "1",
                   "os_updated": "0", "wl_unit": "0", "wl_ifnames": "", "wl_radio": "0",
                   "cstats_enable": "0", "cstats_include": "", "lan_desc": "0", "lan_invert": "0",
                   "eth_desc": "", "lan_state": "0", "lan_dhcp": "0", "ipv6_service": ""})
        nv.update({"mwan_cktime": "0", "mwan_ckdst": "", "mwan_tune_gc": "0", "dhcp_moveip": "0",
                   "ntpd_enable": self.get("system", "ntp", "enable_server", "0"), "ntpd_server_redir": "0", "log_file": "1"})
        for i in range(4):
            suffix = str(i) if i else ""
            lan = "lan" + suffix
            data = self.config.get("network", {}).get(lan, {})
            address = scalar(data.get("ipaddr", "0.0.0.0")).split("/")[0]
            mask = scalar(data.get("netmask", "255.255.255.0"))
            if "/" in scalar(data.get("ipaddr", "")):
                mask = str(ipaddress.IPv4Interface(scalar(data["ipaddr"])).netmask)
            device = scalar(data.get("device", data.get("ifname", "")))
            network = ipaddress.IPv4Network(f"{address}/{mask}", strict=False)
            start = int(self.get("dhcp", lan, "start", "100"))
            limit = int(self.get("dhcp", lan, "limit", "150"))
            lease = self.get("dhcp", lan, "leasetime", "12h")
            match = re.fullmatch(r"(\d+)([smhd]?)", lease)
            minutes = int(match[1]) * {"s": 1/60, "m": 1, "h": 60, "d": 1440, "": 1/60}[match[2]] if match else 720
            ports = []
            for _, bridge in self.sections("network", "device"):
                if bridge.get("name") == device:
                    ports = bridge.get("ports", [])
            nv.update({lan + "_ipaddr": address, lan + "_netmask": mask,
                       lan + "_ifname": device if data else "", lan + "_ifnames": scalar(ports),
                       lan + "_proto": "dhcp" if data and self.get("dhcp", lan, "ignore", "0") != "1" else "static",
                       lan + "_stp": "0", "dhcpd" + suffix + "_startip": str(network.network_address + start),
                       "dhcpd" + suffix + "_endip": str(network.network_address + start + max(limit - 1, 0)),
                       "dhcp" + suffix + "_lease": str(int(minutes))})
        nv["lan_hwaddr"] = read_text("/sys/class/net/" + nv["lan_ifname"] + "/address").strip()
        nv["lan_gateway"] = self.get("network", "lan", "gateway", "0.0.0.0")
        wan_status = self.interface_status("wan")
        wan_device = wan_status.get("l3_device") or self.get("network", "wan", "device", "")
        ip = wan_status.get("ipv4-address", [{}]) or [{}]
        routes = wan_status.get("route", [])
        gateway = next((r.get("nexthop", "") for r in routes if r.get("target") == "0.0.0.0"), "")
        protocol = self.get("network", "wan", "proto", "none")
        nv.update({"wan_proto": "disabled" if protocol == "none" else protocol,
                   "wan_ipaddr": self.get("network", "wan", "ipaddr", "0.0.0.0") if protocol == "static" else ip[0].get("address", "0.0.0.0"),
                   "wan_netmask": self.get("network", "wan", "netmask", "255.255.255.0") if protocol == "static" else str(ipaddress.IPv4Network("0.0.0.0/" + str(ip[0].get("mask", 24))).netmask),
                   "wan_gateway": self.get("network", "wan", "gateway", "0.0.0.0"),
                   "wan_gateway_get": gateway, "wan_ifname": wan_device, "wan_iface": wan_device,
                   "wan_ifnameX": self.get("network", "wan", "device", ""), "wan_ifnames": wan_device,
                   "wan_hwaddr": read_text("/sys/class/net/" + wan_device + "/address").strip(),
                   "wan_dns": self.get("network", "wan", "dns"), "wan_dns_auto": self.get("network", "wan", "peerdns", "1"),
                   "wan_run_mtu": self.get("network", "wan", "mtu", "1500"),
                   "wan_mtu": self.get("network", "wan", "mtu", "1500"),
                   "wan_mtu_enable": "1" if self.get("network", "wan", "mtu") else "0",
                   "wan_ppp_username": self.get("network", "wan", "username"),
                   "wan_ppp_passwd": self.get("network", "wan", "password"),
                   "wan_ppp_service": self.get("network", "wan", "service"),
                   "wan_sta": "", "wan_weight": "1", "wan_ck_pause": "1", "wan_status_script": "0"})
        for i in range(2, 5):
            for key, value in list(nv.items()):
                if key.startswith("wan_"):
                    nv["wan" + str(i) + key[3:]] = "disabled" if key == "wan_proto" else ""
        nv.update({"ntp_server": self.get("system", "ntp", "server"),
                   "ntp_updates": "-1" if self.get("system", "ntp", "enabled", "1") == "0" else "1",
                   "tm_dst": "0", "ntp_tdod": "0", "ntp_tz": self.get("system", system, "timezone", "UTC0"),
                   "tm_tz": self.get("system", system, "timezone", "UTC0"),
                   "tm_sel": self.get("system", system, "timezone", "UTC0"),
                   "dhcpd_slt": self.get("freshtomato", "main", "static_lease_minutes", "0")})
        hosts = []
        for _, host in self.sections("dhcp", "host"):
            hosts.append("<".join([scalar(host.get("mac", "")), scalar(host.get("ip", "")),
                                   scalar(host.get("name", "")), "0", scalar(host.get("hostid", ""))]))
        nv["dhcpd_static"] = ">".join(hosts) + (">" if hosts else "")
        forwards = []
        for _, rule in self.sections("firewall", "redirect"):
            if rule.get("target", "DNAT") != "DNAT" or rule.get("src") != "wan" or rule.get("dest") != "lan":
                continue
            forwards.append("<".join(["0" if rule.get("enabled") == "0" else "1",
                                       {"tcp": "1", "udp": "2"}.get(scalar(rule.get("proto", "")), "3"),
                                       scalar(rule.get("src_ip", "")), scalar(rule.get("src_dport", "")).replace("-", ":"),
                                       scalar(rule.get("dest_port", "")), scalar(rule.get("dest_ip", "")), scalar(rule.get("name", ""))]))
        nv["portforward"] = ">".join(forwards) + (">" if forwards else "")
        return nv

    def save(self, fields):
        if self.demo:
            raise Unsupported("这是本地只读预览，配置不会写入计算机")
        with self.lock:
            self.refresh()
            current = self.nvram()
            changes = {k: v for k, v in fields.items() if not k.startswith("_") and v != current.get(k, "")}
            simple = {"router_name", "wan_hostname", "wan_domain", "wan_proto", "wan_ipaddr", "wan_netmask",
                      "wan_gateway", "wan_dns", "wan_dns_auto", "wan_mtu", "wan_mtu_enable",
                      "wan_ppp_username", "wan_ppp_passwd", "wan_ppp_service", "lan_ipaddr", "lan_netmask",
                      "lan_proto", "dhcpd_startip", "dhcpd_endip", "dhcp_lease", "ntp_server", "tm_tz", "tm_sel",
                      "dhcpd_static", "dhcpd_slt", "portforward", "tm_dst", "ntp_updates", "ntpd_enable"}
            unknown = sorted(set(changes) - simple)
            if unknown:
                raise Unsupported("这些配置项尚未接通 OpenWrt，未保存任何更改：" + ", ".join(unknown))
            if not changes:
                return set(), current["lan_ipaddr"]
            nv = dict(current, **{k: v for k, v in fields.items() if not k.startswith("_")})
            commands, packages = [], set()

            def setopt(package, section, option, value):
                if not re.fullmatch(r"[A-Za-z0-9_]+|@[A-Za-z0-9_]+\[\d+\]", section):
                    raise ValueError("UCI section not found")
                commands.append(f"set {package}.{section}.{option}={q(value)}")
                packages.add(package)

            def delete(package, section, option=None):
                key = section + ("." + option if option else "")
                if option and option not in self.config.get(package, {}).get(section, {}):
                    return
                commands.append(f"delete {package}.{key}")
                packages.add(package)

            system = self.first("system", "system")
            dnsmasq = self.first("dhcp", "dnsmasq")
            if "router_name" in changes:
                if not nv["router_name"]:
                    raise ValueError("主机名不能为空")
                setopt("system", system, "hostname", hostname(nv["router_name"]))
            if "wan_hostname" in changes:
                setopt("network", "wan", "hostname", hostname(nv["wan_hostname"]))
            if "wan_domain" in changes:
                domain = hostname(nv["wan_domain"])
                setopt("dhcp", dnsmasq, "domain", domain)
                setopt("dhcp", dnsmasq, "local", "/" + domain + "/" if domain else "")
            if "wan_proto" in changes:
                if nv["wan_proto"] not in {"dhcp", "static", "pppoe", "disabled"}:
                    raise Unsupported("本版支持 DHCP、静态 IPv4、PPPoE 三种 WAN 方式")
                setopt("network", "wan", "proto", "none" if nv["wan_proto"] == "disabled" else nv["wan_proto"])
            if any(k in changes for k in {"wan_ipaddr", "wan_netmask", "wan_gateway", "wan_proto"}) and nv["wan_proto"] == "static":
                interface = ipaddress.IPv4Interface(nv["wan_ipaddr"] + "/" + nv["wan_netmask"])
                setopt("network", "wan", "ipaddr", interface.ip)
                setopt("network", "wan", "netmask", interface.netmask)
                setopt("network", "wan", "gateway", ipv4(nv["wan_gateway"]))
            for tomato, option in {"wan_ppp_username": "username", "wan_ppp_passwd": "password", "wan_ppp_service": "service"}.items():
                if tomato in changes:
                    setopt("network", "wan", option, nv[tomato])
            if "wan_dns" in changes:
                delete("network", "wan", "dns")
                for address in nv["wan_dns"].split():
                    commands.append("add_list network.wan.dns=" + q(str(ipaddress.ip_address(address))))
                    packages.add("network")
            if "wan_dns_auto" in changes:
                setopt("network", "wan", "peerdns", integer(nv["wan_dns_auto"], 0, 1))
            if {"wan_mtu", "wan_mtu_enable"} & changes.keys():
                if nv["wan_mtu_enable"] == "1":
                    setopt("network", "wan", "mtu", integer(nv["wan_mtu"], 576, 9000))
                else:
                    delete("network", "wan", "mtu")
            lan_keys = {"lan_ipaddr", "lan_netmask", "lan_proto", "dhcpd_startip", "dhcpd_endip", "dhcp_lease"}
            if lan_keys & changes.keys():
                interface = ipaddress.IPv4Interface(nv["lan_ipaddr"] + "/" + nv["lan_netmask"])
                if interface.ip in {interface.network.network_address, interface.network.broadcast_address}:
                    raise ValueError("LAN 地址不能使用网段地址或广播地址")
                if "lan_ipaddr" in changes or "lan_netmask" in changes:
                    setopt("network", "lan", "ipaddr", interface.ip)
                    setopt("network", "lan", "netmask", interface.netmask)
                if nv["lan_proto"] not in {"dhcp", "static"}:
                    raise ValueError("DHCP 开关值不正确")
                setopt("dhcp", "lan", "ignore", "0" if nv["lan_proto"] == "dhcp" else "1")
                if nv["lan_proto"] == "dhcp":
                    start, end = ipaddress.IPv4Address(nv["dhcpd_startip"]), ipaddress.IPv4Address(nv["dhcpd_endip"])
                    if not (interface.network.network_address < start <= end < interface.network.broadcast_address):
                        raise ValueError("DHCP 地址池必须位于 LAN 网段内")
                    if start <= interface.ip <= end:
                        raise ValueError("DHCP 地址池不能包含路由器地址")
                    setopt("dhcp", "lan", "start", int(start) - int(interface.network.network_address))
                    setopt("dhcp", "lan", "limit", int(end) - int(start) + 1)
                    setopt("dhcp", "lan", "leasetime", integer(nv["dhcp_lease"], 1, 43200) + "m")
            if {"tm_tz", "tm_sel"} & changes.keys():
                zone = nv["tm_tz"] or nv["tm_sel"]
                if len(zone) > 128:
                    raise ValueError("时区过长")
                setopt("system", system, "timezone", zone)
            if "tm_dst" in changes:
                integer(nv["tm_dst"], 0, 1)
                if "tm_tz" not in fields:
                    raise Unsupported("夏令时需要与完整 POSIX 时区一起设置")
                setopt("system", system, "timezone", nv["tm_tz"])
            if "ntp_updates" in changes:
                if nv["ntp_updates"] not in {"-1", "1"}:
                    raise Unsupported("OpenWrt 适配目前支持关闭或自动同步 NTP")
                setopt("system", "ntp", "enabled", "0" if nv["ntp_updates"] == "-1" else "1")
            if "ntpd_enable" in changes:
                setopt("system", "ntp", "enable_server", integer(nv["ntpd_enable"], 0, 1))
            if "ntp_server" in changes:
                delete("system", "ntp", "server")
                for server in nv["ntp_server"].split():
                    commands.append("add_list system.ntp.server=" + q(hostname(server)))
                    packages.add("system")
            if {"dhcpd_static", "dhcpd_slt"} & changes.keys():
                if len(nv["dhcpd_static"]) > 65536:
                    raise ValueError("DHCP 绑定表过大")
                hosts = []
                seen_ip, seen_mac = set(), set()
                for row in filter(None, nv["dhcpd_static"].split(">")):
                    parts = row.split("<")
                    if len(parts) != 5:
                        raise ValueError("DHCP 绑定格式不正确")
                    macs, address, name, arp, ip6 = parts
                    if arp != "0" or ip6:
                        raise Unsupported("静态 ARP 和 IPv6 地址绑定尚未移植，未保存")
                    name = hostname(name)
                    address = ipv4(address) if address else ""
                    if address and address in seen_ip:
                        raise ValueError("DHCP 绑定地址重复")
                    seen_ip.add(address)
                    mac_list = macs.split(",")
                    for mac in mac_list:
                        if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", mac):
                            raise ValueError("MAC 地址格式不正确")
                        if mac.lower() in seen_mac:
                            raise ValueError("DHCP 绑定 MAC 地址重复")
                        seen_mac.add(mac.lower())
                    hosts.append((mac_list, address, name))
                # Replacing unmanaged hosts with a lossy Tomato representation would
                # discard UCI-only options. Require explicit migration outside the GUI.
                existing = self.sections("dhcp", "host")
                if any(not name.startswith("ft_host_") for name, _ in existing):
                    raise Unsupported("存在非本界面创建的 DHCP 绑定，请先通过 SSH 迁移，避免覆盖额外选项")
                for name, _ in existing:
                    delete("dhcp", name)
                for index, (macs, address, name) in enumerate(hosts):
                    section = "ft_host_" + str(index)
                    commands.append("set dhcp." + section + "=host")
                    for mac in macs:
                        commands.append(f"add_list dhcp.{section}.mac={q(mac)}")
                    setopt("dhcp", section, "ip", address)
                    setopt("dhcp", section, "name", name)
                    lease = int(integer(nv["dhcpd_slt"], -1, 43200))
                    if lease:
                        setopt("dhcp", section, "leasetime", "infinite" if lease == -1 else str(lease) + "m")
                setopt("freshtomato", "main", "static_lease_minutes", nv["dhcpd_slt"])
            if "portforward" in changes:
                forwards = []
                for row in filter(None, nv["portforward"].split(">")):
                    parts = row.split("<")
                    if len(parts) != 7:
                        raise ValueError("端口转发格式不正确")
                    enabled, protocol, source, ports, target_port, address, name = parts
                    integer(enabled, 0, 1)
                    if protocol not in {"1", "2", "3"}:
                        raise ValueError("转发协议不正确")
                    if source:
                        source = str(ipaddress.IPv4Network(source, strict=False))
                    for port in portlist(ports):
                        if target_port and ("-" in port or "," in ports):
                            raise ValueError("映射到不同内部端口时只能指定一个外部端口")
                        forwards.append((enabled, protocol, source, port, integer(target_port, 1, 65535) if target_port else "", ipv4(address), name))
                existing = self.sections("firewall", "redirect")
                if any(not name.startswith("ft_forward_") for name, _ in existing):
                    raise Unsupported("存在非本界面创建的端口转发，请先通过 SSH 迁移，避免覆盖额外选项")
                for name, _ in existing:
                    delete("firewall", name)
                for index, values in enumerate(forwards):
                    enabled, protocol, source, ports, target, address, name = values
                    section = "ft_forward_" + str(index)
                    commands.append(f"set firewall.{section}=redirect")
                    for key, value in {"target": "DNAT", "src": "wan", "dest": "lan", "family": "ipv4",
                                       "enabled": enabled, "proto": {"1": "tcp", "2": "udp", "3": "tcp udp"}[protocol],
                                       "src_ip": source, "src_dport": ports, "dest_port": target,
                                       "dest_ip": address, "name": name}.items():
                        if value:
                            setopt("firewall", section, key, value)
            self.uci.apply(commands, packages)
            self.refresh()
            return packages, nv["lan_ipaddr"]

    def reload_services(self, packages):
        if self.demo:
            return
        for package, service in (("dhcp", "dnsmasq"), ("firewall", "firewall"), ("system", "system"), ("system", "sysntpd"), ("network", "network")):
            if package in packages and Path("/etc/init.d/" + service).exists():
                run(["/etc/init.d/" + service, "reload"], timeout=40)
        if "network" in packages:
            # Let the success response finish before the LAN address/listener changes.
            subprocess.Popen(["/etc/init.d/freshtomato", "restart"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
