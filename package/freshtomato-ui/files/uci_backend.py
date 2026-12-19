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


def encode_value(text):
    """Store arbitrary multi-line script text in a single safe UCI option."""
    result = []
    for char in text:
        code = ord(char)
        if char == "\\":
            result.append("\\\\")
        elif char == "\n":
            result.append("\\n")
        elif char == "\r":
            result.append("\\r")
        elif char == "\t":
            result.append("\\t")
        elif code < 32 or code == 127:
            result.append("\\x%02x" % code)
        else:
            result.append(char)
    return "".join(result)


def decode_value(text):
    result = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\":
            result.append(char)
            index += 1
            continue
        if index + 1 >= len(text):
            raise ValueError("配置值转义不完整")
        escaped = text[index + 1]
        if escaped == "\\":
            result.append("\\")
            index += 2
        elif escaped == "n":
            result.append("\n")
            index += 2
        elif escaped == "r":
            result.append("\r")
            index += 2
        elif escaped == "t":
            result.append("\t")
            index += 2
        elif escaped == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[index + 2:index + 4]):
            result.append(chr(int(text[index + 2:index + 4], 16)))
            index += 4
        else:
            raise ValueError("配置值包含未知转义")
    return "".join(result)


DMZ_FIELDS = {"dmz_enable", "dmz_ipaddr", "dmz_sip", "dmz_ra"}
DMZ_SECTION = "ft_dmz_"

UPNP_FIELDS = {"upnp_enable", "upnp_secure", "upnp_lan", "upnp_lan1", "upnp_lan2", "upnp_lan3", "upnp_custom"}
UPNP_BRIDGES = (("upnp_lan", "lan"), ("upnp_lan1", "lan1"), ("upnp_lan2", "lan2"), ("upnp_lan3", "lan3"))

DDNS_FIELDS = ({f"ddnsx{i}" for i in range(4)}
               | {f"ddnsx{i}_{k}" for i in range(4) for k in ("ip", "cktime", "save", "opendns", "cache")}
               | {"ddnsx_custom_if"})
# Tomato provider id -> (ddns-scripts service_name, needs update_url)
DDNS_PROVIDERS = {
    "changeip": ("changeip.com", False),
    "cloudflare": ("cloudflare.com-v4", False),
    "dnsexit": ("dnsexit.com", False),
    "dnsomatic": ("dnsomatic.com", False),
    "duckdns": ("duckdns.org", False),
    "dyndns": ("dyndns.org", False),
    "easydns": ("easydns.com", False),
    "enom": (None, True),
    "afraid": ("afraid.org-keyauth", False),
    "namecheap": ("namecheap.com", False),
    "noip": ("no-ip.com", False),
    "opendns": ("opendns.com", False),
    "ovh": ("ovh.com", False),
    "pairdomains": (None, True),
    "pubyun": ("3322.org", False),
    "zoneedit": ("zoneedit.com", False),
}

ROUTE_FIELDS = {"routes_static"}
ROUTE_SECTION = "ft_route_"
SCRIPT_FIELDS = {"script_init", "script_shut", "script_fire", "script_wanup", "script_mwanup"}
SCRIPT_LIMITS = {"script_fire": 8192}
SCRIPT_DEFAULT_LIMIT = 4096
SCRIPT_HOOK_PACKAGES = {"script_init": "init", "script_shut": "halt", "script_fire": "firewall",
                        "script_wanup": "wanup", "script_mwanup": "mwanup"}
LOG_FIELDS = {"log_file", "log_file_size", "log_file_keep", "log_file_custom", "log_file_path",
              "log_dropdups", "log_remote", "log_remoteip", "log_remoteport", "log_min_level"}
MAC_FIELDS = {"wan_mac"}
SAMBA_FIELDS = {"smbd_enable", "smbd_user", "smbd_passwd", "smbd_protocol", "smbd_wgroup",
                "smbd_cpage", "smbd_custom", "smbd_autoshare", "smbd_master", "smbd_wins",
                "smbd_ifnames", "smbd_shares", "gro_disable"}
SAMBA_SECTION = "ft_share_"
NFS_FIELDS = {"nfs_enable", "nfs_enable_v2", "nfs_exports"}
NFS_SECTION = "ft_nfs_"
QOS_PAGE_FIELDS = {"qos_enable", "qos_mode", "qos_ack", "qos_syn", "qos_fin", "qos_rst", "qos_icmp",
                  "qos_udp", "qos_classify", "qos_stats", "qos_default", "qos_pfifo", "qos_reset",
                  "qos_classnames", "qos_orates", "qos_irates", "qos_orules", "qos_cake_prio_mode",
                  "qos_cake_wash", "ne_vegas", "ne_valpha", "ne_vbeta", "ne_vgamma",
                  "wan_qos_obw", "wan_qos_ibw", "wan_qos_encap", "wan_qos_overhead"}
QOS_SCRIPT_PATH = "etc/freshtomato/qos.sh"
MEDIA_FIELDS = {"ms_enable", "ms_ifname", "ms_dirs", "ms_dbdir", "ms_tivo", "ms_stdlna", "ms_sas",
               "ms_autoscan", "ms_custom", "ms_port"}
MEDIA_SECTION = "ft_minidlna"
MEDIA_TYPES = {"": "", "A": "A", "V": "V", "P": "P", "PV": "PV"}
ACCESS_FIELDS = {"http_enable", "https_enable", "http_lanport", "https_lanport", "sshd_eas",
                 "sshd_remote", "sshd_pass", "sshd_port", "sshd_forwarding", "sshd_motd"}
ADBLOCK_FIELDS = {"adblock_enable", "adblock_blacklist", "adblock_whitelist", "adblock_path",
                  "adblock_limit", "adblock_logs", "adblock_blacklist_custom"}
ADBLOCK_SECTION = "adblock"
ADBLOCK_SCRIPT = "etc/freshtomato/adblock.sh"
ADBLOCK_CONF = "/tmp/freshtomato-adblock.conf"
ADBLOCK_DEFAULT_PATH = "/etc/freshtomato/adblock"
CT_FIELDS = {"ct_max", "ct_hashsize", "ct_tcp_timeout", "ct_udp_timeout", "ct_timeout", "nf_l7in",
             "nf_sip", "nf_rtsp", "nf_pptp", "nf_h323", "nf_ftp", "ipsec_pass", "nf_ttl", "fw_nat_tuning"}
CT_SYSCTL = "etc/sysctl.d/10-freshtomato-conntrack.conf"
# Tomato's ct_tcp_timeout slots, in the order the page writes them.
CT_TCP_SLOTS = ("nf_conntrack_tcp_timeout_established", "nf_conntrack_tcp_timeout_syn_sent",
                "nf_conntrack_tcp_timeout_syn_recv", "nf_conntrack_tcp_timeout_fin_wait",
                "nf_conntrack_tcp_timeout_time_wait", "nf_conntrack_tcp_timeout_close",
                "nf_conntrack_tcp_timeout_close_wait", "nf_conntrack_tcp_timeout_last_ack")
BWL_FIELDS = {"bwl_enable", "bwl_rules", "bwl_lan_enable", "bwl_lan1_enable", "bwl_lan2_enable",
              "bwl_lan3_enable"}
BWL_SCRIPT = "etc/freshtomato/bwlimit.sh"
FW_FIELDS = {"block_wan", "block_wan_limit", "block_wan_limit_icmp", "ne_syncookies",
             "force_igmpv2", "multicast_pass", "multicast_quickleave", "udpxy_enable", "udpxy_stats",
             "udpxy_clients", "udpxy_port", "udpxy_wanface", "wan_dhcp_pass", "fw_blackhole",
             "DSCP_fix_enable", "ne_snat", "nf_loopback", "fw_strict_input", "multicast_custom"}
FW_PING_SECTION = "ft_allow_ping"
SYSCTL_PATH = "etc/sysctl.d/10-freshtomato.conf"
RRULE_FIELDS = {f"rrule{i}" for i in range(100)} | {"_redirect"}
RRULE_PREFIX = "ft_rrule_"
RRULE_STORE = "etc/freshtomato/access"
IPV6_FIELDS = {"ipv6_service", "ipv6_duid_type", "ipv6_ia_na_id", "ipv6_ia_pd_id", "ipv6_dns",
               "ipv6_prefix", "ipv6_prefix_length", "ipv6_rtr_addr", "ipv6_accept_ra", "ipv6_vlan",
               "ipv6_pdonly", "ipv6_rapid_commit", "ipv6_pd_norelease", "ipv6_isp_opt",
               "ipv6_wan_addr", "ipv6_prefix_len_wan", "ipv6_isp_gw", "ipv6_llremote_custom"}
# Tomato log level 1..8 (emerg..debug) -> kernel console loglevel 0..7.
LOG_LEVELS = {"1": "0", "2": "1", "3": "2", "4": "3", "5": "4", "6": "5", "7": "6", "8": "7"}
# Tomato's interface labels in the static route grid -> UCI logical interface.
ROUTE_IFACES = {"LAN0": "lan", "LAN1": "lan1", "LAN2": "lan2", "LAN3": "lan3",
                "WAN0": "wan", "WAN1": "wan2", "WAN2": "wan3", "WAN3": "wan4"}


def route_iface(label):
    label = label.strip()
    if label in ROUTE_IFACES:
        return ROUTE_IFACES[label]
    match = re.fullmatch(r"(?:MAN|WAN)(\d+)", label)
    if match:
        index = int(match.group(1))
        return "wan" if index == 0 else "wan" + str(index + 1)
    match = re.fullmatch(r"LAN(\d+)", label)
    if match:
        index = int(match.group(1))
        return "lan" if index == 0 else "lan" + match.group(1)
    raise ValueError("路由接口不正确：" + label)


def parse_rrule(value):
    """Parse one Tomato rruleN string: 9 pipe separated fields."""
    match = re.fullmatch(r"([01])\|(-?\d+)\|(-?\d+)\|(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|(\d+)\|(.*)", value or "", re.S)
    if not match:
        raise ValueError("访问限制规则格式不正确")
    enabled, begin, end, days, comp, rules, http, http_mask, desc = match.groups()
    enabled = int(enabled)
    begin, end, days = int(begin), int(end), int(days)
    if http.strip() or http_mask != "0":
        raise Unsupported("访问限制的 HTTP 关键字与 ActiveX/Flash/Java 过滤尚未移植，未保存")
    if not 0 <= days <= 127:
        raise ValueError("访问限制星期掩码超出范围")
    if (begin, end) != (-1, -1):
        if not (0 <= begin <= 1439 and 0 <= end <= 1439):
            raise ValueError("访问限制时间超出范围")
    targets = []
    if comp:
        include = True
        for item in comp.split(">"):
            item = item.strip()
            if item == "!":
                include = False
                continue
            if not item:
                continue
            if re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", item):
                targets.append(("mac", item.lower(), include))
            else:
                try:
                    targets.append(("ip", str(ipaddress.IPv4Network(item, strict=False)), include))
                except ValueError:
                    raise ValueError("访问限制中的 MAC/IP 格式不正确：" + item)
    if not targets:
        raise ValueError("访问限制规则必须至少包含一个 MAC 或 IP")
    if any(not include for _, _, include in targets):
        raise Unsupported("访问限制的排除列表（!）尚未移植，未保存")
    if len(targets) > 64:
        raise ValueError("访问限制目标过多")
    entries = []
    for row in filter(None, rules.split(">")):
        parts = row.split("<")
        if len(parts) != 7:
            raise ValueError("访问限制协议行格式不正确")
        proto, direction, ports, ipp2p, layer7, addr_type, addr = parts
        if ipp2p not in {"", "0"} or layer7 not in {"", "0"}:
            raise Unsupported("访问限制的 IPP2P/Layer7 过滤尚未移植，未保存")
        try:
            protocol = int(proto)
        except ValueError:
            raise ValueError("访问限制协议不正确")
        if protocol not in {-2, -1, 6, 17} and not 0 <= protocol <= 255:
            raise ValueError("访问限制协议号超出范围")
        if direction not in {"a", "d", "s", "x"}:
            raise ValueError("访问限制方向不正确")
        addr_type = int(addr_type)
        address = ""
        if addr_type:
            try:
                if addr_type == 1:
                    address = str(ipaddress.IPv4Network(addr.strip(), strict=False))
                elif addr_type == 2:
                    address = str(ipaddress.IPv4Network(addr.strip(), strict=False))
                else:
                    raise ValueError
            except ValueError:
                raise ValueError("访问限制目标地址不正确：" + addr)
        ports_clean = ""
        if ports.strip():
            ports_clean = ports.strip().replace(":", "-")
            portlist(ports_clean)
        entries.append((protocol, direction, ports_clean, addr_type, address))
    if "|" in desc:
        raise ValueError("访问限制描述不能包含竖线")
    return {"enabled": enabled, "begin": begin, "end": end, "days": days,
            "targets": targets, "entries": entries, "desc": desc[:64]}


CONFIG_BACKUP_DIRS = ("etc/config", "etc/freshtomato")


def config_backup(root, include=None):
    """Build a tar.gz of the managed configuration directories."""
    import io
    import tarfile
    buffer = io.BytesIO()
    root = Path(root)
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for relative in CONFIG_BACKUP_DIRS:
            base = root / relative
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                name = str(path.relative_to(root)).replace("\\", "/")
                info = archive.gettarinfo(str(path), name)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mode = 0o600
                with path.open("rb") as handle:
                    archive.addfile(info, handle)
    return buffer.getvalue()


def restore_config(root, archive_bytes):
    """Validate and apply a configuration archive produced by config_backup."""
    import io
    import tarfile
    root = Path(root)
    members = []
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as archive:
        for info in archive.getmembers():
            if info.isdir():
                continue
            if not info.isfile():
                raise ValueError("备份包包含不支持的文件类型")
            name = info.name.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError("备份包包含非法路径")
            if not any(name == d or name.startswith(d + "/") for d in CONFIG_BACKUP_DIRS):
                raise Unsupported("备份包包含管理范围之外的文件：" + name)
            if info.size > 512 * 1024:
                raise ValueError("备份包成员过大：" + name)
            members.append(info)
        if not members:
            raise ValueError("备份包为空")
        if len(members) > 512:
            raise ValueError("备份包成员过多")
        staged = []
        for info in members:
            handle = archive.extractfile(info)
            if handle is None:
                raise ValueError("无法读取备份包成员")
            data = handle.read()
            if len(data) > 512 * 1024:
                raise ValueError("备份包成员过大")
            staged.append((info.name.replace("\\", "/"), data))
    written = []
    for name, data in staged:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.read_bytes() == data:
            continue
        atomic_write(target, data, 0o600)
        written.append(name)
    return written


def qos_script(state):
    """Render the HTB + fwmark QoS script from validated state."""
    template = (Path(__file__).resolve().parent / "qos.sh.in").read_text(encoding="utf-8")
    classes = state["classes"]
    default_mark = str(int(state["default"]) + 1)
    lines = []
    for index, (rate, ceil) in enumerate(classes, start=1):
        rate_kbit = max(int(round(state["obw"] * rate / 100.0)), 1) if rate else 1
        ceil_kbit = max(int(round(state["obw"] * ceil / 100.0)), rate_kbit) if ceil else rate_kbit
        lines.append('tc class add dev "$WAN_IF" parent 1:1 classid 1:%d htb rate %dkbit ceil %dkbit prio %d'
                     % (index, rate_kbit, ceil_kbit, index))
        rate_i = max(int(round(state["ibw"] * rate / 100.0)), 1) if rate else 1
        ceil_i = max(int(round(state["ibw"] * ceil / 100.0)), rate_i) if ceil else rate_i
        lines.append('tc class add dev "$IFB" parent 2:1 classid 2:%d htb rate %dkbit ceil %dkbit prio %d'
                     % (index, rate_i, ceil_i, index))
    leaves = []
    with_leaf = state.get("leaf", "sfq")
    for index in range(1, QOS_CLASSES + 1):
        if with_leaf == "pfifo":
            leaves.append('tc qdisc add dev "$WAN_IF" parent 1:%d handle %d: pfifo' % (index, 100 + index))
            leaves.append('tc qdisc add dev "$IFB" parent 2:%d handle %d: pfifo' % (index, 200 + index))
        else:
            leaves.append('tc qdisc add dev "$WAN_IF" parent 1:%d handle %d: sfq perturb 10' % (index, 100 + index))
            leaves.append('tc qdisc add dev "$IFB" parent 2:%d handle %d: sfq perturb 10' % (index, 200 + index))
    filters = []
    matches = []
    for mark in range(1, QOS_CLASSES + 1):
        filters.append('tc filter add dev "$WAN_IF" parent 1: protocol ip handle %d fw flowid 1:%d' % (mark, mark))
        filters.append('tc filter add dev "$IFB" parent 2: protocol ip handle %d fw flowid 2:%d' % (mark, mark))
    for rule in state["rules"]:
        mark = str(int(rule["cls"]) + 1)
        pieces = []
        if rule["addr_type"] == "1":
            pieces += ["-d", rule["addr"]]
        elif rule["addr_type"] == "2":
            pieces += ["-s", rule["addr"]]
        elif rule["addr_type"] == "3":
            pieces += ["-m", "mac", "--mac-source", rule["addr"]]
        if rule["proto"] == "tcp":
            pieces += ["-p", "tcp"]
        elif rule["proto"] == "udp":
            pieces += ["-p", "udp"]
        elif rule["proto"] not in {"", "any"}:
            pieces += ["-p", rule["proto"]]
        if rule["ports"]:
            target = {"d": "dport", "s": "sport", "x": "dport"}[rule["direction"]]
            pieces += ["--" + target, rule["ports"].replace("-", ":")]
        if rule["dscp"]:
            pieces += ["--dscp", rule["dscp"]]
        matches.append("iptables -t mangle -A FTQOS " + " ".join(pieces) + " -j MARK --set-mark " + mark)
    if not matches:
        matches = [":"]
    flags = []
    if state["ack"]:
        flags.append('iptables -t mangle -A FTQOS -p tcp --tcp-flags ACK ACK -m length --length :128 -j MARK --set-mark 1')
    if state["syn"]:
        flags.append('iptables -t mangle -A FTQOS -p tcp --tcp-flags SYN SYN -j MARK --set-mark 1')
    if state["fin"]:
        flags.append('iptables -t mangle -A FTQOS -p tcp --tcp-flags FIN FIN -j MARK --set-mark 1')
    if state["rst"]:
        flags.append('iptables -t mangle -A FTQOS -p tcp --tcp-flags RST RST -j MARK --set-mark 1')
    if state["icmp"]:
        flags.append('iptables -t mangle -A FTQOS -p icmp -j MARK --set-mark 1')
    return (template.replace("__WAN__", state["wan"])
                    .replace("__OBW__", str(state["obw"]))
                    .replace("__IBW__", str(state["ibw"]))
                    .replace("__DEFAULT__", str(int(state["default"])))
                    .replace("__DEF_MARK__", default_mark)
                    .replace("__CLASSES__", "\n".join(lines))
                    .replace("__LEAVES__", "\n".join(leaves))
                    .replace("__RULES__", "\n".join(matches + flags))
                    .replace("__MATCHES__", "\n".join(flags))
                    .replace("__FILTERS__", "\n".join(filters)))


def _sh(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def adblock_script(entries, whitelist, path, limit, custom):
    template_path = Path(__file__).resolve().parent / "adblock.sh.in"
    template = template_path.read_text(encoding="utf-8")
    base = (path or ADBLOCK_DEFAULT_PATH).replace('"', "").rstrip("/") or ADBLOCK_DEFAULT_PATH
    fetch = []
    for index, (url, _description) in enumerate(entries):
        target = '"$BASE/list%d.txt"' % index
        temp = target + '.tmp'
        fetch += [
            "if [ ! -s %s ]; then" % target,
            "  if wget -q -O %s %s 2>/dev/null; then :; else rm -f %s; fi" % (temp, _sh(url), temp),
            "  [ -s %s ] && mv %s %s" % (temp, temp, target),
            "fi",
            "if [ -s %s ]; then" % target,
            "  sed -n 's/^[[:space:]]*\\#.*//; s/^[[:space:]]*//; s/[[:space:]].*$//; /^$/d; s/^/address=\\//; s/$/\\/0.0.0.0/' %s >> \"$OUT\"" % target,
            "fi",
        ]
    if not fetch:
        fetch = [':']
    custom_block = ":" if not custom else (
        "if [ -s \"$BASE/custom.txt\" ]; then\n"
        "  sed -n 's/^[[:space:]]*\\#.*//; s/^[[:space:]]*//; s/[[:space:]].*$//; /^$/d; s/^/address=\\//; s/$/\\/0.0.0.0/' \"$BASE/custom.txt\" >> \"$OUT\"\n"
        "fi"
    )
    whitelist_block = ":"
    if whitelist:
        filters = []
        for domain in whitelist:
            escaped = domain.replace("/", "\\/").replace(".", "\\.")
            filters.append('  sed -i "/^address=\\/%s\\/0\\.0\\.0\\.0$/d" \"$OUT\"' % escaped)
        whitelist_block = "\n".join(filters)
    limit_block = ":"
    if limit:
        limit_block = ("if [ \"$(wc -c < \"$OUT\")\" -gt %d ]; then\n"
                       "  logger -t freshtomato 'adblock: generated rules exceed the configured size limit'\n"
                       "fi" % limit)
    return (template.replace("__BASE__", '"' + base + '"')
                    .replace("__FETCH__", "\n".join(fetch))
                    .replace("__CUSTOM__", custom_block)
                    .replace("__WHITELIST__", whitelist_block)
                    .replace("__LIMIT__", limit_block))


def bwlimit_script(rules):
    """Render a sh script that applies HTB shaping per IP/MAC rule."""
    lines = ["#!/bin/sh", "# Generated by freshtomato-ui; edit the GUI instead.", "set -e",
             "WAN_IF=$(uci -q get network.wan.device || echo eth1)", "LAN_IF=br-lan",
             "IFB=ifb-bwl", "",
             "cleanup() {",
             "  tc qdisc del dev \"$LAN_IF\" root 2>/dev/null || true",
             "  tc qdisc del dev \"$IFB\" root 2>/dev/null || true",
             "  ip link set \"$IFB\" down 2>/dev/null || true",
             "  ip link del \"$IFB\" 2>/dev/null || true",
             "  iptables -t mangle -D PREROUTING -i \"$LAN_IF\" -j CONNMARK --restore-mark 2>/dev/null || true",
             "  iptables -t mangle -F FTBWL 2>/dev/null || true",
             "  iptables -t mangle -X FTBWL 2>/dev/null || true",
             "}", ""]
    if not rules:
        lines += ["cleanup() { :; }", "cleanup", "exit 0", ""]
        return "\n".join(lines)
    lines += [
        "cleanup",
        "modprobe ifb 2>/dev/null || true",
        "ip link show \"$IFB\" >/dev/null 2>&1 || ip link add \"$IFB\" type ifb",
        "ip link set \"$IFB\" up",
        "tc qdisc add dev \"$LAN_IF\" handle 1: root htb default 100",
        "tc class add dev \"$LAN_IF\" parent 1: classid 1:100 htb rate 1000mbit ceil 1000mbit",
        "tc qdisc add dev \"$LAN_IF\" parent 1:100 handle 100: sfq",
        "tc qdisc add dev \"$IFB\" handle 2: root htb default 200",
        "tc class add dev \"$IFB\" parent 2: classid 2:200 htb rate 1000mbit ceil 1000mbit",
        "tc qdisc add dev \"$IFB\" parent 2:200 handle 200: sfq",
        "tc filter add dev \"$LAN_IF\" parent 1: protocol ip handle 1 fw flowid 1:100",
        "tc filter add dev \"$IFB\" parent 2: protocol ip handle 1 fw flowid 2:200",
        "iptables -t mangle -N FTBWL 2>/dev/null || iptables -t mangle -F FTBWL",
        "iptables -t mangle -A PREROUTING -i \"$LAN_IF\" -j CONNMARK --restore-mark",
        "iptables -t mangle -A PREROUTING -i \"$WAN_IF\" -j CONNMARK --restore-mark",
        ""]
    for index, rule in enumerate(rules):
        mark = index + 10
        class_id = index + 10
        target = rule["target"]
        match = ""
        if rule["kind"] == "mac":
            match = "-m mac --mac-source " + target
        else:
            match = "-d " + target
        if rule["download"]:
            lines.append('tc class add dev "$LAN_IF" parent 1: classid 1:%d htb rate %dkbit ceil %dkbit'
                         % (class_id, rule["dl_rate"], rule["dl_ceil"]))
            lines.append("iptables -t mangle -A FTBWL %s -j MARK --set-mark %d" % (match, mark))
        if rule["upload"]:
            lines.append('tc class add dev "$IFB" parent 2: classid 2:%d htb rate %dkbit ceil %dkbit'
                         % (class_id, rule["ul_rate"], rule["ul_ceil"]))
            lines.append("iptables -t mangle -A FTBWL %s -j MARK --set-mark %d" % (match, mark))
    lines += [
        "iptables -t mangle -A FTBWL -j CONNMARK --save-mark",
        "iptables -t mangle -I PREROUTING 1 -j FTBWL",
        "iptables -t mangle -I POSTROUTING 1 -j FTBWL",
        ""]
    return "\n".join(lines)


def scripts_plan(root, scripts):
    """Materialize user scripts plus the hook files that run them.

    Returns a dict of relative path -> (bytes, mode) so the caller can write them
    only after the UCI transaction has committed.
    """
    files = {}
    base = "etc/freshtomato/scripts"
    names = {"script_init": "init.sh", "script_shut": "shutdown.sh", "script_fire": "firewall.sh",
             "script_wanup": "wanup.sh", "script_mwanup": "mwanup.sh"}
    for field, filename in names.items():
        value = (scripts.get(field) or "").strip("\n")
        path = base + "/" + filename
        if value.strip():
            files[path] = (("#!/bin/sh\n" + value + "\n").encode("utf-8"), 0o700)
        else:
            files[path] = (b"", 0o700)
    hooks = {
        "etc/firewall.user": "i=0; for f in /etc/freshtomato/scripts/firewall.sh; do "
                             "[ -s \"$f\" ] && . \"$f\"; done\n",
        "etc/hotplug.d/iface/99-freshtomato-wanup":
            "#!/bin/sh\n[ \"$ACTION\" = ifup ] || exit 0\nf=/etc/freshtomato/scripts/wanup.sh\n"
            "[ -s \"$f\" ] && sh \"$f\" \"$INTERFACE\"\n",
    }
    for path, text in hooks.items():
        files[path] = (text.encode("utf-8"), 0o755 if path.startswith("etc/hotplug") else 0o644)
    return files


def port_ranges(exclude):
    """Complement of the excluded ports within 1..65535 as firewall src_dport values."""
    ranges = []
    start = 1
    for port in sorted(exclude):
        if port > start:
            ranges.append((start, port - 1))
        start = max(start, port + 1)
    if start <= 65535:
        ranges.append((start, 65535))
    return [str(a) if a == b else f"{a}-{b}" for a, b in ranges]


SCHEDULE_KEYS = ("rboot", "rcon", "c1", "c2", "c3", "c4", "c5")
COMMAND_KEYS = ("c1", "c2", "c3", "c4", "c5")
SCHEDULE_FIELDS = {f"sch_{key}" for key in SCHEDULE_KEYS} | {f"sch_{key}_cmd" for key in COMMAND_KEYS}
FIXED_SCHEDULE_COMMANDS = {
    "rboot": "/sbin/reboot",
    "rcon": "/sbin/ifdown wan; sleep 2; /sbin/ifup wan",
}
CRON_BEGIN = "# >>> freshtomato-ui scheduler >>>"
CRON_END = "# <<< freshtomato-ui scheduler <<<"


def parse_schedule(value, minimum_interval=1):
    """Parse Tomato's sch_* value: enabled,time-or-minus-interval,day-mask."""
    if not value:
        return 0, 0, 0
    match = re.fullmatch(r"([01]),(-?\d+),(\d+)", value)
    if not match:
        raise ValueError("计划任务格式不正确")
    enabled, minutes, days = (int(part) for part in match.groups())
    if not 0 <= days <= 127:
        raise ValueError("计划任务星期超出范围")
    if minutes < 0:
        if not minimum_interval <= -minutes <= 86400:
            raise ValueError(f"计划任务间隔必须在 {minimum_interval} 到 86400 分钟之间")
    elif not 0 <= minutes <= 1439:
        raise ValueError("计划任务时间必须在 00:00 到 23:59 之间")
    return enabled, minutes, days


def cron_line(key, value, command):
    enabled, minutes, days = parse_schedule(value, 60 if key in FIXED_SCHEDULE_COMMANDS else 1)
    if not enabled:
        return None
    dow = "*" if days in (0, 127) else ",".join(str(day) for day in range(7) if days & (1 << day))
    if minutes < 0:
        minute_field, hour_field = "*/" + str(-minutes), "*"
    else:
        minute_field, hour_field = str(minutes % 60), str(minutes // 60)
    return f"{minute_field} {hour_field} * * {dow} {command}"


def strip_cron_block(text):
    result = []
    inside = False
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped == CRON_BEGIN:
            if inside:
                raise ValueError("crontab 中的计划任务开始标记重复")
            inside = True
            continue
        if stripped == CRON_END:
            if not inside:
                raise ValueError("crontab 中的计划任务结束标记不匹配")
            inside = False
            continue
        if not inside:
            result.append(line)
    if inside:
        raise ValueError("crontab 中的计划任务标记不完整")
    while result and result[-1].strip() == "":
        result.pop()
    return "".join(result)


def build_crontab(existing, entries):
    base = strip_cron_block(existing)
    if not entries:
        return base
    if base and not base.endswith("\n"):
        base += "\n"
    return base + CRON_BEGIN + "\n" + "".join(line + "\n" for line in entries) + CRON_END + "\n"


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=".ft-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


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
    def __init__(self, defaults=None, uci=None, demo=False, root="/"):
        self.defaults = defaults or {}
        self.uci = uci or Uci()
        self.demo = demo
        self.root = Path(root)
        self.lock = threading.RLock()
        self.config = parse_export(DEMO) if demo else self.uci.load()
        self.status_cache = {}

    def refresh(self):
        self.status_cache = {}
        if not self.demo:
            self.config = self.uci.load()

    def scheduler_state(self):
        schedule = self.config.get("freshtomato", {}).get("schedule", {})
        state = {key: scalar(schedule.get(key, "")) for key in SCHEDULE_KEYS}
        for key in COMMAND_KEYS:
            state[key + "_cmd"] = decode_value(scalar(schedule.get(key + "_cmd", "")))
        return state

    def plan_scheduler(self, state=None):
        if self.demo:
            return None
        state = state or self.scheduler_state()
        scripts = {}
        entries = []
        for key in SCHEDULE_KEYS:
            value = state.get(key, "")
            parse_schedule(value, 60 if key in FIXED_SCHEDULE_COMMANDS else 1)
            if key in COMMAND_KEYS:
                command = state.get(key + "_cmd", "")
                if len(command) > 2048:
                    raise ValueError("计划任务命令不能超过 2048 个字符")
                if "\x00" in command:
                    raise ValueError("计划任务命令不能包含 NUL 字符")
                enabled = parse_schedule(value)[0]
                if enabled and not command:
                    raise ValueError("启用的自定义计划任务必须填写命令")
                scripts[key] = command
                cron_command = "/bin/sh /etc/freshtomato/schedules/" + key + ".sh"
            else:
                cron_command = FIXED_SCHEDULE_COMMANDS[key]
            line = cron_line(key, value, cron_command)
            if line:
                entries.append(line)
        cron_path = self.root / "etc/crontabs/root"
        existing = read_text(cron_path)
        return {"scripts": scripts, "crontab": build_crontab(existing, entries), "existing": existing,
                "cron_path": cron_path}

    def write_scheduler_plan(self, plan):
        if self.demo or plan is None:
            return
        schedules_dir = self.root / "etc/freshtomato/schedules"
        if any(plan["scripts"].values()):
            schedules_dir.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(schedules_dir, 0o700)
        for key, command in plan["scripts"].items():
            path = schedules_dir / (key + ".sh")
            if command:
                data = command.encode("utf-8")
                if not path.exists() or path.read_bytes() != data:
                    atomic_write(path, data, 0o600)
            elif path.exists():
                path.unlink()
        if plan["crontab"] != plan["existing"]:
            plan["cron_path"].parent.mkdir(parents=True, exist_ok=True)
            atomic_write(plan["cron_path"], plan["crontab"].encode("utf-8"), 0o600)

    def sync_scheduler(self, state=None):
        if self.demo:
            return
        self.write_scheduler_plan(self.plan_scheduler(state))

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
                   "wan_mac": read_text("/sys/class/net/" + wan_device + "/address").strip(),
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
        dmz = next((data for name, data in self.sections("firewall", "redirect") if name.startswith(DMZ_SECTION)), None)
        if dmz:
            sources = dmz.get("src_ip", "")
            nv.update({"dmz_enable": "1" if scalar(dmz.get("enabled", "1")) != "0" else "0",
                       "dmz_ipaddr": scalar(dmz.get("dest_ip", "0")),
                       "dmz_sip": ", ".join(sources) if isinstance(sources, list) else scalar(sources),
                       "dmz_ra": "1" if scalar(dmz.get("ft_keep_ra", "1")) == "1" else "0"})
        else:
            nv.update({"dmz_enable": "0", "dmz_ipaddr": "0", "dmz_sip": "", "dmz_ra": "1"})
        upnp = self.first("upnpd", "upnpd")
        if upnp:
            flags = 0
            if scalar(self.get("upnpd", upnp, "enable_upnp", "1")) != "0":
                flags |= 1
            if scalar(self.get("upnpd", upnp, "enable_natpmp", "1")) != "0":
                flags |= 2
            nv["upnp_enable"] = str(flags)
            nv["upnp_secure"] = "1" if scalar(self.get("upnpd", upnp, "secure_mode", "1")) != "0" else "0"
            internal = self.config.get("upnpd", {}).get(upnp, {}).get("internal_iface", "lan")
            names = internal if isinstance(internal, list) else [internal]
            for field, lan in UPNP_BRIDGES:
                nv[field] = "1" if lan in names else "0"
            nv["upnp_custom"] = ""
        else:
            nv.update({"upnp_enable": "0", "upnp_secure": "1", "upnp_custom": ""})
            for field, _ in UPNP_BRIDGES:
                nv[field] = "0"
        reverse = {name: key for key, (name, _) in DDNS_PROVIDERS.items() if name}
        for index in range(4):
            suffix = str(index)
            section = "ft_ddns" + str(index + 1)
            nv["ddnsx" + suffix] = ""
            nv["ddnsx" + suffix + "_ip"] = "wan"
            nv["ddnsx" + suffix + "_cktime"] = ""
            nv["ddnsx" + suffix + "_save"] = "0"
            nv["ddnsx" + suffix + "_opendns"] = "0"
            nv["ddnsx" + suffix + "_cache"] = ""
            data = self.config.get("ddns", {}).get(section)
            if not data:
                continue
            service_name = scalar(data.get("service_name", ""))
            update_url = scalar(data.get("update_url", ""))
            provider = reverse.get(service_name, "custom")
            identity = scalar(data.get("username", "")) + ":" + scalar(data.get("password", ""))
            nv["ddnsx" + suffix] = "<".join([provider, identity, scalar(data.get("domain", "")),
                                             "0", "0", "0", update_url if provider == "custom" else ""])
            nv["ddnsx" + suffix + "_ip"] = scalar(data.get("ip_source", "wan")) or "wan"
            nv["ddnsx" + suffix + "_cktime"] = scalar(data.get("check_interval", ""))
            nv["ddnsx" + suffix + "_save"] = "1"
        nv["ddnsx_custom_if"] = "br0"
        wan6 = self.config.get("network", {}).get("wan6", {})
        proto6 = scalar(wan6.get("proto", ""))
        nv["ipv6_duid_type"] = "3"
        nv["ipv6_ia_na_id"] = "0"
        nv["ipv6_ia_pd_id"] = "0"
        nv["ipv6_dns"] = " ".join(wan6.get("dns", [])) if isinstance(wan6.get("dns"), list) else scalar(wan6.get("dns", ""))
        nv["ipv6_prefix"] = ""
        nv["ipv6_prefix_length"] = "64"
        nv["ipv6_rtr_addr"] = ""
        nv["ipv6_pdonly"] = "0"
        nv["ipv6_rapid_commit"] = "0"
        nv["ipv6_pd_norelease"] = "0"
        nv["ipv6_isp_opt"] = "0"
        nv["ipv6_llremote_custom"] = ""
        nv["ipv6_wan_addr"] = ""
        nv["ipv6_prefix_len_wan"] = "64"
        nv["ipv6_isp_gw"] = ""
        nv["ipv6_accept_ra"] = "1"
        lan_dhcp = self.config.get("dhcp", {}).get("lan", {})
        lan6 = scalar(lan_dhcp.get("ra", "disabled")) not in {"", "disabled"} or \
               scalar(lan_dhcp.get("dhcpv6", "disabled")) not in {"", "disabled"}
        nv["ipv6_vlan"] = "1" if lan6 and proto6 in {"dhcpv6", "static"} else "0"
        if proto6 == "dhcpv6":
            nv["ipv6_service"] = "native-pd"
        elif proto6 == "static":
            nv["ipv6_service"] = "native"
            raw = scalar(wan6.get("ip6addr", ""))
            if raw:
                interface = ipaddress.IPv6Interface(raw)
                nv["ipv6_wan_addr"] = str(interface.ip)
                nv["ipv6_prefix_len_wan"] = str(interface.network.prefixlen)
            nv["ipv6_isp_gw"] = scalar(wan6.get("ip6gw", ""))
        else:
            nv["ipv6_service"] = ""
        nfs = self.config.get("nfsd", {})
        nfs_shares = []
        if nfs:
            global_name = "global"
            global_section = nfs.get(global_name)
            enabled = global_section and scalar(global_section.get("enabled", "0")) != "0"
            for name, data in sorted(nfs.items()):
                if data.get(".type") != "share":
                    continue
                options = data.get("options", [])
                if not isinstance(options, list):
                    options = [scalar(options)]
                access = "ro" if any("ro" == item or item.startswith("ro,") for item in options) else "rw"
                sync = "async" if any("async" in item for item in options) else "sync"
                subtree = "no_subtree_check" if any("no_subtree_check" in item for item in options) else "subtree_check"
                nfs_shares.append("<".join([scalar(data.get("path", "")), scalar(data.get("clients", "")),
                                            access, sync, subtree, ""]))
            nv.update({"nfs_enable": "1" if enabled else "0",
                       "nfs_enable_v2": "0",
                       "nfs_exports": ">".join(nfs_shares)})
        else:
            nv.update({"nfs_enable": "0", "nfs_enable_v2": "0", "nfs_exports": ""})
        qos = self.config.get("freshtomato", {}).get("qos", {})
        if qos:
            nv.update({"qos_enable": scalar(qos.get("enabled", "0")) or "0",
                       "qos_mode": "1",
                       "qos_classnames": scalar(qos.get("classnames", "")),
                       "qos_orates": scalar(qos.get("orates", "")),
                       "qos_irates": scalar(qos.get("irates", "")),
                       "qos_default": scalar(qos.get("default_class", "8")) or "8",
                       "qos_pfifo": scalar(qos.get("leaf", "3")) or "3",
                       "qos_reset": "1", "qos_ack": "0", "qos_syn": "0", "qos_fin": "0",
                       "qos_rst": "0", "qos_icmp": "0", "qos_udp": "0", "qos_classify": "1",
                       "qos_stats": "0", "qos_orules": "", "qos_cake_prio_mode": "0",
                       "qos_cake_wash": "0", "ne_vegas": "0", "ne_valpha": "1",
                       "ne_vbeta": "3", "ne_vgamma": "1",
                       "wan_qos_obw": scalar(qos.get("obw", "700")) or "700",
                       "wan_qos_ibw": scalar(qos.get("ibw", "16000")) or "16000",
                       "wan_qos_encap": "0", "wan_qos_overhead": "0"})
        else:
            nv.update({"qos_enable": "0", "qos_mode": "1", "qos_classnames": "", "qos_orates": "",
                       "qos_irates": "", "qos_default": "8", "qos_pfifo": "3", "qos_reset": "1",
                       "qos_ack": "0", "qos_syn": "0", "qos_fin": "0", "qos_rst": "0",
                       "qos_icmp": "0", "qos_udp": "0", "qos_classify": "1", "qos_stats": "0",
                       "qos_orules": "", "qos_cake_prio_mode": "0", "qos_cake_wash": "0",
                       "ne_vegas": "0", "ne_valpha": "1", "ne_vbeta": "3", "ne_vgamma": "1",
                       "wan_qos_obw": "700", "wan_qos_ibw": "16000", "wan_qos_encap": "0",
                       "wan_qos_overhead": "0"})
        media = {}
        if self.config.get("minidlna"):
            media_name = self.first("minidlna", "minidlna")
            if not media_name and "config" in self.config["minidlna"]:
                media_name = "config"
            if media_name:
                media = self.config["minidlna"][media_name]
        if media:
            dirs = []
            for entry in media.get("media_dir", []):
                entry = scalar(entry)
                if not entry:
                    continue
                parts = entry.split(",", 1)
                if len(parts) == 2:
                    dirs.append(parts[1] + "<" + parts[0])
                else:
                    dirs.append(entry + "<")
            nv.update({"ms_enable": "0" if scalar(media.get("enabled", "0")) == "0" else "1",
                       "ms_ifname": ",".join(media.get("interface", [])) if isinstance(media.get("interface", []), list)
                       else scalar(media.get("interface", "")),
                       "ms_dirs": ">".join(dirs),
                       "ms_dbdir": scalar(media.get("db_dir", "")),
                       "ms_tivo": "0", "ms_stdlna": "0", "ms_sas": "0",
                       "ms_autoscan": "1" if scalar(media.get("inotify", "1")) != "0" else "0",
                       "ms_custom": "", "ms_port": scalar(media.get("port", "8200")) or "8200"})
        else:
            nv.update({"ms_enable": "0", "ms_ifname": "", "ms_dirs": "", "ms_dbdir": "",
                       "ms_tivo": "0", "ms_stdlna": "0", "ms_sas": "0", "ms_autoscan": "0",
                       "ms_custom": "", "ms_port": "8200"})
        ui = self.config.get("freshtomato", {}).get("main", {})
        dropbear_text = read_text(self.root / "etc/config/dropbear")
        ssh_enabled = bool(re.search(r"^\s*option\s+enable\s+'?1'?", dropbear_text, re.M)) or \
                      (bool(dropbear_text) and not re.search(r"^\s*option\s+enable\s+'?0'?", dropbear_text, re.M))
        port_match = re.search(r"^\s*option\s+Port\s+'?(\d+)'?", dropbear_text, re.M)
        nv.update({"http_enable": "1" if scalar(ui.get("http_port", "")) else "0",
                   "https_enable": "1",
                   "http_lanport": scalar(ui.get("http_port", "80")) or "80",
                   "https_lanport": scalar(ui.get("port", "443")) or "443",
                   "sshd_eas": "1" if ssh_enabled else "0",
                   "sshd_remote": "1" if re.search(r"^\s*option\s+Interface\s+'?wan'?", dropbear_text, re.M) else "0",
                   "sshd_pass": "1" if re.search(r"PasswordAuth\s+'?on'?", dropbear_text) else "0",
                   "sshd_port": port_match.group(1) if port_match else "22",
                   "sshd_forwarding": "1" if re.search(r"\+\s*\S*tcp", dropbear_text) else "0",
                   "sshd_motd": "1" if re.search(r"motd", dropbear_text, re.I) else "0"})
        adblock = self.config.get("freshtomato", {}).get("adblock", {})
        if adblock:
            rows = []
            for index in range(48):
                raw = decode_value(scalar(adblock.get("list" + str(index), ""))) if adblock.get("list" + str(index)) else ""
                if raw:
                    rows.append(raw)
            nv.update({"adblock_enable": scalar(adblock.get("enabled", "0")) or "0",
                       "adblock_blacklist": "".join(row + ">" for row in rows),
                       "adblock_whitelist": scalar(adblock.get("whitelist", "")),
                       "adblock_path": scalar(adblock.get("path", "")),
                       "adblock_limit": scalar(adblock.get("limit", "0")) or "0",
                       "adblock_logs": scalar(adblock.get("logs", "0")) or "0",
                       "adblock_blacklist_custom": ""})
        else:
            nv.update({"adblock_enable": "0", "adblock_blacklist": "", "adblock_whitelist": "",
                       "adblock_path": "", "adblock_limit": "0", "adblock_logs": "0",
                       "adblock_blacklist_custom": ""})
        sysctl_text = read_text(self.root / CT_SYSCTL)
        values = {}
        for line in sysctl_text.splitlines():
            if "=" in line and not line.strip().startswith("#"):
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip()
        tcp = ["0"]
        for key in CT_TCP_SLOTS:
            tcp.append(values.get(key, ""))
        tcp.append("0")
        nv["ct_tcp_timeout"] = " ".join(tcp)
        nv["ct_udp_timeout"] = " ".join([values.get("nf_conntrack_udp_timeout", ""),
                                          values.get("nf_conntrack_udp_timeout_stream", "")])
        nv["ct_timeout"] = " ".join([values.get("nf_conntrack_generic_timeout", ""),
                                     values.get("nf_conntrack_icmp_timeout", "")])
        nv["ct_max"] = values.get("nf_conntrack_max", "4096")
        nv["ct_hashsize"] = values.get("nf_conntrack_buckets", "1023")
        nv.update({"nf_l7in": "0", "nf_sip": "0", "nf_rtsp": "0", "nf_pptp": "0", "nf_h323": "0",
                   "nf_ftp": "0", "ipsec_pass": "0", "nf_ttl": "", "fw_nat_tuning": "0"})
        bwl = self.config.get("freshtomato", {}).get("bwlimit", {})
        bwl_rows = []
        if bwl:
            for index in range(32):
                entry = scalar(bwl.get("rule" + str(index), ""))
                if entry:
                    bwl_rows.append(decode_value(entry) if "\\" in entry else entry)
            nv.update({"bwl_enable": scalar(bwl.get("enabled", "0")) or "0",
                       "bwl_rules": ">".join(bwl_rows),
                       "bwl_lan_enable": scalar(bwl.get("lan_enable", "1")) or "1",
                       "bwl_lan1_enable": "0", "bwl_lan2_enable": "0", "bwl_lan3_enable": "0"})
        else:
            nv.update({"bwl_enable": "0", "bwl_rules": "", "bwl_lan_enable": "1",
                       "bwl_lan1_enable": "0", "bwl_lan2_enable": "0", "bwl_lan3_enable": "0"})
        forward_rule = next((data for name, data in self.sections("firewall", "rule")
                             if name == FW_PING_SECTION), None)
        nv.update({"block_wan": "0" if forward_rule and scalar(forward_rule.get("enabled", "1")) != "0" else "1",
                   "block_wan_limit": "0", "block_wan_limit_icmp": "0",
                   "ne_syncookies": "1" if read_text(self.root / SYSCTL_PATH).find("net.ipv4.tcp_syncookies=1") >= 0 else "0",
                   "force_igmpv2": "0", "multicast_pass": "0", "multicast_quickleave": "0",
                   "udpxy_enable": "0", "udpxy_stats": "0", "udpxy_clients": "0", "udpxy_port": "4022",
                   "udpxy_wanface": "", "wan_dhcp_pass": "0", "fw_blackhole": "0", "DSCP_fix_enable": "0",
                   "ne_snat": "0", "nf_loopback": "1", "fw_strict_input": "0", "multicast_custom": ""})
        rrules = []
        for name, data in sorted(self.sections("firewall", "rule"), key=lambda item: item[0]):
            if not name.startswith(RRULE_PREFIX):
                continue
            flags = 0 if scalar(data.get("enabled", "1")) == "0" else 1
            begin, end = -1, -1
            start_time = scalar(data.get("start_time", ""))
            stop_time = scalar(data.get("stop_time", ""))
            if re.fullmatch(r"\d{2}:\d{2}:\d{2}", start_time) and re.fullmatch(r"\d{2}:\d{2}:\d{2}", stop_time):
                begin = int(start_time[:2]) * 60 + int(start_time[3:5])
                end = int(stop_time[:2]) * 60 + int(stop_time[3:5])
            days = 127
            weekdays = data.get("weekdays")
            if isinstance(weekdays, list):
                weekdays = weekdays[0] if weekdays else None
            if weekdays:
                days = 0
                for part in str(weekdays).split(","):
                    if re.fullmatch(r"[0-6]", part):
                        days |= 1 << int(part)
            comp = []
            if data.get("src_mac"):
                comp.append(scalar(data["src_mac"]))
            if data.get("src_ip"):
                comp.append(scalar(data["src_ip"]))
            proto = scalar(data.get("proto", ""))
            proto_value = "-2" if not proto else ("-1" if proto == "tcp udp" else proto)
            direction = "a"
            ports = ""
            if data.get("dest_port"):
                direction, ports = "d", scalar(data["dest_port"])
            elif data.get("src_port"):
                direction, ports = "s", scalar(data["src_port"])
            entries = "<".join([proto_value, direction, ports.replace("-", ":"), "0", "0",
                                "1" if data.get("dest_ip") else "0", scalar(data.get("dest_ip", ""))])
            rrules.append("|".join([str(flags), str(begin), str(end), str(days), ">".join(comp),
                                    entries, "", "0", scalar(data.get("name", ""))]))
        for index in range(100):
            nv["rrule" + str(index)] = rrules[index] if index < len(rrules) else ""
        samba = self.config.get("samba4", {})
        samba_home = samba.get(self.first("samba4", "samba") or "@samba[0]") if samba else None
        shares = []
        for section, data in sorted(samba.items()):
            if data.get(".type") != "sambashare":
                continue
            shares.append("<".join([scalar(data.get("name", "")), scalar(data.get("path", "")),
                                    scalar(data.get("comment", "")), "0" if scalar(data.get("read_only", "1")) != "0" else "1",
                                    "1" if scalar(data.get("browseable", "1")) == "0" else "0"]))
        if samba_home:
            nv.update({"smbd_enable": "1", "smbd_wgroup": scalar(samba_home.get("workgroup", "WORKGROUP")),
                       "smbd_user": scalar(samba_home.get("users", "")), "smbd_passwd": "",
                       "smbd_protocol": {"NT1": "0", "SMB2": "1"}.get(scalar(samba_home.get("server_min_protocol", "")), "2"),
                       "smbd_ifnames": " ".join(samba_home.get("interface", [])) if isinstance(samba_home.get("interface", []), list)
                       else scalar(samba_home.get("interface", "")),
                       "smbd_master": "1" if scalar(samba_home.get("domain_master", "0")) == "1" else "0",
                       "smbd_wins": "0", "smbd_cpage": "", "smbd_custom": "", "smbd_autoshare": "0",
                       "gro_disable": "0", "smbd_shares": ">".join(shares)})
            nv["smbd_enable"] = "0" if scalar(samba_home.get("enabled", "1")) == "0" else ("2" if scalar(samba_home.get("users", "")) else "1")
        else:
            nv.update({"smbd_enable": "0", "smbd_wgroup": "WORKGROUP", "smbd_user": "", "smbd_passwd": "",
                       "smbd_protocol": "0", "smbd_ifnames": "", "smbd_master": "0", "smbd_wins": "0",
                       "smbd_cpage": "", "smbd_custom": "", "smbd_autoshare": "0", "gro_disable": "0",
                       "smbd_shares": ">".join(shares)})
        routes = []
        for _, route in self.sections("network", "route"):
            name = scalar(route.get("interface", ""))
            label = {"lan": "LAN0", "lan1": "LAN1", "lan2": "LAN2", "lan3": "LAN3",
                     "wan": "WAN0"}.get(name)
            if label is None and re.fullmatch(r"wan[2-4]", name):
                label = "WAN" + str(int(name[3:]) - 1)
            if label is None:
                continue
            target = scalar(route.get("target", "0.0.0.0"))
            try:
                network = ipaddress.IPv4Network(target, strict=False)
            except ValueError:
                continue
            destination = "0.0.0.0" if network.prefixlen == 0 else str(network.network_address)
            routes.append("<".join([destination, scalar(route.get("gateway", "0.0.0.0")),
                                    str(network.netmask), scalar(route.get("metric", "0")) or "0",
                                    label, scalar(route.get("name", ""))]))
        nv["routes_static"] = ">".join(routes)
        nv.update({"dhcpc_33": "1", "dhcpc_121": "1", "dr_setting": "0",
                   "dr_lan_rx": "0", "dr_lan_tx": "0", "dr_wan_rx": "0", "dr_wan_tx": "0"})
        scripts = self.config.get("freshtomato", {}).get("scripts", {})
        for field in SCRIPT_FIELDS:
            nv[field] = decode_value(scalar(scripts.get(field, ""))) if scripts.get(field) else ""
        system_section = self.first("system", "system") or "@system[0]"
        log_file = self.get("system", system_section, "log_file", "0")
        log_size = self.get("system", system_section, "log_size", "64")
        try:
            keep = max(1, min(99, int(int(log_size) // 50)))
        except ValueError:
            keep = 1
        nv.update({"log_file": "1" if log_file not in {"", "0"} else "0",
                   "log_file_size": log_size if log_size not in {"", "0"} else "50",
                   "log_file_keep": str(keep),
                   "log_file_custom": "0", "log_file_path": "",
                   "log_dropdups": "0",
                   "log_remote": "1" if self.get("system", system_section, "log_ip") else "0",
                   "log_remoteip": self.get("system", system_section, "log_ip"),
                   "log_remoteport": self.get("system", system_section, "log_port", "514"),
                   "log_min_level": "6",
                   "log_mark": "0", "log_in": "0", "log_out": "0", "log_limit": "0",
                   "log_events": "", "log_wm": "0", "log_wmip": "",
                   "webmon_bkp": "0", "webmon_shrink": "0", "log_wmdmax": "0", "log_wmsmax": "0",
                   "log_wmtype": "0", "webmon_dir": ""})
        for key, value in self.scheduler_state().items():
            nv["sch_" + key] = value
        return nv

    def save(self, fields):
        if self.demo:
            raise Unsupported("这是本地只读预览，配置不会写入计算机")
        with self.lock:
            self.refresh()
            fields = dict(fields)
            for key in COMMAND_KEYS:
                field = "sch_" + key + "_cmd"
                if field in fields:
                    fields[field] = str(fields[field]).replace("\r\n", "\n").replace("\r", "\n")
            current = self.nvram()
            changes = {k: v for k, v in fields.items() if not k.startswith("_") and v != current.get(k, "")}
            simple = {"router_name", "wan_hostname", "wan_domain", "wan_proto", "wan_ipaddr", "wan_netmask",
                      "wan_gateway", "wan_dns", "wan_dns_auto", "wan_mtu", "wan_mtu_enable",
                      "wan_ppp_username", "wan_ppp_passwd", "wan_ppp_service", "lan_ipaddr", "lan_netmask",
                      "lan_proto", "dhcpd_startip", "dhcpd_endip", "dhcp_lease", "ntp_server", "tm_tz", "tm_sel",
                      "dhcpd_static", "dhcpd_slt", "portforward", "tm_dst", "ntp_updates", "ntpd_enable"} | SCHEDULE_FIELDS | DMZ_FIELDS | UPNP_FIELDS | DDNS_FIELDS | ROUTE_FIELDS | SCRIPT_FIELDS | LOG_FIELDS | MAC_FIELDS | SAMBA_FIELDS | IPV6_FIELDS | RRULE_FIELDS | FW_FIELDS | BWL_FIELDS | CT_FIELDS | ADBLOCK_FIELDS | ACCESS_FIELDS | MEDIA_FIELDS | QOS_PAGE_FIELDS | NFS_FIELDS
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
            system_section = system or "@system[0]"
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
            schedule_plan = None
            script_plan = None
            if DMZ_FIELDS & changes.keys():
                enabled = int(integer(nv["dmz_enable"], 0, 1))
                address = ipv4(nv["dmz_ipaddr"]) if enabled else ""
                if enabled and address == "0.0.0.0":
                    raise ValueError("启用 DMZ 时必须填写目标地址")
                sources = []
                for part in re.split(r"[,\s]+", nv["dmz_sip"].strip()):
                    if part:
                        sources.append(str(ipaddress.IPv4Network(part, strict=False)))
                if len(sources) > 16:
                    raise ValueError("DMZ 源地址限制条目过多")
                keep_remote = int(integer(nv["dmz_ra"], 0, 1))
                ui = self.config.get("freshtomato", {}).get("main", {})
                excluded = set()
                if keep_remote:
                    excluded = {22, int(integer(ui.get("http_port", "80"), 1, 65535)),
                                int(integer(ui.get("port", "443"), 1, 65535))}
                existing = [name for name, _ in self.sections("firewall", "redirect") if name.startswith(DMZ_SECTION)]
                for name in existing:
                    delete("firewall", name)
                if enabled:
                    section = DMZ_SECTION + "0"
                    commands.append(f"set firewall.{section}=redirect")
                    for key, value in {"name": "FreshTomato DMZ", "target": "DNAT", "src": "wan",
                                       "dest": "lan", "family": "ipv4", "enabled": "1", "proto": "tcp udp",
                                       "dest_ip": address, "ft_keep_ra": str(keep_remote)}.items():
                        setopt("firewall", section, key, value)
                    for source in sources:
                        commands.append(f"add_list firewall.{section}.src_ip={q(source)}")
                        packages.add("firewall")
                    # No port restriction forwards every port. Keeping remote access leaves
                    # the router's own administration ports out of the redirected range.
                    for value in port_ranges(excluded):
                        commands.append(f"add_list firewall.{section}.src_dport={q(value)}")
                        packages.add("firewall")
            if UPNP_FIELDS & changes.keys():
                flags = int(integer(nv["upnp_enable"], 0, 3))
                secure = int(integer(nv["upnp_secure"], 0, 1))
                if nv.get("upnp_custom", "").strip():
                    raise Unsupported("UPnP 自定义配置尚未移植，未保存")
                bridges = [lan for field, lan in UPNP_BRIDGES
                           if nv.get(field) == "1" and (field == "upnp_lan" or self.config.get("network", {}).get(lan))]
                if flags and not bridges:
                    raise ValueError("启用 UPnP IGD 或 PCP/NAT-PMP 时必须选择至少一个已启用的 LAN")
                if "upnpd" not in self.config:
                    commands.append("set upnpd.config=upnpd")
                    packages.add("upnpd")
                section = self.first("upnpd", "config") or "config"
                for key, value in {"enabled": "1" if flags else "0",
                                   "enable_upnp": "1" if flags & 1 else "0",
                                   "enable_natpmp": "1" if flags & 2 else "0",
                                   "secure_mode": str(secure),
                                   "external_iface": "wan", "upnp_lease_file": "/var/run/miniupnpd.leases",
                                   "upnp_lease_file6": "/var/run/miniupnpd.leases6"}.items():
                    setopt("upnpd", section, key, value)
                delete("upnpd", section, "internal_iface")
                for lan in bridges:
                    commands.append(f"add_list upnpd.{section}.internal_iface={q(lan)}")
                    packages.add("upnpd")
            if DDNS_FIELDS & changes.keys():
                if "ddnsx_custom_if" in changes and nv["ddnsx_custom_if"] not in {"", "br0"}:
                    raise Unsupported("DDNS 自定义取址接口尚未移植，未保存")
                plan = []
                for index in range(4):
                    suffix = str(index)
                    row = nv.get("ddnsx" + suffix, "")
                    ip_source = nv.get("ddnsx" + suffix + "_ip", "wan") or "wan"
                    if not row:
                        plan.append(None)
                        continue
                    parts = row.split("<")
                    if len(parts) != 7:
                        raise ValueError("DDNS 配置格式不正确")
                    provider, identity, domain, wildcard, mx, backup_mx, custom = parts
                    if provider == "":
                        plan.append(None)
                        continue
                    if provider not in DDNS_PROVIDERS and provider != "custom":
                        raise Unsupported("此 DDNS 服务商尚未映射到 OpenWrt：" + provider)
                    service_name, needs_url = DDNS_PROVIDERS.get(provider, (None, True))
                    if provider == "custom":
                        custom = custom.strip()
                        if not re.fullmatch(r"https?://[^\s]+", custom):
                            raise ValueError("自定义 DDNS 更新地址必须是 http(s) URL")
                        if len(custom) > 512:
                            raise ValueError("DDNS 更新地址过长")
                        service_name = "custom"
                    elif needs_url:
                        raise Unsupported("此 DDNS 服务商需要自定义更新地址，尚未支持")
                    if nv.get("ddnsx" + suffix + "_opendns", "0") not in {"", "0"}:
                        raise Unsupported("OpenDNS 用作 DNS 服务器尚未移植，未保存")
                    if wildcard not in {"", "0"} or mx not in {"", "0"} or backup_mx not in {"", "0"}:
                        raise Unsupported("DDNS 通配符/MX 选项尚未移植，未保存")
                    username, _, password = identity.partition(":")
                    domain = hostname(domain.strip()) if domain.strip() else ""
                    if not domain:
                        raise ValueError("启用的 DDNS 必须填写域名")
                    source = ip_source
                    if source.startswith("@") or source.startswith("failover") or source.startswith("custom"):
                        raise Unsupported("DDNS 自定义取址方式尚未移植，未保存")
                    if source not in {"wan", "wan2", "wan3", "wan4"}:
                        raise ValueError("DDNS 取址接口不正确")
                    if source != "wan":
                        raise Unsupported("多 WAN DDNS 尚未移植，未保存")
                    if len(username) > 128 or len(password) > 128:
                        raise ValueError("DDNS 用户名或密码过长")
                    check = nv.get("ddnsx" + suffix + "_cktime", "")
                    interval = integer(check, 5, 99999) if check else "10"
                    plan.append({"service_name": service_name, "domain": domain, "username": username,
                                 "password": password, "interval": interval, "custom": custom
                                 if provider == "custom" else ""})
                if "ddns" not in self.config:
                    commands.append("set ddns.@service[0]=service")
                    packages.add("ddns")
                for index, entry in enumerate(plan):
                    section = "ft_ddns" + str(index + 1)
                    if entry is None:
                        delete("ddns", section)
                        continue
                    commands.append(f"set ddns.{section}=service")
                    packages.add("ddns")
                    options = {"service_name": entry["service_name"], "domain": entry["domain"],
                               "username": entry["username"], "password": entry["password"],
                               "interface": "wan", "ip_source": "interface", "ip_interface": "wan",
                               "check_interval": entry["interval"], "force_interval": entry["interval"],
                               "use_https": "1", "enabled": "1"}
                    if entry["custom"]:
                        options["update_url"] = entry["custom"]
                    for key, value in options.items():
                        if value != "":
                            setopt("ddns", section, key, value)
                        else:
                            delete("ddns", section, key)
            if ROUTE_FIELDS & changes.keys():
                if nv.get("dhcpc_33", "1") != "1" or nv.get("dhcpc_121", "1") != "1":
                    raise Unsupported("从 DHCP 接受无类静态路由（选项 33/121）尚未移植，未保存")
                if nv.get("dr_setting", "0") not in {"", "0"}:
                    raise Unsupported("路由缓存调整尚未移植，未保存")
                rows = []
                seen = set()
                for row in filter(None, nv["routes_static"].split(">")):
                    parts = row.split("<")
                    if len(parts) != 6:
                        raise ValueError("静态路由格式不正确")
                    destination, gateway, netmask, metric, iface, name = parts
                    destination = "0.0.0.0" if destination.strip() in {"", "default"} else destination
                    network = ipaddress.IPv4Network(destination.strip() + "/" + netmask.strip(), strict=False)
                    interface = route_iface(iface)
                    gateway = str(ipaddress.IPv4Address(gateway.strip()))
                    metric = int(integer(metric.strip() or "0", 0, 4294967295))
                    if len(name) > 32:
                        raise ValueError("路由描述不能超过 32 个字符")
                    key = (interface, str(network))
                    if key in seen:
                        raise ValueError("静态路由重复：" + str(network))
                    seen.add(key)
                    rows.append((interface, network, gateway, metric, name))
                if len(rows) > 64:
                    raise ValueError("静态路由条目过多")
                existing = self.sections("network", "route")
                if any(not section.startswith(ROUTE_SECTION) for section, _ in existing):
                    raise Unsupported("存在非本界面创建的静态路由，请先通过 SSH 迁移，避免覆盖额外选项")
                for section, _ in existing:
                    delete("network", section)
                for index, (interface, network, gateway, metric, name) in enumerate(rows):
                    section = ROUTE_SECTION + str(index)
                    commands.append(f"set network.{section}=route")
                    packages.add("network")
                    setopt("network", section, "interface", interface)
                    setopt("network", section, "target", str(network))
                    if gateway != "0.0.0.0":
                        setopt("network", section, "gateway", gateway)
                    if metric:
                        setopt("network", section, "metric", str(metric))
                    if name:
                        setopt("network", section, "name", name)
            if SCRIPT_FIELDS & changes.keys():
                scripts = {}
                for field in SCRIPT_FIELDS:
                    value = (nv.get(field) or "").replace("\r\n", "\n").replace("\r", "\n")
                    limit = SCRIPT_LIMITS.get(field, SCRIPT_DEFAULT_LIMIT)
                    if len(value.encode("utf-8")) > limit:
                        raise ValueError("脚本超过长度上限：" + field)
                    if "\x00" in value:
                        raise ValueError("脚本不能包含 NUL 字符")
                    if value.strip() and os.name != "nt" and shutil.which("sh"):
                        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".sh", delete=False) as handle:
                            handle.write(value)
                            temp_name = handle.name
                        try:
                            run(["sh", "-n", temp_name])
                        except subprocess.CalledProcessError:
                            raise ValueError("脚本语法检查失败：" + field)
                        finally:
                            os.unlink(temp_name)
                    scripts[field] = value
                if "freshtomato" not in self.config:
                    commands.append("set freshtomato.main=ui")
                    packages.add("freshtomato")
                if "scripts" not in self.config.get("freshtomato", {}):
                    commands.append("set freshtomato.scripts=scripts")
                    packages.add("freshtomato")
                for field in SCRIPT_FIELDS:
                    if field in changes:
                        if scripts[field]:
                            setopt("freshtomato", "scripts", field, encode_value(scripts[field]))
                        else:
                            delete("freshtomato", "scripts", field)
                script_plan = scripts
            if IPV6_FIELDS & changes.keys():
                service = (nv.get("ipv6_service") or "").strip()
                if service not in {"", "native-pd", "native"}:
                    raise Unsupported("此 IPv6 服务类型尚未移植（仅支持 DHCPv6-PD 与静态 IPv6），未保存")
                if (nv.get("ipv6_isp_opt") or "0") != "0" or (nv.get("ipv6_llremote_custom") or "").strip():
                    raise Unsupported("IPv6 ISP 自定义选项尚未移植，未保存")
                if (nv.get("ipv6_rapid_commit") or "0") not in {"", "0"}:
                    raise Unsupported("DHCPv6 快速提交尚未移植，未保存")
                if (nv.get("ipv6_pdonly") or "0") not in {"", "0"}:
                    raise Unsupported("仅请求前缀委派（PD only）尚未移植，未保存")
                if (nv.get("ipv6_pd_norelease") or "0") not in {"", "0"}:
                    raise Unsupported("禁止释放 PD 尚未移植，未保存")
                if (nv.get("ipv6_duid_type") or "3") != "3" or (nv.get("ipv6_ia_na_id") or "0") not in {"", "0"} \
                        or (nv.get("ipv6_ia_pd_id") or "0") not in {"", "0"}:
                    raise Unsupported("自定义 DUID/IA 标识尚未移植，未保存")
                if (nv.get("ipv6_rtr_addr") or "").strip():
                    raise Unsupported("自定义路由通告地址尚未移植，未保存")
                dns = [part for part in re.split(r"[,\s]+", nv.get("ipv6_dns", "")) if part]
                for value in dns:
                    try:
                        ipaddress.IPv6Address(value)
                    except ValueError:
                        raise ValueError("IPv6 DNS 地址不正确：" + value)
                if len(dns) > 3:
                    raise ValueError("IPv6 DNS 最多 3 个")
                lan_flag = int(integer(nv.get("ipv6_vlan", "0") or "0", 0, 1))
                network = self.config.setdefault("network", {})
                ipv6 = network.get("wan6", {})
                if service == "":
                    if ipv6:
                        if scalar(ipv6.get("proto", "")) not in {"dhcpv6", "static", "none"}:
                            raise Unsupported("WAN6 由其他服务管理，不能从此界面禁用")
                        for name in [name for name, data in self.sections("network", "interface")
                                     if scalar(data.get("proto", "")) in {"dhcpv6", "static"} and name != "lan"]:
                            if name == "wan6":
                                setopt("network", name, "proto", "none")
                        delete("network", "wan6")
                elif service == "native-pd":
                    if ipv6.get("proto") not in {None, "dhcpv6"}:
                        raise Unsupported("WAN6 已由其他协议管理，不能改为 DHCPv6")
                    if "wan6" not in network:
                        commands.append("set network.wan6=interface")
                        packages.add("network")
                    setopt("network", "wan6", "proto", "dhcpv6")
                    setopt("network", "wan6", "device", "@wan")
                    setopt("network", "wan6", "reqaddress", "try")
                    setopt("network", "wan6", "reqprefix", "auto")
                    if dns:
                        delete("network", "wan6", "dns")
                        for value in dns:
                            commands.append("add_list network.wan6.dns=" + q(value))
                            packages.add("network")
                else:
                    address = (nv.get("ipv6_wan_addr") or "").strip()
                    length = int(integer(nv.get("ipv6_prefix_len_wan", "64") or "64", 1, 128))
                    gateway = (nv.get("ipv6_isp_gw") or "").strip()
                    if not address:
                        raise ValueError("静态 IPv6 必须填写 WAN 地址")
                    interface = ipaddress.IPv6Interface(address + "/" + str(length))
                    if interface.ip.is_link_local and not gateway:
                        raise ValueError("链路本地地址必须同时提供网关")
                    if "wan6" not in network:
                        commands.append("set network.wan6=interface")
                        packages.add("network")
                    setopt("network", "wan6", "proto", "static")
                    setopt("network", "wan6", "device", "@wan")
                    setopt("network", "wan6", "ip6addr", str(interface))
                    if gateway:
                        if not ipaddress.IPv6Address(gateway).is_link_local:
                            raise ValueError("静态 IPv6 网关应为链路本地地址")
                        setopt("network", "wan6", "ip6gw", gateway)
                    if dns:
                        delete("network", "wan6", "dns")
                        for value in dns:
                            commands.append("add_list network.wan6.dns=" + q(value))
                            packages.add("network")
                dhcp = self.config.setdefault("dhcp", {})
                lan6 = dhcp.get("lan") or {}
                if service:
                    if not lan6:
                        commands.append("set dhcp.lan=dhcp")
                    setopt("dhcp", "lan", "ra", "server" if lan_flag else "disabled")
                    setopt("dhcp", "lan", "dhcpv6", "server" if lan_flag else "disabled")
                    setopt("dhcp", "lan", "ndp", "relay" if lan_flag else "disabled")
                    packages.add("dhcp")
            if NFS_FIELDS & changes.keys():
                if (nv.get("nfs_enable_v2", "0") or "0") not in {"", "0"}:
                    raise Unsupported("NFSv2 兼容支持尚未移植，未保存")
                enabled = int(integer(nv.get("nfs_enable", "0") or "0", 0, 1))
                shares = []
                seen = set()
                for row in filter(None, (nv.get("nfs_exports") or "").split(">")):
                    parts = row.split("<")
                    if len(parts) != 6:
                        raise ValueError("NFS 导出行格式不正确")
                    path, clients, access, sync, subtree, extra = parts
                    path = path.strip()
                    if not re.fullmatch(r"/[A-Za-z0-9_./ -]{1,120}", path):
                        raise ValueError("NFS 目录必须是绝对路径")
                    if path in seen:
                        raise ValueError("NFS 目录重复：" + path)
                    seen.add(path)
                    client_list = []
                    for item in clients.replace(",", " ").split():
                        if item in {"*", "everyone"}:
                            client_list.append("*")
                            continue
                        try:
                            client_list.append(str(ipaddress.IPv4Network(item, strict=False)))
                        except ValueError:
                            raise ValueError("NFS 客户端必须是 IPv4 或子网：" + item)
                    if not client_list:
                        raise ValueError("NFS 导出行必须填写客户端")
                    if access not in {"rw", "ro"}:
                        raise ValueError("NFS 访问方式不正确")
                    if sync not in {"sync", "async"}:
                        raise ValueError("NFS 同步方式不正确")
                    if subtree not in {"subtree_check", "no_subtree_check"}:
                        raise ValueError("NFS 子树检查选项不正确")
                    options = [access, sync, subtree]
                    for item in extra.replace(",", " ").split():
                        if item in {"root_squash", "no_root_squash", "all_squash", "no_all_squash",
                                    "insecure", "secure", "no_wdelay", "wdelay", "nohide", "hide",
                                    "crossmnt", "no_crossmnt"}:
                            options.append(item)
                        elif item:
                            raise ValueError("NFS 附加选项不支持：" + item)
                    shares.append((path, client_list, options))
                if len(shares) > 32:
                    raise ValueError("NFS 导出条目过多")
                existing = [(name, data) for name, data in self.sections("nfsd", "share")]
                if any(not name.startswith(NFS_SECTION) for name, _ in existing):
                    raise Unsupported("存在非本界面创建的 NFS 导出，请先通过 SSH 迁移，避免覆盖额外选项")
                if "nfsd" not in self.config:
                    commands.append("set nfsd.global=nfsd")
                    packages.add("nfsd")
                setopt("nfsd", "global", "enabled", str(enabled))
                for name, _ in existing:
                    delete("nfsd", name)
                for index, (path, clients, options) in enumerate(shares):
                    section = NFS_SECTION + str(index)
                    commands.append("set nfsd." + section + "=share")
                    packages.add("nfsd")
                    setopt("nfsd", section, "path", path)
                    for client in clients:
                        commands.append("add_list nfsd." + section + ".clients=" + q(client))
                        packages.add("nfsd")
                    for option in options:
                        commands.append("add_list nfsd." + section + ".options=" + q(option))
                        packages.add("nfsd")
            if QOS_PAGE_FIELDS & changes.keys():
                from qos_rules import qos_state, render_qos
                wan_device = self.get("network", "wan", "device", "") or (
                    self.interface_status("wan").get("l3_device") or "eth1")
                state = qos_state(nv, wan_device)
                if "qos" not in self.config.get("freshtomato", {}):
                    commands.append("set freshtomato.qos=qos")
                    packages.add("freshtomato")
                setopt("freshtomato", "qos", "enabled", str(state["enabled"]))
                setopt("freshtomato", "qos", "obw", str(state["obw"]))
                setopt("freshtomato", "qos", "ibw", str(state["ibw"]))
                setopt("freshtomato", "qos", "classnames", state["classnames"])
                setopt("freshtomato", "qos", "orates", state["orates"])
                setopt("freshtomato", "qos", "irates", state["irates"])
                setopt("freshtomato", "qos", "default_class", str(state["default"]))
                setopt("freshtomato", "qos", "leaf", "3" if state["leaf"] == "pfifo" else "0")
                script_path = self.root / QOS_SCRIPT_PATH
                script_path.parent.mkdir(parents=True, exist_ok=True)
                body = render_qos(state) if state["enabled"] else ""
                if body:
                    data = body.encode("utf-8")
                    if not script_path.exists() or script_path.read_bytes() != data:
                        atomic_write(script_path, data, 0o755)
                    elif os.name != "nt":
                        os.chmod(script_path, 0o755)
                elif script_path.exists():
                    script_path.unlink()
                if os.name != "nt" and state["enabled"] and Path("/etc/freshtomato/qos.sh").exists():
                    try:
                        run(["/etc/freshtomato/qos.sh"], timeout=60)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if MEDIA_FIELDS & changes.keys():
                enabled = int(integer(nv.get("ms_enable", "0") or "0", 0, 1))
                for field, label in (("ms_tivo", "TiVo 支持"), ("ms_stdlna", "严格 DLNA")):
                    if nv.get(field, "0") == "1":
                        raise Unsupported("媒体服务器选项尚未移植：" + label)
                if (nv.get("ms_custom") or "").strip():
                    raise Unsupported("媒体服务器自定义配置尚未移植，未保存")
                port = int(integer(nv.get("ms_port", "8200") or "8200", 1, 65535))
                interfaces = [value for value in (nv.get("ms_ifname") or "").split(",") if value]
                for value in interfaces:
                    if not re.fullmatch(r"br[0-3]|lan[0-3]?", value):
                        raise ValueError("媒体服务器绑定接口不正确")
                directories = []
                for row in filter(None, (nv.get("ms_dirs") or "").split(">")):
                    parts = row.split("<")
                    if len(parts) != 2:
                        raise ValueError("媒体目录格式不正确")
                    path, kind = parts
                    path = path.strip()
                    if not re.fullmatch(r"/[^\x00-\x1f]{0,255}", path):
                        raise ValueError("媒体目录必须是绝对路径")
                    if kind not in MEDIA_TYPES:
                        raise ValueError("媒体类型不正确：" + kind)
                    directories.append((path, kind))
                if len(directories) > 50:
                    raise ValueError("媒体目录过多")
                dbdir = (nv.get("ms_dbdir") or "").strip()
                if dbdir and not re.fullmatch(r"/[A-Za-z0-9_./-]{1,120}", dbdir):
                    raise ValueError("数据库目录不合法")
                if "minidlna" not in self.config:
                    commands.append("set minidlna.config=minidlna")
                    packages.add("minidlna")
                section = self.first("minidlna", "minidlna") or "config"
                setopt("minidlna", section, "enabled", str(enabled))
                setopt("minidlna", section, "port", str(port))
                setopt("minidlna", section, "friendly_name", nv.get("router_name", "") or "OpenWrt")
                setopt("minidlna", section, "inotify", "1" if nv.get("ms_autoscan", "0") == "1" else "0")
                setopt("minidlna", section, "root_container", ".")
                if dbdir:
                    setopt("minidlna", section, "db_dir", dbdir)
                else:
                    delete("minidlna", section, "db_dir")
                delete("minidlna", section, "interface")
                for value in interfaces:
                    commands.append("add_list minidlna." + section + ".interface=" + q(value))
                    packages.add("minidlna")
                delete("minidlna", section, "media_dir")
                for path, kind in directories:
                    value = (kind + "," + path) if kind else path
                    commands.append("add_list minidlna." + section + ".media_dir=" + q(value))
                    packages.add("minidlna")
            if ACCESS_FIELDS & changes.keys():
                if nv.get("https_enable", "1") != "1":
                    raise Unsupported("本界面必须保留 HTTPS 管理入口，不能关闭；请改端口或从 SSH 调整")
                if nv.get("http_enable") not in {"0", "1"}:
                    raise ValueError("HTTP 开关值不正确")
                for field, label in (("sshd_forwarding", "SSH 端口转发"), ("sshd_motd", "SSH MOTD")):
                    if nv.get(field, "0") == "1" and nv.get(field) != scalar(self.config.get("freshtomato", {}).get("ui", {}).get(field, "0")):
                        raise Unsupported("SSH 选项尚未移植：" + label)
                https_port = int(integer(nv.get("https_lanport", "443"), 1, 65535))
                http_port = int(integer(nv.get("http_lanport", "80"), 1, 65535))
                if https_port == http_port:
                    raise ValueError("HTTP 与 HTTPS 端口不能相同")
                if http_port == https_port:
                    raise ValueError("HTTP 与 HTTPS 端口不能相同")
                ui_section = "main"
                if nv.get("http_enable") == "0":
                    setopt("freshtomato", ui_section, "http_port", "")
                else:
                    setopt("freshtomato", ui_section, "http_port", str(http_port))
                setopt("freshtomato", ui_section, "port", str(https_port))
                packages.add("freshtomato")
                ssh_on = nv.get("sshd_eas", "1") == "1"
                ssh_port = int(integer(nv.get("sshd_port", "22"), 1, 65535))
                dropbear = self.root / "etc/config/dropbear"
                dropbear.parent.mkdir(parents=True, exist_ok=True)
                lines = ["config dropbear"]
                if not ssh_on:
                    lines.append("\toption enable '0'")
                else:
                    lines.append("\toption PasswordAuth '" + ("on" if nv.get("sshd_pass", "1") == "1" else "off") + "'")
                    lines.append("\toption RootPasswordAuth 'on'")
                    lines.append("\toption Port '" + str(ssh_port) + "'")
                    if nv.get("sshd_remote", "0") == "1":
                        lines.append("\toption Interface 'wan'")
                data = ("\n".join(lines) + "\n").encode("utf-8")
                if not dropbear.exists() or dropbear.read_bytes() != data:
                    atomic_write(dropbear, data, 0o600)
                if os.name != "nt" and Path("/etc/init.d/dropbear").exists():
                    try:
                        run(["/etc/init.d/dropbear", "restart" if ssh_on else "stop"], timeout=30)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if ADBLOCK_FIELDS & changes.keys():
                enabled = int(integer(nv.get("adblock_enable", "0") or "0", 0, 1))
                path = (nv.get("adblock_path") or "").strip().rstrip("/")
                if path and not re.fullmatch(r"/[A-Za-z0-9_./-]{1,120}", path):
                    raise ValueError("广告过滤存储路径不合法")
                if path and not path.startswith(("/mnt/", "/tmp/", "/etc/", "/overlay/")):
                    raise Unsupported("广告过滤路径必须位于 /mnt、/tmp、/etc 或 /overlay 下")
                limit = int(integer(nv.get("adblock_limit", "0") or "0", 0, 64 * 1024 * 1024))
                entries = []
                seen = set()
                for row in filter(None, (nv.get("adblock_blacklist") or "").split(">")):
                    parts = row.split("<")
                    if len(parts) != 3:
                        raise ValueError("广告过滤列表格式不正确")
                    active, url, description = parts
                    if active not in {"1", "0", ""}:
                        active = "1"
                    url = url.strip()
                    if not url:
                        continue
                    if not re.fullmatch(r"https?://[^\s<>\"'`]{4,200}", url):
                        raise ValueError("广告过滤列表必须是 http(s) URL：" + url)
                    if url in seen:
                        raise ValueError("广告过滤列表重复：" + url)
                    seen.add(url)
                    if len(description) > 40:
                        raise ValueError("广告过滤列表描述过长")
                    if active != "1":
                        continue
                    entries.append((url, description))
                if len(entries) > 40:
                    raise ValueError("广告过滤列表过多")
                whitelist = []
                for domain in re.split(r"[\s,]+", nv.get("adblock_whitelist", "")):
                    domain = domain.strip()
                    if not domain:
                        continue
                    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}", domain):
                        raise ValueError("广告过滤白名单域名不合法：" + domain)
                    whitelist.append(domain)
                if len(whitelist) > 500:
                    raise ValueError("广告过滤白名单过多")
                custom = (nv.get("adblock_blacklist_custom") or "").strip()
                if custom and not re.fullmatch(r"[/A-Za-z0-9_.-]{1,120}", custom):
                    raise Unsupported("广告过滤自定义列表文件路径尚未移植，未保存")
                if "adblock" not in self.config.get("freshtomato", {}):
                    commands.append("set freshtomato.adblock=adblock")
                    packages.add("freshtomato")
                for index in range(48):
                    delete("freshtomato", "adblock", "list" + str(index))
                setopt("freshtomato", "adblock", "enabled", str(enabled))
                setopt("freshtomato", "adblock", "path", path)
                setopt("freshtomato", "adblock", "limit", str(limit))
                setopt("freshtomato", "adblock", "logs", "1" if nv.get("adblock_logs", "0") == "1" else "0")
                setopt("freshtomato", "adblock", "whitelist", " ".join(whitelist))
                for index, (url, description) in enumerate(entries):
                    row = "<".join(["1", url, description])
                    setopt("freshtomato", "adblock", "list" + str(index), encode_value(row))
                script = adblock_script(entries if enabled else [], whitelist if enabled else [],
                                        path, limit if enabled else 0, False)
                script_path = self.root / ADBLOCK_SCRIPT
                script_path.parent.mkdir(parents=True, exist_ok=True)
                if not script_path.exists() or script_path.read_bytes() != script.encode("utf-8"):
                    atomic_write(script_path, script.encode("utf-8"), 0o755)
                elif os.name != "nt":
                    os.chmod(script_path, 0o755)
                if os.name != "nt" and enabled and Path("/etc/freshtomato/adblock.sh").exists():
                    try:
                        run(["/etc/freshtomato/adblock.sh"], timeout=90)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if CT_FIELDS & changes.keys():
                for field, label in (("nf_l7in", "Layer7 过滤"), ("nf_sip", "SIP 连接跟踪辅助"),
                                     ("nf_rtsp", "RTSP 辅助"), ("nf_pptp", "PPTP 辅助"),
                                     ("nf_h323", "H.323 辅助"), ("nf_ftp", "FTP 辅助"),
                                     ("fw_nat_tuning", "NAT 调优")):
                    if nv.get(field, "0") not in {"", "0"}:
                        raise Unsupported("连接跟踪选项尚未移植：" + label)
                if (nv.get("ipsec_pass") or "0") not in {"", "0"}:
                    raise Unsupported("IPSec 直通尚未移植，未保存")
                if (nv.get("nf_ttl") or "").strip():
                    raise Unsupported("TTL 调整尚未移植，未保存")
                lines = []
                tcp_slots = (nv.get("ct_tcp_timeout") or "").split()
                if len(tcp_slots) != 10:
                    raise ValueError("TCP 超时格式不正确")
                for key, raw in zip(CT_TCP_SLOTS, tcp_slots[1:9]):
                    if raw.strip():
                        lines.append(key + "=" + integer(raw, 1, 86400))
                udp_slots = (nv.get("ct_udp_timeout") or "").split()
                if len(udp_slots) != 2:
                    raise ValueError("UDP 超时格式不正确")
                lines.append("nf_conntrack_udp_timeout=" + integer(udp_slots[0], 1, 86400))
                lines.append("nf_conntrack_udp_timeout_stream=" + integer(udp_slots[1], 1, 86400))
                other = (nv.get("ct_timeout") or "").split()
                if len(other) != 2:
                    raise ValueError("其他超时格式不正确")
                lines.append("nf_conntrack_generic_timeout=" + integer(other[0], 1, 86400))
                lines.append("nf_conntrack_icmp_timeout=" + integer(other[1], 1, 86400))
                lines.append("nf_conntrack_max=" + integer(nv.get("ct_max", "4096"), 128, 300000))
                lines.append("nf_conntrack_buckets=" + integer(nv.get("ct_hashsize", "1023"), 128, 1048576))
                path = self.root / CT_SYSCTL
                data = ("\n".join(lines) + "\n").encode("utf-8")
                if not path.exists() or path.read_bytes() != data:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    atomic_write(path, data, 0o644)
                if os.name != "nt" and shutil.which("sysctl"):
                    for line in lines:
                        try:
                            run(["sysctl", "-w", line], timeout=10)
                        except (OSError, subprocess.SubprocessError):
                            pass
                packages.add("system")
            if BWL_FIELDS & changes.keys():
                enabled = int(integer(nv.get("bwl_enable", "0") or "0", 0, 1))
                for field in ("bwl_lan1_enable", "bwl_lan2_enable", "bwl_lan3_enable"):
                    if nv.get(field, "0") not in {"", "0"}:
                        raise Unsupported("只支持对 LAN0（br0）限速，其他桥尚未移植")
                rules = []
                for row in filter(None, (nv.get("bwl_rules") or "").split(">")):
                    parts = row.split("<")
                    if len(parts) == 8:
                        parts = ["1"] + parts + [""]
                    if len(parts) != 10:
                        raise ValueError("带宽限制规则格式不正确")
                    active, target, dl_rate, dl_ceil, ul_rate, ul_ceil, priority, tcp, udp, desc = parts
                    active = int(integer(active or "0", 0, 1))
                    if not active:
                        continue
                    target = target.strip()
                    kind = "mac" if re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", target) else "ip"
                    if kind == "ip":
                        try:
                            network = ipaddress.IPv4Network(target, strict=False)
                        except ValueError:
                            raise ValueError("带宽限制目标不是有效的 IP 或 MAC：" + target)
                        if ":" in target or "-" in target:
                            raise ValueError("带宽限制暂不支持 IP 范围：" + target)
                        target = str(network)
                    values = []
                    for label, value in (("下行速率", dl_rate), ("下行上限", dl_ceil),
                                         ("上行速率", ul_rate), ("上行上限", ul_ceil)):
                        if value.strip():
                            values.append(int(integer(value, 8, 1048576)))
                        else:
                            values.append(0)
                    if not any(values):
                        raise ValueError("带宽限制规则必须至少设置一个速率")
                    if values[0] and values[1] and values[0] > values[1]:
                        raise ValueError("下行速率不能大于下行上限")
                    if values[2] and values[3] and values[2] > values[3]:
                        raise ValueError("上行速率不能大于上行上限")
                    if int(integer(tcp or "0", 0, 999)) or int(integer(udp or "0", 0, 999)):
                        raise Unsupported("带宽限制的 TCP/UDP 连接数限制尚未移植，未保存")
                    rules.append({"kind": kind, "target": target,
                                  "dl_rate": values[0] or values[1], "dl_ceil": values[1] or values[0],
                                  "ul_rate": values[2] or values[3], "ul_ceil": values[3] or values[2],
                                  "download": bool(values[0] or values[1]),
                                  "upload": bool(values[2] or values[3]),
                                  "desc": desc[:32]})
                if len(rules) > 32:
                    raise ValueError("带宽限制规则过多")
                if "bwlimit" not in self.config.get("freshtomato", {}):
                    commands.append("set freshtomato.bwlimit=bwlimit")
                    packages.add("freshtomato")
                if nv.get("bwl_lan_enable", "1") not in {"", "0", "1"}:
                    raise ValueError("带宽限制的 LAN 开关值不正确")
                for index in range(32):
                    delete("freshtomato", "bwlimit", "rule" + str(index))
                setopt("freshtomato", "bwlimit", "enabled", str(enabled))
                setopt("freshtomato", "bwlimit", "lan_enable", nv.get("bwl_lan_enable", "1") or "1")
                for index, rule in enumerate(rules):
                    row = "<".join(["1", rule["target"], str(rule["dl_rate"] or ""), str(rule["dl_ceil"] or ""),
                                    str(rule["ul_rate"] or ""), str(rule["ul_ceil"] or ""),
                                    "2", "0", "0", rule["desc"]])
                    setopt("freshtomato", "bwlimit", "rule" + str(index), encode_value(row))
                script_path = self.root / BWL_SCRIPT
                script_path.parent.mkdir(parents=True, exist_ok=True)
                body = bwlimit_script(rules if enabled else [])
                if not script_path.exists() or script_path.read_bytes() != body.encode("utf-8"):
                    atomic_write(script_path, body.encode("utf-8"), 0o755)
                elif os.name != "nt":
                    os.chmod(script_path, 0o755)
                if os.name != "nt" and Path("/etc/freshtomato/bwlimit.sh").exists():
                    try:
                        run(["/etc/freshtomato/bwlimit.sh", "apply"], timeout=40)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if FW_FIELDS & changes.keys():
                for field, label in (("block_wan_limit", "ICMP 限速"), ("force_igmpv2", "强制 IGMPv2"),
                                     ("multicast_pass", "组播直通"), ("multicast_quickleave", "组播快速离开"),
                                     ("udpxy_enable", "Udpxy"), ("udpxy_stats", "Udpxy 状态页"),
                                     ("wan_dhcp_pass", "WAN DHCP 直通"), ("fw_blackhole", "黑洞路由"),
                                     ("DSCP_fix_enable", "DSCP 修复"), ("ne_snat", "SNAT 快速路径"),
                                     ("fw_strict_input", "严格输入策略")):
                    if nv.get(field, "0") not in {"", "0"}:
                        raise Unsupported("防火墙选项尚未移植：" + label)
                if (nv.get("multicast_custom", "") or "").strip():
                    raise Unsupported("组播自定义配置尚未移植，未保存")
                allow_ping = nv.get("block_wan", "1") in {"", "0"}
                syncookies = nv.get("ne_syncookies", "0") == "1"
                existing = [(name, data) for name, data in self.sections("firewall", "rule")
                            if name == FW_PING_SECTION]
                for name, _ in existing:
                    delete("firewall", name)
                if allow_ping:
                    commands.append("set firewall." + FW_PING_SECTION + "=rule")
                    packages.add("firewall")
                    for key, value in {"name": "允许 WAN Ping", "src": "wan", "dest": "device",
                                       "proto": "icmp", "icmp_type": "echo-request", "target": "ACCEPT",
                                       "family": "ipv4", "enabled": "1"}.items():
                        setopt("firewall", FW_PING_SECTION, key, value)
                sysctl_lines = []
                if syncookies:
                    sysctl_lines.append("net.ipv4.tcp_syncookies=1")
                sysctl_path = self.root / SYSCTL_PATH
                if sysctl_lines:
                    data = ("\n".join(sorted(sysctl_lines)) + "\n").encode("utf-8")
                    if not sysctl_path.exists() or sysctl_path.read_bytes() != data:
                        sysctl_path.parent.mkdir(parents=True, exist_ok=True)
                        atomic_write(sysctl_path, data, 0o644)
                    if os.name != "nt":
                        run(["sysctl", "-w", "net.ipv4.tcp_syncookies=1"])
                elif sysctl_path.exists():
                    sysctl_path.unlink()
                packages.add("firewall")
            if RRULE_FIELDS & changes.keys():
                rules = []
                for index in range(100):
                    field = "rrule" + str(index)
                    raw = (nv.get(field) or "").strip()
                    if not raw:
                        continue
                    parsed = parse_rrule(raw)
                    parsed["index"] = index
                    rules.append(parsed)
                if len(rules) > 50:
                    raise ValueError("访问限制规则过多")
                existing = [name for name, data in self.sections("firewall", "rule")
                            if name.startswith(RRULE_PREFIX)]
                for name in existing:
                    delete("firewall", name)
                for parsed in rules:
                    if not parsed["enabled"]:
                        continue
                    base = RRULE_PREFIX + str(parsed["index"]) + "_"
                    counter = 0
                    windows = []
                    if parsed["begin"] == -1:
                        windows.append((None, None))
                    elif parsed["begin"] <= parsed["end"]:
                        windows.append((parsed["begin"], parsed["end"]))
                    else:
                        windows.append((parsed["begin"], 1439))
                        windows.append((0, parsed["end"]))
                    weekdays = ",".join(str(day) for day in range(7) if parsed["days"] & (1 << day))
                    for target_type, target_value, include in parsed["targets"]:
                        entries = parsed["entries"] or [(-2, "a", "", 0, "")]
                        for protocol, direction, ports, addr_type, address in entries:
                            for begin, end in windows:
                                if not include:
                                    # Exclusion list: a REJECT rule per excluded target keeps
                                    # everything else reachable, so skip it here and rely on
                                    # the default-allow approach below.
                                    continue
                                section = base + str(counter)
                                counter += 1
                                commands.append("set firewall." + section + "=rule")
                                packages.add("firewall")
                                if parsed["desc"]:
                                    setopt("firewall", section, "name", parsed["desc"])
                                options = {"src": "lan", "dest": "wan", "target": "REJECT",
                                           "enabled": "1", "family": "ipv4"}
                                if protocol == -2:
                                    pass
                                elif protocol == -1:
                                    options["proto"] = "tcp udp"
                                else:
                                    options["proto"] = str(protocol)
                                if ports:
                                    if direction in {"d", "x"}:
                                        options["dest_port"] = ports
                                    if direction in {"s", "x"}:
                                        options["src_port"] = ports
                                if target_type == "mac":
                                    options["src_mac"] = target_value
                                elif addr_type in {1, 2} and address:
                                    options["dest_ip"] = address
                                setopt("firewall", section, "name", options.pop("name", "访问限制"))
                                for key, value in options.items():
                                    if value:
                                        setopt("firewall", section, key, value)
                                if weekdays:
                                    setopt("firewall", section, "weekdays", weekdays)
                                if begin is not None:
                                    setopt("firewall", section, "start_time", "%02d:%02d:00" % (begin // 60, begin % 60))
                                    setopt("firewall", section, "stop_time", "%02d:%02d:00" % (end // 60, end % 60))
                                if target_type == "ip":
                                    setopt("firewall", section, "src_ip", target_value)
            if SAMBA_FIELDS & changes.keys():
                mode = integer(nv["smbd_enable"], 0, 2)
                if nv.get("smbd_custom", "").strip():
                    raise Unsupported("Samba 自定义配置尚未移植，未保存")
                if nv.get("smbd_autoshare", "0") not in {"", "0"}:
                    raise Unsupported("自动共享 USB 分区尚未移植，未保存")
                shares = []
                interfaces = []
                workgroup = "WORKGROUP"
                user = ""
                if mode != "0":
                    seen = set()
                    for row in filter(None, nv.get("smbd_shares", "").split(">")):
                        parts = row.split("<")
                        if len(parts) != 5:
                            raise ValueError("Samba 共享格式不正确")
                        name, path, description, access, hidden = parts
                        name = name.strip()
                        if not re.fullmatch(r"[A-Za-z0-9_$ \-]{1,32}", name):
                            raise ValueError("共享名称不合法")
                        if name.lower() in seen:
                            raise ValueError("共享名称重复：" + name)
                        seen.add(name.lower())
                        if not re.fullmatch(r"/[^\x00-\x1f]{0,255}", path.strip()):
                            raise ValueError("共享目录必须是绝对路径")
                        if len(description) > 64:
                            raise ValueError("共享描述过长")
                        access = integer(access or "0", 0, 1)
                        hidden = integer(hidden or "0", 0, 1)
                        shares.append((name, path.strip(), description, access, hidden))
                    if len(shares) > 50:
                        raise ValueError("Samba 共享条目过多")
                    interfaces = nv.get("smbd_ifnames", "").split()
                    for value in interfaces:
                        if not re.fullmatch(r"br[0-3]|lan[0-3]?", value):
                            raise ValueError("Samba 绑定接口不正确")
                    workgroup = (nv.get("smbd_wgroup") or "WORKGROUP").strip() or "WORKGROUP"
                    if not re.fullmatch(r"[A-Za-z0-9_ \-]{1,15}", workgroup):
                        raise ValueError("工作组名称不合法")
                    user = (nv.get("smbd_user") or "").strip()
                    if mode == "2":
                        if not user or not nv.get("smbd_passwd"):
                            raise ValueError("启用 Samba 认证时必须设置用户名和密码")
                        if user.lower() == "root":
                            raise ValueError("不能使用 root 作为 Samba 用户名")
                        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,50}", user):
                            raise ValueError("Samba 用户名不合法")
                existing = self.sections("samba4", "sambashare")
                if any(not section.startswith(SAMBA_SECTION) for section, _ in existing):
                    raise Unsupported("存在非本界面创建的 Samba 共享，请先通过 SSH 迁移，避免覆盖额外选项")
                if "samba4" not in self.config:
                    commands.append("set samba4.@samba[0]=samba")
                    packages.add("samba4")
                section = self.first("samba4", "samba") or "@samba[0]"
                setopt("samba4", section, "enabled", "1" if mode != "0" else "0")
                if mode == "0":
                    delete("samba4", section, "interface")
                    delete("samba4", section, "users")
                else:
                    if interfaces:
                        setopt("samba4", section, "interface", " ".join(interfaces))
                    else:
                        delete("samba4", section, "interface")
                    setopt("samba4", section, "workgroup", workgroup)
                    setopt("samba4", section, "description", nv.get("router_name", "") or "OpenWrt")
                    setopt("samba4", section, "homes", "0")
                    protocol = integer(nv.get("smbd_protocol", "0"), 0, 2)
                    setopt("samba4", section, "server_min_protocol", {"0": "NT1", "1": "SMB2", "2": "NT1"}[protocol])
                    if protocol == "1":
                        setopt("samba4", section, "server_max_protocol", "SMB2")
                    if nv.get("smbd_master", "0") == "1":
                        setopt("samba4", section, "domain_master", "1")
                    else:
                        delete("samba4", section, "domain_master")
                    if mode == "2":
                        setopt("samba4", section, "users", user)
                    else:
                        delete("samba4", section, "users")
                for name, _ in existing:
                    delete("samba4", name)
                for index, (name, path, description, access, hidden) in enumerate(shares):
                    share = SAMBA_SECTION + str(index)
                    commands.append(f"set samba4.{share}=sambashare")
                    packages.add("samba4")
                    setopt("samba4", share, "name", name)
                    setopt("samba4", share, "path", path)
                    setopt("samba4", share, "read_only", "1" if access == "0" else "0")
                    setopt("samba4", share, "guest_ok", "1" if mode == "1" else "0")
                    setopt("samba4", share, "create_mask", "0644")
                    setopt("samba4", share, "dir_mask", "0755")
                    if hidden == "1":
                        setopt("samba4", share, "browseable", "0")
                    if description:
                        setopt("samba4", share, "comment", description)
            if MAC_FIELDS & changes.keys():
                # Wireless MACs never reach us on x86; only the WAN override is meaningful.
                for field in ("wl0_hwaddr", "wl1_hwaddr", "wl2_hwaddr"):
                    if nv.get(field) and field in changes:
                        raise Unsupported("此目标没有无线接口，不能设置无线 MAC")
                want = (nv.get("wan_mac") or "").strip()
                device_section = "wan"
                device = self.get("network", "wan", "device", "")
                for name, data in self.sections("network", "device"):
                    if data.get("name") == device:
                        device_section = name
                if want and want.lower() != scalar(nv.get("wan_hwaddr", "")).lower():
                    if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", want):
                        raise ValueError("MAC 地址格式不正确")
                    if int(want[:2], 16) & 1:
                        raise ValueError("不能使用组播 MAC 地址")
                    setopt("network", device_section, "macaddr", want.lower())
                elif not want:
                    delete("network", device_section, "macaddr")
                else:
                    delete("network", device_section, "macaddr")
            if LOG_FIELDS & changes.keys():
                for field in ("log_file_custom", "log_file_path", "log_dropdups", "log_events", "log_mark",
                              "log_in", "log_out", "log_limit", "log_wm", "log_wmip", "webmon_bkp",
                              "webmon_shrink"):
                    if field in nv and nv[field] not in {"", "0"} and field in changes:
                        raise Unsupported("日志选项尚未移植：" + field)
                filename = "1" if nv.get("log_file", "0") == "1" else "0"
                size = int(integer(nv.get("log_file_size", "50"), 16, 1024))
                setopt("system", system_section, "log_file", filename)
                if filename == "1":
                    setopt("system", system_section, "log_size", str(size))
                if nv.get("log_remote", "0") == "1":
                    host = nv.get("log_remoteip", "").strip()
                    if not host:
                        raise ValueError("启用远程日志时必须填写主机地址")
                    if not re.fullmatch(r"[A-Za-z0-9_.:%-]{1,64}", host):
                        raise ValueError("远程日志主机格式不正确")
                    setopt("system", system_section, "log_ip", host)
                    setopt("system", system_section, "log_port", integer(nv.get("log_remoteport", "514"), 1, 65535))
                    setopt("system", system_section, "log_proto", "udp")
                else:
                    delete("system", system_section, "log_ip")
                    delete("system", system_section, "log_port")
                level = LOG_LEVELS.get(nv.get("log_min_level", "6"))
                if level is None:
                    raise ValueError("日志级别不正确")
                setopt("system", system_section, "conloglevel", level)
            if SCHEDULE_FIELDS & changes.keys():
                schedule_state = {key: nv.get("sch_" + key, "") for key in SCHEDULE_KEYS}
                schedule_state.update({key + "_cmd": nv.get("sch_" + key + "_cmd", "") for key in COMMAND_KEYS})
                for key in SCHEDULE_KEYS:
                    parse_schedule(schedule_state[key], 60 if key in FIXED_SCHEDULE_COMMANDS else 1)
                for key in COMMAND_KEYS:
                    command = schedule_state[key + "_cmd"]
                    if len(command) > 2048:
                        raise ValueError("计划任务命令不能超过 2048 个字符")
                    if "\x00" in command:
                        raise ValueError("计划任务命令不能包含 NUL 字符")
                    if parse_schedule(schedule_state[key])[0] and not command:
                        raise ValueError("启用的自定义计划任务必须填写命令")
                # Validate crontab markers and prepare all generated files before any UCI commit.
                schedule_plan = self.plan_scheduler(schedule_state)
                if "schedule" not in self.config.get("freshtomato", {}):
                    commands.append("set freshtomato.schedule=schedule")
                    packages.add("freshtomato")
                for key in SCHEDULE_KEYS:
                    if "sch_" + key in changes:
                        setopt("freshtomato", "schedule", key, schedule_state[key])
                for key in COMMAND_KEYS:
                    if "sch_" + key + "_cmd" in changes:
                        setopt("freshtomato", "schedule", key + "_cmd", encode_value(schedule_state[key + "_cmd"]))
            self.uci.apply(commands, packages)
            self.refresh()
            if script_plan is not None:
                for relative, (data, mode) in scripts_plan(self.root, script_plan).items():
                    path = self.root / relative
                    if not data and path.exists():
                        path.unlink()
                        continue
                    if not data:
                        continue
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if os.name != "nt":
                        parent = path.parent
                        while parent != self.root and parent != parent.parent:
                            try:
                                os.chmod(parent, 0o755)
                            except OSError:
                                pass
                            parent = parent.parent
                    if not path.exists() or path.read_bytes() != data:
                        atomic_write(path, data, mode)
                    elif os.name != "nt":
                        os.chmod(path, mode)
            if schedule_plan is not None:
                self.write_scheduler_plan(schedule_plan)
            return packages, nv["lan_ipaddr"]

    def reload_services(self, packages):
        if self.demo:
            return
        for package, service in (("dhcp", "dnsmasq"), ("firewall", "firewall"), ("system", "system"),
                                 ("system", "sysntpd"), ("network", "network"),
                                 ("ddns", "ddns"), ("upnpd", "miniupnpd")):
            if package in packages and Path("/etc/init.d/" + service).exists():
                run(["/etc/init.d/" + service, "restart" if package in {"ddns", "upnpd"} else "reload"], timeout=40)
        if "network" in packages:
            # Let the success response finish before the LAN address/listener changes.
            subprocess.Popen(["/etc/init.d/freshtomato", "restart"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if "freshtomato" in packages and Path("/etc/init.d/cron").exists():
            run(["/etc/init.d/cron", "enable"], timeout=20)
            run(["/etc/init.d/cron", "restart"], timeout=20)
