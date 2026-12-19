"""QoS (HTB) form validation for the ported UI.

Only HTB is implemented. CAKE, per-connection statistics, TCP Vegas, IPP2P,
Layer7, byte-count classification and ATM/PTM overhead are rejected because
this target has no equivalent for them.
"""
import ipaddress
from pathlib import Path
import re

from uci_backend import integer, portlist

QOS_CLASSES = 10
QOS_FIELDS = {"qos_enable", "qos_mode", "qos_ack", "qos_syn", "qos_fin", "qos_rst", "qos_icmp",
              "qos_udp", "qos_classify", "qos_stats", "qos_default", "qos_pfifo", "qos_reset",
              "qos_classnames", "qos_orates", "qos_irates", "qos_orules", "qos_cake_prio_mode",
              "qos_cake_wash", "ne_vegas", "ne_valpha", "ne_vbeta", "ne_vgamma",
              "wan_qos_obw", "wan_qos_ibw", "wan_qos_encap", "wan_qos_overhead"}
QOS_SCRIPT = "etc/freshtomato/qos.sh"


def percentages(value, label):
    parts = (value or "").split(",")
    if len(parts) != QOS_CLASSES:
        raise ValueError(label + " 必须是 10 组")
    result = []
    rate_total = 0
    for part in parts:
        bounds = part.split("-")
        if len(bounds) != 2:
            raise ValueError(label + " 分组格式不正确：" + part)
        rate = int(integer(bounds[0] or "0", 0, 100))
        ceil = int(integer(bounds[1] or "0", 0, 100))
        if rate and ceil < rate:
            raise ValueError(label + " 的上限不能小于速率：" + part)
        rate_total += rate
        result.append((rate, ceil))
    if rate_total > 100:
        raise ValueError(label + " 的速率百分比合计不能超过 100%")
    return result


def parse_rule(row):
    parts = row.split("<")
    if len(parts) != 11:
        raise ValueError("QoS 规则格式不正确")
    addr_type, addr, proto, direction, ports, ipp2p, layer7, bcount, dscp, cls, desc = parts
    if ipp2p not in {"", "0"}:
        raise ValueError("IPP2P 分类尚未移植")
    if layer7 not in {"", "0"}:
        raise ValueError("Layer7 分类尚未移植")
    # Tomato also supports classifying by transferred bytes (bcount); the HTB
    # port classifies on the address/protocol/port/DSCP match only and ignores it.
    bcount = bcount.strip()
    addr_type = int(integer(addr_type or "0", 0, 3))
    if addr_type == 0:
        address = ""
    elif addr_type in {1, 2}:
        try:
            address = str(ipaddress.IPv4Network(addr.strip(), strict=False))
        except ValueError:
            raise ValueError("QoS 规则地址不正确：" + addr)
    else:
        if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", addr.strip()):
            raise ValueError("QoS 规则 MAC 不正确：" + addr)
        address = addr.strip().lower()
    proto_value = proto.strip()
    if proto_value == "-2":
        proto_name = ""
    elif proto_value == "-1":
        proto_name = "tcp udp"
    else:
        proto_name = str(int(integer(proto_value or "0", 0, 255)))
    direction = direction.strip() or "a"
    if direction not in {"a", "d", "s", "x"}:
        raise ValueError("QoS 规则方向不正确")
    ports_value = ports.strip().replace(":", "-")
    if ports_value:
        portlist(ports_value)
    dscp_value = dscp.strip()
    if dscp_value and not re.fullmatch(r"0x[0-9A-Fa-f]{1,2}|(?:[0-9]|[1-5][0-9]|6[0-3])", dscp_value):
        raise ValueError("QoS 规则 DSCP 不正确：" + dscp_value)
    cls_value = int(integer(cls or "0", 0, QOS_CLASSES - 1))
    if len(desc) > 32:
        raise ValueError("QoS 规则描述过长")
    return {"addr_type": addr_type, "addr": address, "proto": proto_name,
            "direction": direction, "ports": ports_value, "dscp": dscp_value,
            "cls": cls_value}


def parse_qos(nv):
    if (nv.get("qos_mode") or "1") != "1":
        raise ValueError("CAKE 模式尚未移植")
    for field, label in (("qos_stats", "每连接统计"), ("ne_vegas", "TCP Vegas"),
                         ("qos_cake_prio_mode", "CAKE 优先级模式"), ("qos_cake_wash", "CAKE 清洗"),
                         ("wan_qos_encap", "ATM/PTM 封装"), ("wan_qos_overhead", "链路开销调整")):
        if nv.get(field, "0") not in {"", "0"}:
            raise ValueError(label + "尚未移植")
    obw = int(integer(nv.get("wan_qos_obw", "700") or "700", 10, 99999999))
    ibw = int(integer(nv.get("wan_qos_ibw", "16000") or "16000", 10, 99999999))
    names = (nv.get("qos_classnames") or "").split()
    if len(names) != QOS_CLASSES:
        raise ValueError("QoS 类名必须是 10 个，空格分隔")
    for name in names:
        if len(name) > 12 or not re.fullmatch(r"[A-Za-z0-9_./-]{1,12}", name):
            raise ValueError("QoS 类名不合法：" + name)
    orates = percentages(nv.get("qos_orates"), "出站百分比")
    irates = percentages(nv.get("qos_irates"), "入站百分比")
    default_class = int(integer(nv.get("qos_default", "8") or "8", 0, QOS_CLASSES - 1))
    leaf = int(integer(nv.get("qos_pfifo", "3") or "3", 0, 3))
    rules = [parse_rule(row) for row in filter(None, (nv.get("qos_orules") or "").split(">"))]
    if len(rules) > 80:
        raise ValueError("QoS 规则过多")
    return {"enabled": int(integer(nv.get("qos_enable", "0") or "0", 0, 1)),
            "obw": obw, "ibw": ibw, "classnames": " ".join(names),
            "orates": ",".join("%d-%d" % item for item in orates),
            "irates": ",".join("%d-%d" % item for item in irates),
            "default": default_class, "leaf": {0: "sfq", 1: "pfifo", 2: "codel", 3: "fq_codel"}[leaf],
            "orates_list": orates, "irates_list": irates, "rules": rules,
            "ack": nv.get("qos_ack", "0") == "1",
            "syn": nv.get("qos_syn", "0") == "1",
            "fin": nv.get("qos_fin", "0") == "1",
            "rst": nv.get("qos_rst", "0") == "1",
            "icmp": nv.get("qos_icmp", "0") == "1"}


def kbit(percent, bandwidth):
    return max(int(round(bandwidth * percent / 100.0)), 1)


def render_qos(state):
    """Render the HTB + fwmark shell script from validated state."""
    template = (Path(__file__).resolve().parent / "qos.sh.in").read_text(encoding="utf-8")
    classes = []
    leaves = []
    filters = []
    for index, (rate, ceil) in enumerate(state["orates_list"], start=1):
        o_rate = kbit(rate, state["obw"]) if rate else 1
        o_ceil = max(kbit(ceil, state["obw"]), o_rate) if ceil else o_rate
        i_rate = kbit(rate, state["ibw"]) if rate else 1
        i_ceil = max(kbit(ceil, state["ibw"]), i_rate) if ceil else i_rate
        classes.append('tc class add dev "$WAN_IF" parent 1:1 classid 1:%d htb rate %dkbit ceil %dkbit prio %d'
                       % (index, o_rate, o_ceil, index))
        classes.append('tc class add dev "$IFB" parent 2:1 classid 2:%d htb rate %dkbit ceil %dkbit prio %d'
                       % (index, i_rate, i_ceil, index))
    tail = {"sfq": "sfq perturb 10", "pfifo": "pfifo", "codel": "codel", "fq_codel": "fq_codel"}[state["leaf"]]
    for index in range(1, QOS_CLASSES + 1):
        leaves.append('tc qdisc add dev "$WAN_IF" parent 1:%d handle %d: %s' % (index, 100 + index, tail))
        leaves.append('tc qdisc add dev "$IFB" parent 2:%d handle %d: %s' % (index, 200 + index, tail))
        filters.append('tc filter add dev "$WAN_IF" parent 1: protocol ip handle %d fw flowid 1:%d'
                       % (index, index))
        filters.append('tc filter add dev "$IFB" parent 2: protocol ip handle %d fw flowid 2:%d'
                       % (index, index))
    matches = []
    for rule in state["rules"]:
        mark = str(rule["cls"] + 1)
        pieces = []
        if rule["addr_type"] == 1:
            pieces += ["-d", rule["addr"]]
        elif rule["addr_type"] == 2:
            pieces += ["-s", rule["addr"]]
        elif rule["addr_type"] == 3:
            pieces += ["-m", "mac", "--mac-source", rule["addr"]]
        if rule["proto"] == "tcp":
            pieces += ["-p", "tcp"]
        elif rule["proto"] == "udp":
            pieces += ["-p", "udp"]
        elif rule["proto"] not in {"", "tcp udp"}:
            pieces += ["-p", rule["proto"]]
        if rule["ports"]:
            target = "sport" if rule["direction"] == "s" else "dport"
            pieces += ["--" + target, rule["ports"].replace("-", ":")]
        if rule["dscp"]:
            pieces += ["--dscp", rule["dscp"]]
        if rule["proto"] == "tcp udp" and rule["ports"]:
            pieces = [piece for piece in pieces if piece not in {"-p", "tcp", "udp"}]
            matches.append("iptables -t mangle -A FTQOS " + " ".join(pieces) + " -p tcp -j MARK --set-mark " + mark)
            matches.append("iptables -t mangle -A FTQOS " + " ".join(pieces) + " -p udp -j MARK --set-mark " + mark)
            continue
        matches.append("iptables -t mangle -A FTQOS " + " ".join(pieces) + " -j MARK --set-mark " + mark)
    flags = []
    if state["syn"]:
        flags.append("iptables -t mangle -A FTQOS -p tcp --tcp-flags SYN SYN -j MARK --set-mark 1")
    if state["ack"]:
        flags.append("iptables -t mangle -A FTQOS -p tcp ! --syn -m length --length :128 -j MARK --set-mark 1")
    if state["fin"]:
        flags.append("iptables -t mangle -A FTQOS -p tcp --tcp-flags FIN FIN -j MARK --set-mark 1")
    if state["rst"]:
        flags.append("iptables -t mangle -A FTQOS -p tcp --tcp-flags RST RST -j MARK --set-mark 1")
    if state["icmp"]:
        flags.append("iptables -t mangle -A FTQOS -p icmp -j MARK --set-mark 1")
    if not matches and not flags:
        matches = [":"]
    return (template.replace("__WAN__", state.get("wan", "eth1"))
                    .replace("__OBW__", str(state["obw"]))
                    .replace("__IBW__", str(state["ibw"]))
                    .replace("__DEFAULT__", str(state["default"]))
                    .replace("__DEF_MARK__", str(state["default"] + 1))
                    .replace("__CLASSES__", "\n".join(classes))
                    .replace("__LEAVES__", "\n".join(leaves))
                    .replace("__RULES__", "\n".join(matches + flags))
                    .replace("__MATCHES__", "\n".join(flags))
                    .replace("__FILTERS__", "\n".join(filters)))


def qos_state(nv, wan="eth1"):
    state = parse_qos(nv)
    state["wan"] = wan
    return state
