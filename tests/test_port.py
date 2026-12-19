import copy
import http.cookiejar
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "package/freshtomato-ui/files"))
sys.path.insert(0, str(ROOT / "scripts"))
from server import App, Handler, LimitedServer
from template import Renderer, js
from uci_backend import (Backend, CRON_BEGIN, CRON_END, DEMO, Unsupported, decode_value, encode_value,
                         parse_export, q, config_backup, restore_config)
from prepare_lede import prepare, check_config
from audit_firmware import audit

WWW = ROOT / "package/freshtomato-ui/upstream-www"


class RecordingUci:
    def __init__(self, config=None):
        self.config = config if config is not None else parse_export(DEMO)
        self.calls = []

    def load(self):
        return copy.deepcopy(self.config)

    def apply(self, commands, packages):
        self.calls.append((commands, packages))


QOS_FORM = {"qos_enable": "1", "qos_mode": "1", "qos_ack": "0", "qos_syn": "1",
            "qos_fin": "1", "qos_rst": "1", "qos_icmp": "1", "qos_udp": "0",
            "qos_classify": "1", "qos_stats": "0", "qos_default": "8", "qos_pfifo": "3",
            "qos_reset": "1",
            "qos_classnames": "Service VOIP/Game Remote WWW Media HTTPS/Msgr Mail FileXfer P2P/Bulk Crawl",
            "qos_orates": "5-100,5-30,5-100,5-70,5-70,5-70,5-70,5-100,5-30,1-1",
            "qos_irates": "5-100,2-20,5-100,10-90,20-90,5-90,5-70,5-100,5-30,1-1",
            "qos_orules": "0<<-1<d<53<0<<0:10<<0<DNS",
            "qos_cake_prio_mode": "0", "qos_cake_wash": "0", "ne_vegas": "0",
            "ne_valpha": "1", "ne_vbeta": "3", "ne_vgamma": "1",
            "wan_qos_obw": "700", "wan_qos_ibw": "16000", "wan_qos_encap": "0",
            "wan_qos_overhead": "0"}


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.uci = RecordingUci()
        self.backend = Backend(uci=self.uci)
        self.backend.interface_status = lambda name: {}

    def script(self, fields):
        packages, _ = self.backend.save(fields)
        return "\n".join(self.uci.calls[-1][0]), packages

    def test_parse_uci_lists_and_anonymous_sections(self):
        self.assertEqual(self.backend.get("network", "br_lan", "ports"), "eth0")
        self.assertEqual(self.backend.first("dhcp", "dnsmasq"), "@dnsmasq[0]")
        config = parse_export("package system\nconfig system\n option hostname 'one two'\nconfig system\n option hostname 'three'\n")
        self.assertEqual(config["system"]["@system[1]"]["hostname"], "three")

    def test_hostname_and_domain_write_native_services(self):
        script, packages = self.script({"router_name": "router-1", "wan_domain": "example.lan"})
        self.assertIn("set system.@system[0].hostname='router-1'", script)
        self.assertIn("set dhcp.@dnsmasq[0].local='/example.lan/'", script)
        self.assertEqual(packages, {"dhcp", "system"})

    def test_unknown_setting_aborts_entire_transaction(self):
        with self.assertRaises(Unsupported):
            self.backend.save({"router_name": "valid", "not_a_real_field": "1"})
        self.assertFalse(self.uci.calls)

    def test_command_injection_is_rejected_before_uci(self):
        with self.assertRaises(ValueError):
            self.backend.save({"router_name": "x\ncommit firewall"})
        self.assertFalse(self.uci.calls)
        self.assertEqual(q("a'b"), "'a'\\''b'")
        with self.assertRaises(ValueError):
            q("x\x00y")

    def test_static_wan_uses_config_instead_of_runtime_lease(self):
        self.uci.config["network"]["wan"].update({"proto": "static", "ipaddr": "10.4.5.6", "netmask": "255.255.0.0"})
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["wan_ipaddr"], "10.4.5.6")
        self.assertEqual(nv["wan_netmask"], "255.255.0.0")
        script, packages = self.script({"wan_proto": "static", "wan_ipaddr": "10.2.3.4", "wan_netmask": "255.255.255.0", "wan_gateway": "10.2.3.1"})
        self.assertIn("network.wan.gateway='10.2.3.1'", script)
        self.assertEqual(packages, {"network"})

    def test_pppoe_credentials_are_quoted_not_executed(self):
        script, _ = self.script({"wan_proto": "pppoe", "wan_ppp_username": "user", "wan_ppp_passwd": "'$(touch /tmp/owned)"})
        self.assertIn("network.wan.proto='pppoe'", script)
        self.assertIn("network.wan.password=", script)
        self.assertIn("$(touch /tmp/owned)", script)

    def test_lan_subnet_and_pool_translate_to_offsets(self):
        script, packages = self.script({"lan_ipaddr": "192.168.4.1", "lan_netmask": "255.255.255.0", "lan_proto": "dhcp", "dhcpd_startip": "192.168.4.10", "dhcpd_endip": "192.168.4.29", "dhcp_lease": "60"})
        self.assertIn("dhcp.lan.start='10'", script)
        self.assertIn("dhcp.lan.limit='20'", script)
        self.assertIn("dhcp.lan.leasetime='60m'", script)
        self.assertEqual(packages, {"network", "dhcp"})

    def test_router_address_in_pool_is_rejected(self):
        with self.assertRaises(ValueError):
            self.backend.save({"dhcpd_startip": "192.168.1.1", "dhcpd_endip": "192.168.1.20"})
        self.assertFalse(self.uci.calls)

    def test_forward_protocol_ranges_and_multiple_ports(self):
        script, packages = self.script({"portforward": "1<3<<80,100:102<<192.168.1.10<server>"})
        self.assertIn("firewall.ft_forward_0.proto='tcp udp'", script)
        self.assertIn("firewall.ft_forward_1.src_dport='100-102'", script)
        self.assertIn("firewall.ft_forward_0.family='ipv4'", script)
        self.assertEqual(packages, {"firewall"})

    def test_unmanaged_forward_is_preserved(self):
        self.uci.config.setdefault("firewall", {})["manual"] = {".type": "redirect", "src": "wan", "dest": "lan", "dest_ip": "192.168.1.10"}
        with self.assertRaises(Unsupported):
            self.backend.save({"portforward": "1<1<<8080<80<192.168.1.20<new>"})
        self.assertFalse(self.uci.calls)

    def test_static_dhcp_and_unsupported_arp_binding(self):
        script, packages = self.script({"dhcpd_static": "aa:bb:cc:dd:ee:01<192.168.1.30<nas<0<>"})
        self.assertIn("set dhcp.ft_host_0=host", script)
        self.assertIn("add_list dhcp.ft_host_0.mac='aa:bb:cc:dd:ee:01'", script)
        self.uci.calls.clear()
        with self.assertRaises(Unsupported):
            self.backend.save({"dhcpd_static": "aa:bb:cc:dd:ee:01<192.168.1.30<nas<1<>"})
        self.assertFalse(self.uci.calls)

    def test_ntp_writes_system_uci(self):
        script, packages = self.script({"tm_tz": "UTC0", "ntp_server": "time.example.com 192.0.2.1", "ntpd_enable": "1"})
        self.assertIn("set system.@system[0].timezone='UTC0'", script)
        self.assertIn("add_list system.ntp.server='time.example.com'", script)
        self.assertIn("set system.ntp.enable_server='1'", script)
        self.assertEqual(packages, {"system"})

    def test_dmz_redirects_every_port_except_router_admin_ports(self):
        script, packages = self.script({"dmz_enable": "1", "dmz_ipaddr": "192.168.1.50", "dmz_sip": "", "dmz_ra": "1"})
        self.assertIn("set firewall.ft_dmz_0=redirect", script)
        self.assertIn("set firewall.ft_dmz_0.dest_ip='192.168.1.50'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_dport='1-21'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_dport='23-79'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_dport='81-442'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_dport='444-65535'", script)
        self.assertEqual(packages, {"firewall"})

    def test_dmz_source_restriction_and_disable_cleanup(self):
        script, _ = self.script({"dmz_enable": "1", "dmz_ipaddr": "192.168.1.50", "dmz_sip": "1.1.1.1, 2.2.0.0/16", "dmz_ra": "0"})
        self.assertIn("add_list firewall.ft_dmz_0.src_ip='1.1.1.1/32'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_ip='2.2.0.0/16'", script)
        self.assertIn("add_list firewall.ft_dmz_0.src_dport='1-65535'", script)
        self.uci.config.setdefault("firewall", {})["ft_dmz_0"] = {".type": "redirect", "dest_ip": "192.168.1.50"}
        self.backend.refresh()
        script, _ = self.script({"dmz_enable": "0", "dmz_ipaddr": "192.168.1.50", "dmz_sip": "", "dmz_ra": "1"})
        self.assertIn("delete firewall.ft_dmz_0", script)
        self.assertNotIn("set firewall.ft_dmz_0=redirect", script)

    def test_upnp_enable_writes_miniupnpd_config(self):
        script, packages = self.script({"upnp_enable": "3", "upnp_secure": "1", "upnp_lan": "1",
                                        "upnp_lan1": "0", "upnp_lan2": "0", "upnp_lan3": "0", "upnp_custom": ""})
        self.assertIn("set upnpd.config=upnpd", script)
        self.assertIn("set upnpd.config.enabled='1'", script)
        self.assertIn("set upnpd.config.enable_upnp='1'", script)
        self.assertIn("set upnpd.config.enable_natpmp='1'", script)
        self.assertIn("set upnpd.config.secure_mode='1'", script)
        self.assertIn("add_list upnpd.config.internal_iface='lan'", script)
        self.assertEqual(packages, {"upnpd"})

    def test_upnp_requires_a_lan_and_rejects_custom_config(self):
        with self.assertRaises(ValueError):
            self.backend.save({"upnp_enable": "1", "upnp_secure": "1", "upnp_lan": "0",
                               "upnp_lan1": "0", "upnp_lan2": "0", "upnp_lan3": "0", "upnp_custom": ""})
        self.assertFalse(self.uci.calls)
        with self.assertRaises(Unsupported):
            self.backend.save({"upnp_enable": "1", "upnp_secure": "1", "upnp_lan": "1",
                               "upnp_lan1": "0", "upnp_lan2": "0", "upnp_lan3": "0", "upnp_custom": "ext_iface=x"})
        self.assertFalse(self.uci.calls)

    def test_upnp_state_is_exported_back_to_the_page(self):
        self.uci.config["upnpd"] = {"config": {".type": "upnpd", "enabled": "1", "enable_upnp": "0",
                                               "enable_natpmp": "1", "secure_mode": "0",
                                               "internal_iface": ["lan"]}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["upnp_enable"], "2")
        self.assertEqual(nv["upnp_secure"], "0")
        self.assertEqual(nv["upnp_lan"], "1")
        self.assertEqual(nv["upnp_lan1"], "0")

    def test_ddns_client_writes_native_ddns_scripts_section(self):
        script, packages = self.script({"ddnsx0": "dyndns<user:pass<example.dyndns.org<0<0<0<",
                                        "ddnsx0_ip": "wan", "ddnsx0_cktime": "",
                                        "ddnsx0_save": "1", "ddnsx0_opendns": "0", "ddnsx0_cache": "",
                                        "ddnsx_custom_if": "br0"})
        self.assertIn("set ddns.ft_ddns1=service", script)
        self.assertIn("set ddns.ft_ddns1.service_name='dyndns.org'", script)
        self.assertIn("set ddns.ft_ddns1.domain='example.dyndns.org'", script)
        self.assertIn("set ddns.ft_ddns1.username='user'", script)
        self.assertIn("set ddns.ft_ddns1.ip_interface='wan'", script)
        self.assertIn("set ddns.ft_ddns1.check_interval='10'", script)
        self.assertEqual(packages, {"ddns"})

    def test_ddns_rejects_unmapped_provider_and_custom_address_source(self):
        base = {"ddnsx0": "heipv6tb<user:key<tunnel<0<0<0<", "ddnsx0_ip": "wan",
                "ddnsx0_cktime": "", "ddnsx0_save": "1", "ddnsx0_opendns": "0", "ddnsx0_cache": ""}
        with self.assertRaises(Unsupported):
            self.backend.save(base)
        self.assertFalse(self.uci.calls)
        with self.assertRaises(Unsupported):
            self.backend.save({"ddnsx1": "duckdns<:token<myhost<0<0<0<", "ddnsx1_ip": "@1",
                               "ddnsx1_cktime": "30", "ddnsx1_save": "1", "ddnsx1_opendns": "0",
                               "ddnsx1_cache": ""})
        self.assertFalse(self.uci.calls)

    def test_ddns_state_is_exported_back_to_the_page(self):
        self.uci.config["ddns"] = {"ft_ddns1": {".type": "service", "service_name": "duckdns.org",
                                               "domain": "myhost", "username": "", "password": "token",
                                               "ip_source": "wan", "check_interval": "15", "enabled": "1"}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["ddnsx0"], "duckdns<:token<myhost<0<0<0<")
        self.assertEqual(nv["ddnsx0_cktime"], "15")
        self.assertEqual(nv["ddnsx0_save"], "1")
        self.assertEqual(nv["ddnsx1"], "")

    def test_static_routes_write_network_route_sections(self):
        script, packages = self.script({"routes_static": "10.0.0.0<192.168.1.254<255.0.0.0<0<LAN0<office>192.168.5.0<0.0.0.0<255.255.255.0<10<WAN0<>"})
        self.assertIn("set network.ft_route_0=route", script)
        self.assertIn("set network.ft_route_0.interface='lan'", script)
        self.assertIn("set network.ft_route_0.target='10.0.0.0/8'", script)
        self.assertIn("set network.ft_route_0.gateway='192.168.1.254'", script)
        self.assertIn("set network.ft_route_0.name='office'", script)
        self.assertIn("set network.ft_route_1.target='192.168.5.0/24'", script)
        self.assertIn("set network.ft_route_1.metric='10'", script)
        self.assertNotIn("set network.ft_route_1.gateway", script)
        self.assertEqual(packages, {"network"})

    def test_static_routes_protect_and_rebuild_managed_sections(self):
        self.uci.config["network"]["manual_route"] = {".type": "route", "interface": "lan", "target": "10.9.0.0/16"}
        with self.assertRaises(Unsupported):
            self.backend.save({"routes_static": "10.0.0.0<192.168.1.254<255.0.0.0<0<LAN0<office>"})
        self.assertFalse(self.uci.calls)
        del self.uci.config["network"]["manual_route"]
        self.uci.config["network"]["ft_route_7"] = {".type": "route", "interface": "lan", "target": "10.7.0.0/16"}
        self.backend.refresh()
        script, _ = self.script({"routes_static": "10.0.0.0<192.168.1.254<255.0.0.0<0<LAN0<office>"})
        self.assertIn("delete network.ft_route_7", script)
        self.assertIn("set network.ft_route_0.target='10.0.0.0/8'", script)

    def test_static_route_duplicates_are_rejected_before_uci(self):
        with self.assertRaises(ValueError):
            self.backend.save({"routes_static": "10.0.0.0<192.168.1.254<255.0.0.0<0<LAN0<a>10.0.0.0<192.168.1.253<255.0.0.0<0<LAN0<b>"})
        self.assertFalse(self.uci.calls)

    def test_static_routes_are_exported_back_to_the_page(self):
        self.uci.config["network"]["ft_route_0"] = {".type": "route", "interface": "lan",
                                                   "target": "10.0.0.0/8", "gateway": "192.168.1.254",
                                                   "name": "office"}
        self.uci.config["network"]["ft_route_1"] = {".type": "route", "interface": "wan",
                                                   "target": "192.168.5.0/24", "metric": "10"}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["routes_static"], "10.0.0.0<192.168.1.254<255.0.0.0<0<LAN0<office>192.168.5.0<0.0.0.0<255.255.255.0<10<WAN0<")

    def test_dmz_requires_target_address(self):
        with self.assertRaises(ValueError):
            self.backend.save({"dmz_enable": "1", "dmz_ipaddr": "0.0.0.0", "dmz_sip": "", "dmz_ra": "1"})
        self.assertFalse(self.uci.calls)

    def test_dmz_state_is_exported_back_to_the_page(self):
        self.uci.config.setdefault("firewall", {})["ft_dmz_0"] = {
            ".type": "redirect", "target": "DNAT", "src": "wan", "dest": "lan", "proto": "tcp udp",
            "src_dport": ["1-21", "23-65535"], "dest_ip": "192.168.1.50", "ft_keep_ra": "1"}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["dmz_enable"], "1")
        self.assertEqual(nv["dmz_ipaddr"], "192.168.1.50")
        self.assertEqual(nv["dmz_ra"], "1")


    def test_scripts_are_written_with_hooks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"script_fire": "iptables -N ft_test", "script_wanup": "logger wanup"})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set freshtomato.scripts=scripts", script)
            self.assertIn("set freshtomato.scripts.script_fire='iptables -N ft_test'", script)
            firewall = (root / "etc/freshtomato/scripts/firewall.sh").read_text(encoding="utf-8")
            self.assertTrue(firewall.startswith("#!/bin/sh\n"))
            self.assertIn("iptables -N ft_test", firewall)
            self.assertIn("freshtomato/scripts/firewall.sh", (root / "etc/firewall.user").read_text(encoding="utf-8"))
            hotplug = (root / "etc/hotplug.d/iface/99-freshtomato-wanup").read_text(encoding="utf-8")
            self.assertIn("wanup.sh", hotplug)
            # The fake UCI does not persist, so seed it with what a real commit stored.
            uci.config["freshtomato"] = {"scripts": {".type": "scripts", "script_fire": encode_value("iptables -N ft_test")}}
            backend.refresh()
            backend.save({"script_fire": ""})
            self.assertFalse((root / "etc/freshtomato/scripts/firewall.sh").exists())

    def test_script_limits_and_nul_are_rejected_before_uci(self):
        with self.assertRaises(ValueError):
            self.backend.save({"script_init": "x" * 4097})
        self.assertFalse(self.uci.calls)
        with self.assertRaises(ValueError):
            self.backend.save({"script_fire": "echo\0bad"})
        self.assertFalse(self.uci.calls)

    def test_scripts_are_exported_back_to_the_page(self):
        self.uci.config["freshtomato"] = {"scripts": {".type": "scripts", "script_fire": encode_value("line1\nline2")}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["script_fire"], "line1\nline2")
        self.assertEqual(nv["script_init"], "")


    def test_logging_writes_system_uci(self):
        script, packages = self.script({"log_file": "1", "log_file_size": "64", "log_file_keep": "1",
                                        "log_file_custom": "0", "log_file_path": "", "log_dropdups": "0",
                                        "log_remote": "1", "log_remoteip": "syslog.example", "log_remoteport": "514",
                                        "log_min_level": "6"})
        self.assertIn("set system.@system[0].log_file='1'", script)
        self.assertIn("set system.@system[0].log_size='64'", script)
        self.assertIn("set system.@system[0].log_ip='syslog.example'", script)
        self.assertIn("set system.@system[0].log_port='514'", script)
        self.assertIn("set system.@system[0].log_proto='udp'", script)
        self.assertIn("set system.@system[0].conloglevel='5'", script)
        self.assertEqual(packages, {"system"})

    def test_logging_remote_without_host_is_rejected(self):
        with self.assertRaises(ValueError):
            self.backend.save({"log_file": "1", "log_file_size": "64", "log_remote": "1", "log_remoteip": ""})
        self.assertFalse(self.uci.calls)

    def test_logging_rejects_unported_options_before_uci(self):
        with self.assertRaises(Unsupported):
            self.backend.save({"log_file": "1", "log_file_size": "64", "log_in": "1"})
        self.assertFalse(self.uci.calls)

    def test_logging_state_is_exported_back_to_the_page(self):
        self.uci.config["system"]["@system[0]"].update({"log_file": "1", "log_size": "100",
                                                       "log_ip": "log.example", "log_port": "514"})
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["log_file"], "1")
        self.assertEqual(nv["log_file_size"], "100")
        self.assertEqual(nv["log_file_keep"], "2")
        self.assertEqual(nv["log_remote"], "1")
        self.assertEqual(nv["log_remoteip"], "log.example")


    def test_access_restriction_writes_firewall_rules(self):
        rule = "1|480|1020|127|aa:bb:cc:dd:ee:01>192.168.1.50|-2<a<<0<0<0<>||0|kids"
        script, packages = self.script({"rrule0": rule})
        self.assertIn("set firewall.ft_rrule_0_0=rule", script)
        self.assertIn("set firewall.ft_rrule_0_0.target='REJECT'", script)
        self.assertIn("set firewall.ft_rrule_0_0.src='lan'", script)
        self.assertIn("set firewall.ft_rrule_0_0.dest='wan'", script)
        self.assertIn("set firewall.ft_rrule_0_0.weekdays='0,1,2,3,4,5,6'", script)
        self.assertIn("set firewall.ft_rrule_0_0.start_time='08:00:00'", script)
        self.assertIn("set firewall.ft_rrule_0_0.stop_time='17:00:00'", script)
        self.assertIn("set firewall.ft_rrule_0_0.name='kids'", script)
        self.assertEqual(packages, {"firewall"})

    def test_access_restriction_cross_midnight_splits_windows(self):
        rule = "1|1380|120|127|192.168.1.50|-1<d<80:80<0<0<0<>||0|night"
        script, _ = self.script({"rrule0": rule})
        self.assertIn("set firewall.ft_rrule_0_0.start_time='23:00:00'", script)
        self.assertIn("set firewall.ft_rrule_0_0.stop_time='23:59:00'", script)
        self.assertIn("set firewall.ft_rrule_0_1.start_time='00:00:00'", script)
        self.assertIn("set firewall.ft_rrule_0_1.stop_time='02:00:00'", script)
        self.assertIn("set firewall.ft_rrule_0_0.dest_port='80-80'", script)
        self.assertIn("set firewall.ft_rrule_0_0.proto='tcp udp'", script)

    def test_access_restriction_rejects_unported_features(self):
        for rule in ("1|480|1020|127|192.168.1.50|-2<a<<0<0<0<>||0|kids|extra",
                     "1|480|1020|127|!>192.168.1.50|-2<a<<0<0<0<>||0|kids",
                     "1|480|1020|127|192.168.1.50|-2<a<<1<0<0<>||0|kids",
                     "1|480|1020|127|192.168.1.50|-2<a<<0<1<0<>||0|kids"):
            with self.assertRaises((Unsupported, ValueError)):
                self.backend.save({"rrule0": rule})
        self.assertFalse(self.uci.calls)

    def test_access_restriction_state_is_exported_back_to_the_page(self):
        self.uci.config["firewall"]["ft_rrule_0_0"] = {
            ".type": "rule", "src": "lan", "dest": "wan", "target": "REJECT", "enabled": "1",
            "src_mac": "aa:bb:cc:dd:ee:01", "weekdays": "0,1,2", "start_time": "08:00:00",
            "stop_time": "17:00:00", "name": "kids"}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["rrule0"], "1|480|1020|7|aa:bb:cc:dd:ee:01|-2<a<<0<0<0<||0|kids")

    def test_ipv6_native_pd_writes_wan6_and_lan_ra(self):
        script, packages = self.script({"ipv6_service": "native-pd", "ipv6_duid_type": "3", "ipv6_ia_na_id": "0",
                                        "ipv6_ia_pd_id": "0", "ipv6_dns": "2001:4860:4860::8888",
                                        "ipv6_prefix": "", "ipv6_prefix_length": "64", "ipv6_rtr_addr": "",
                                        "ipv6_accept_ra": "1", "ipv6_vlan": "1", "ipv6_pdonly": "0",
                                        "ipv6_rapid_commit": "0", "ipv6_pd_norelease": "0", "ipv6_isp_opt": "0",
                                        "ipv6_wan_addr": "", "ipv6_prefix_len_wan": "64", "ipv6_isp_gw": "",
                                        "ipv6_llremote_custom": ""})
        self.assertIn("set network.wan6=interface", script)
        self.assertIn("set network.wan6.proto='dhcpv6'", script)
        self.assertIn("set network.wan6.reqprefix='auto'", script)
        self.assertIn("add_list network.wan6.dns='2001:4860:4860::8888'", script)
        self.assertIn("set dhcp.lan.ra='server'", script)
        self.assertIn("set dhcp.lan.dhcpv6='server'", script)
        self.assertIn("set dhcp.lan.ndp='relay'", script)
        self.assertEqual(packages, {"network", "dhcp"})

    def test_ipv6_static_requires_link_local_gateway(self):
        with self.assertRaises(ValueError):
            self.backend.save({"ipv6_service": "native", "ipv6_wan_addr": "fe80::1", "ipv6_prefix_len_wan": "64",
                               "ipv6_isp_gw": "", "ipv6_dns": "", "ipv6_vlan": "0", "ipv6_duid_type": "3",
                               "ipv6_ia_na_id": "0", "ipv6_ia_pd_id": "0", "ipv6_prefix": "",
                               "ipv6_prefix_length": "64", "ipv6_rtr_addr": "", "ipv6_accept_ra": "1",
                               "ipv6_pdonly": "0", "ipv6_rapid_commit": "0", "ipv6_pd_norelease": "0",
                               "ipv6_isp_opt": "0", "ipv6_llremote_custom": ""})
        self.assertFalse(self.uci.calls)

    def test_ipv6_rejects_unported_service_types(self):
        for service in ("6to4", "sit", "6rd", "6rd-pd", "other"):
            with self.assertRaises(Unsupported):
                self.backend.save({"ipv6_service": service, "ipv6_duid_type": "3", "ipv6_ia_na_id": "0",
                                   "ipv6_ia_pd_id": "0", "ipv6_dns": "", "ipv6_prefix": "",
                                   "ipv6_prefix_length": "64", "ipv6_rtr_addr": "", "ipv6_accept_ra": "1",
                                   "ipv6_vlan": "0", "ipv6_pdonly": "0", "ipv6_rapid_commit": "0",
                                   "ipv6_pd_norelease": "0", "ipv6_isp_opt": "0", "ipv6_wan_addr": "",
                                   "ipv6_prefix_len_wan": "64", "ipv6_isp_gw": "", "ipv6_llremote_custom": ""})
        self.assertFalse(self.uci.calls)

    def test_ipv6_disabled_clears_wan6(self):
        self.uci.config["network"]["wan6"] = {".type": "interface", "proto": "dhcpv6", "device": "@wan"}
        self.backend.refresh()
        script, packages = self.script({"ipv6_service": "", "ipv6_duid_type": "3", "ipv6_ia_na_id": "0",
                                        "ipv6_ia_pd_id": "0", "ipv6_dns": "", "ipv6_prefix": "",
                                        "ipv6_prefix_length": "64", "ipv6_rtr_addr": "", "ipv6_accept_ra": "1",
                                        "ipv6_vlan": "0", "ipv6_pdonly": "0", "ipv6_rapid_commit": "0",
                                        "ipv6_pd_norelease": "0", "ipv6_isp_opt": "0", "ipv6_wan_addr": "",
                                        "ipv6_prefix_len_wan": "64", "ipv6_isp_gw": "", "ipv6_llremote_custom": ""})
        self.assertIn("delete network.wan6", script)
        self.assertEqual(packages, {"network"})

    def test_ipv6_state_is_exported_back_to_the_page(self):
        self.uci.config["network"]["wan6"] = {".type": "interface", "proto": "dhcpv6", "device": "@wan",
                                              "dns": ["2001:4860:4860::8888"]}
        self.uci.config["dhcp"]["lan"].update({"ra": "server", "dhcpv6": "server"})
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["ipv6_service"], "native-pd")
        self.assertEqual(nv["ipv6_dns"], "2001:4860:4860::8888")
        self.assertEqual(nv["ipv6_vlan"], "1")

    def test_config_backup_roundtrip_and_path_traversal_guard(self):
        import io
        import tarfile
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "etc/config").mkdir(parents=True)
            (root / "etc/config/network").write_text("package network\n", encoding="utf-8")
            (root / "etc/freshtomato").mkdir(parents=True)
            (root / "etc/freshtomato/state").write_text("x", encoding="utf-8")
            payload = config_backup(root)
            self.assertGreater(len(payload), 10)
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                names = sorted(info.name for info in archive.getmembers())
            self.assertEqual(names, ["etc/config/network", "etc/freshtomato/state"])
            target = Path(tempfile.mkdtemp())
            try:
                written = restore_config(target, payload)
                self.assertIn("etc/config/network", written)
                self.assertEqual((target / "etc/config/network").read_text(encoding="utf-8"),
                                 "package network\n")
            finally:
                import shutil
                shutil.rmtree(target)
            bad = io.BytesIO()
            with tarfile.open(fileobj=bad, mode="w:gz") as archive:
                info = tarfile.TarInfo("etc/passwd")
                data = b"x"
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            with self.assertRaises(Unsupported):
                restore_config(Path(temp), bad.getvalue())

    def test_nfs_exports_write_nfsd_shares(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"nfs_enable": "1", "nfs_enable_v2": "0",
                          "nfs_exports": "/mnt/media<192.168.1.0/24<rw<sync<subtree_check<no_root_squash"})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set nfsd.global=nfsd", script)
            self.assertIn("set nfsd.global.enabled='1'", script)
            self.assertIn("set nfsd.ft_nfs_0=share", script)
            self.assertIn("set nfsd.ft_nfs_0.path='/mnt/media'", script)
            self.assertIn("add_list nfsd.ft_nfs_0.clients='192.168.1.0/24'", script)
            self.assertIn("add_list nfsd.ft_nfs_0.options='rw'", script)
            self.assertIn("add_list nfsd.ft_nfs_0.options='no_root_squash'", script)

    def test_nfs_rejects_bad_clients_and_options(self):
        for row in ("/mnt/media<not-an-ip<rw<sync<subtree_check<",
                    "/mnt/media<192.168.1.0/24<rw<sync<subtree_check<wildcard",
                    "relative/path<192.168.1.0/24<rw<sync<subtree_check<"):
            with self.assertRaises(ValueError):
                self.backend.save({"nfs_enable": "1", "nfs_enable_v2": "0", "nfs_exports": row})
            self.assertFalse(self.uci.calls)

    def test_nfs_rejects_manual_shares(self):
        self.uci.config["nfsd"] = {"manual": {".type": "share", "path": "/srv", "clients": ["*"]}}
        with self.assertRaises(Unsupported):
            self.backend.save({"nfs_enable": "1", "nfs_enable_v2": "0",
                               "nfs_exports": "/mnt/media<192.168.1.0/24<rw<sync<subtree_check<"})
        self.assertFalse(self.uci.calls)

    def test_nfs_state_is_exported_back_to_the_page(self):
        self.uci.config["nfsd"] = {
            "global": {".type": "nfsd", "enabled": "1"},
            "ft_nfs_0": {".type": "share", "path": "/mnt/media", "clients": ["192.168.1.0/24"],
                         "options": ["rw", "sync", "no_subtree_check"]}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["nfs_enable"], "1")
        self.assertEqual(nv["nfs_exports"], "/mnt/media<192.168.1.0/24<rw<sync<no_subtree_check<")


    def test_qos_writes_class_rules_and_script(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save(QOS_FORM)
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set freshtomato.qos=qos", script)
            self.assertIn("set freshtomato.qos.enabled='1'", script)
            self.assertIn("set freshtomato.qos.default_class='8'", script)
            sh = (root / "etc/freshtomato/qos.sh").read_text(encoding="utf-8")
            self.assertIn("htb rate", sh)
            self.assertIn("--dport 53", sh)
            self.assertIn("--dport 53", sh)

    def test_qos_rejects_cake_and_unported_options(self):
        for field in ("qos_stats", "ne_vegas", "wan_qos_encap", "wan_qos_overhead"):
            payload = dict(QOS_FORM)
            payload[field] = "1"
            with self.assertRaises(ValueError):
                self.backend.save(payload)
            self.assertFalse(self.uci.calls)
        with self.assertRaises(ValueError):
            self.backend.save(dict(QOS_FORM, qos_mode="2"))
        self.assertFalse(self.uci.calls)

    def test_qos_validates_percentages(self):
        for broken in ("60-100,60-100,0-0,0-0,0-0,0-0,0-0,0-0,0-0,0-0",
                       "5-3,0-0,0-0,0-0,0-0,0-0,0-0,0-0,0-0,0-0",
                       "5-10,5-10"):
            with self.assertRaises(ValueError):
                self.backend.save(dict(QOS_FORM, qos_orates=broken))
            self.assertFalse(self.uci.calls)

    def test_qos_rejects_unported_rule_features(self):
        for rule in ("0<<-1<d<53<1<<0:10<<0<DNS",
                     "0<<-1<d<53<0<http<<0<DNS"):
            with self.assertRaises(ValueError):
                self.backend.save(dict(QOS_FORM, qos_orules=rule))
            self.assertFalse(self.uci.calls)

    def test_qos_state_is_exported_back_to_the_page(self):
        self.uci.config["freshtomato"] = {"qos": {
            ".type": "qos", "enabled": "1", "obw": "700", "ibw": "16000",
            "classnames": "Service VOIP/Game Remote WWW Media HTTPS/Msgr Mail FileXfer P2P/Bulk Crawl",
            "orates": "5-100,5-30,5-100,5-70,5-70,5-70,5-70,5-100,5-30,1-1",
            "irates": "5-100,2-20,5-100,10-90,20-90,5-90,5-70,5-100,5-30,1-1",
            "default_class": "8", "leaf": "3"}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["qos_enable"], "1")
        self.assertEqual(nv["qos_default"], "8")
        self.assertEqual(nv["wan_qos_obw"], "700")


    def test_media_server_writes_minidlna(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"ms_enable": "1", "ms_ifname": "br0", "ms_dirs": "/mnt/media<A>/mnt/video<V",
                          "ms_dbdir": "/mnt/.minidlna", "ms_tivo": "0", "ms_stdlna": "0",
                          "ms_sas": "0", "ms_autoscan": "1", "ms_custom": "", "ms_port": "8200"})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set minidlna.config=minidlna", script)
            self.assertIn("set minidlna.config.enabled='1'", script)
            self.assertIn("add_list minidlna.config.media_dir='A,/mnt/media'", script)
            self.assertIn("add_list minidlna.config.media_dir='V,/mnt/video'", script)
            self.assertIn("add_list minidlna.config.interface='br0'", script)
            self.assertIn("set minidlna.config.db_dir='/mnt/.minidlna'", script)

    def test_media_server_rejects_unported_options(self):
        base = {"ms_enable": "1", "ms_ifname": "br0", "ms_dirs": "/mnt/media<A>",
                "ms_dbdir": "", "ms_tivo": "0", "ms_stdlna": "0", "ms_sas": "0",
                "ms_autoscan": "0", "ms_custom": "", "ms_port": "8200"}
        for field in ("ms_tivo", "ms_stdlna"):
            payload = dict(base)
            payload[field] = "1"
            with self.assertRaises(Unsupported):
                self.backend.save(payload)
            self.assertFalse(self.uci.calls)
        payload = dict(base)
        payload["ms_custom"] = "strict = yes"
        with self.assertRaises(Unsupported):
            self.backend.save(payload)
        self.assertFalse(self.uci.calls)

    def test_media_server_state_is_exported_back_to_the_page(self):
        self.uci.config["minidlna"] = {"config": {".type": "minidlna", "enabled": "1",
                                                  "media_dir": ["A,/mnt/media"], "interface": ["br0"],
                                                  "db_dir": "/mnt/.minidlna", "port": "8200"}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["ms_enable"], "1")
        self.assertEqual(nv["ms_dirs"], "/mnt/media<A")
        self.assertEqual(nv["ms_ifname"], "br0")

    def test_admin_access_writes_dropbear_and_ports(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"http_enable": "1", "https_enable": "1", "http_lanport": "80",
                          "https_lanport": "8443", "sshd_eas": "1", "sshd_remote": "0",
                          "sshd_pass": "1", "sshd_port": "2222", "sshd_forwarding": "0",
                          "sshd_motd": "0"})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set freshtomato.main.http_port='80'", script)
            self.assertIn("set freshtomato.main.port='8443'", script)
            dropbear = (root / "etc/config/dropbear").read_text(encoding="utf-8")
            self.assertIn("PasswordAuth 'on'", dropbear)
            self.assertIn("Port '2222'", dropbear)
            self.assertNotIn("Interface 'wan'", dropbear)

    def test_admin_access_refuses_disabling_https(self):
        with self.assertRaises(Unsupported):
            self.backend.save({"http_enable": "1", "https_enable": "0", "http_lanport": "80",
                               "https_lanport": "443", "sshd_eas": "1", "sshd_remote": "0",
                               "sshd_pass": "1", "sshd_port": "22", "sshd_forwarding": "0",
                               "sshd_motd": "0"})
        self.assertFalse(self.uci.calls)

    def test_admin_access_refuses_identical_ports(self):
        with self.assertRaises(ValueError):
            self.backend.save({"http_enable": "1", "https_enable": "1", "http_lanport": "443",
                               "https_lanport": "443", "sshd_eas": "1", "sshd_remote": "0",
                               "sshd_pass": "1", "sshd_port": "22", "sshd_forwarding": "0",
                               "sshd_motd": "0"})
        self.assertFalse(self.uci.calls)

    def test_adblock_writes_lists_and_script(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"adblock_enable": "1",
                          "adblock_blacklist": "1<https://example.com/list.txt<main list>1<https://example.org/b.txt<second>",
                          "adblock_whitelist": "good.example.com",
                          "adblock_path": "/mnt/adblock",
                          "adblock_limit": "1048576", "adblock_logs": "0",
                          "adblock_blacklist_custom": ""})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set freshtomato.adblock=adblock", script)
            self.assertIn("set freshtomato.adblock.enabled='1'", script)
            sh = (root / "etc/freshtomato/adblock.sh").read_text(encoding="utf-8")
            self.assertIn("/mnt/adblock", sh)
            self.assertIn("example.com/list.txt", sh)
            self.assertIn(r"good\.example\.com", sh)
            self.assertIn("1048576", sh)

    def test_adblock_rejects_bad_urls_and_paths(self):
        base = {"adblock_enable": "1", "adblock_whitelist": "", "adblock_path": "/mnt/adblock",
                "adblock_limit": "0", "adblock_logs": "0", "adblock_blacklist_custom": ""}
        for url in ("ftp://example.com/x", "javascript:alert(1)", "https://exa mple.com/x"):
            payload = dict(base)
            payload["adblock_blacklist"] = "1<%s<desc>" % url
            with self.assertRaises(ValueError):
                self.backend.save(payload)
            self.assertFalse(self.uci.calls)
        payload = dict(base)
        payload["adblock_path"] = "/root/adblock"
        with self.assertRaises(Unsupported):
            self.backend.save(payload)
        self.assertFalse(self.uci.calls)

    def test_adblock_state_is_exported_back_to_the_page(self):
        self.uci.config["freshtomato"] = {"adblock": {
            ".type": "adblock", "enabled": "1", "path": "/mnt/adblock", "limit": "1048576",
            "logs": "0", "whitelist": "good.example.com",
            "list0": encode_value("1<https://example.com/list.txt<main>")}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["adblock_enable"], "1")
        self.assertEqual(nv["adblock_blacklist"], "1<https://example.com/list.txt<main>>")
        self.assertEqual(nv["adblock_whitelist"], "good.example.com")

    def test_conntrack_writes_sysctl_file(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"ct_max": "8192", "ct_hashsize": "2048",
                          "ct_tcp_timeout": "0 7200 120 60 120 120 10 60 30 0",
                          "ct_udp_timeout": "30 180", "ct_timeout": "600 30",
                          "nf_l7in": "0", "nf_sip": "0", "nf_rtsp": "0", "nf_pptp": "0",
                          "nf_h323": "0", "nf_ftp": "0", "ipsec_pass": "0", "nf_ttl": "",
                          "fw_nat_tuning": "0"})
            data = (root / "etc/sysctl.d/10-freshtomato-conntrack.conf").read_text(encoding="utf-8")
            self.assertIn("nf_conntrack_tcp_timeout_established=7200", data)
            self.assertIn("nf_conntrack_tcp_timeout_syn_sent=120", data)
            self.assertIn("nf_conntrack_udp_timeout=30", data)
            self.assertIn("nf_conntrack_udp_timeout_stream=180", data)
            self.assertIn("nf_conntrack_generic_timeout=600", data)
            self.assertIn("nf_conntrack_icmp_timeout=30", data)
            self.assertIn("nf_conntrack_max=8192", data)
            self.assertIn("nf_conntrack_buckets=2048", data)

    def test_conntrack_rejects_unported_options(self):
        for field in ("nf_l7in", "nf_sip", "nf_ftp", "fw_nat_tuning"):
            payload = {"ct_max": "4096", "ct_hashsize": "1023",
                       "ct_tcp_timeout": "0 7200 120 60 120 120 10 60 30 0",
                       "ct_udp_timeout": "30 180", "ct_timeout": "600 30",
                       "nf_l7in": "0", "nf_sip": "0", "nf_rtsp": "0", "nf_pptp": "0",
                       "nf_h323": "0", "nf_ftp": "0", "ipsec_pass": "0", "nf_ttl": "",
                       "fw_nat_tuning": "0"}
            payload[field] = "1"
            with self.assertRaises(Unsupported):
                self.backend.save(payload)
            self.assertFalse(self.uci.calls)

    def test_conntrack_state_is_exported_back_to_the_page(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "etc/sysctl.d").mkdir(parents=True)
            (root / "etc/sysctl.d/10-freshtomato-conntrack.conf").write_text(
                "nf_conntrack_tcp_timeout_established=7200\nnf_conntrack_max=8192\n", encoding="utf-8")
            backend = Backend(uci=RecordingUci(), root=root)
            backend.interface_status = lambda name: {}
            nv = backend.nvram()
            self.assertTrue(nv["ct_tcp_timeout"].startswith("0 7200"))
            self.assertEqual(nv["ct_max"], "8192")

    def test_bwlimit_writes_rules_and_script(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"bwl_enable": "1", "bwl_lan_enable": "1", "bwl_lan1_enable": "0",
                          "bwl_lan2_enable": "0", "bwl_lan3_enable": "0",
                          "bwl_rules": "1<192.168.1.50<2048<4096<1024<2048<2<0<0<kid"})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set freshtomato.bwlimit=bwlimit", script)
            self.assertIn("set freshtomato.bwlimit.enabled='1'", script)
            sh = (root / "etc/freshtomato/bwlimit.sh").read_text(encoding="utf-8")
            self.assertIn("tc qdisc add dev", sh)
            self.assertIn("htb rate 2048kbit ceil 4096kbit", sh)
            self.assertIn("htb rate 1024kbit ceil 2048kbit", sh)
            self.assertIn("192.168.1.50/32", sh)
            uci.config["freshtomato"] = {"bwlimit": {".type": "bwlimit", "enabled": "1", "lan_enable": "1",
                                                     "rule0": encode_value("1<192.168.1.50<2048<4096<1024<2048<2<0<0<kid>")}}
            backend.refresh()
            backend.save({"bwl_enable": "0", "bwl_lan_enable": "1", "bwl_lan1_enable": "0",
                          "bwl_lan2_enable": "0", "bwl_lan3_enable": "0", "bwl_rules": ""})
            sh = (root / "etc/freshtomato/bwlimit.sh").read_text(encoding="utf-8")
            self.assertIn("cleanup", sh)
            self.assertNotIn("htb rate 2048kbit", sh)

    def test_bwlimit_rejects_connection_limits_and_other_bridges(self):
        with self.assertRaises(Unsupported):
            self.backend.save({"bwl_enable": "1", "bwl_lan_enable": "1", "bwl_lan1_enable": "0",
                               "bwl_lan2_enable": "0", "bwl_lan3_enable": "0",
                               "bwl_rules": "1<192.168.1.50<2048<4096<1024<2048<2<5<0<kid"})
        self.assertFalse(self.uci.calls)
        with self.assertRaises(Unsupported):
            self.backend.save({"bwl_enable": "1", "bwl_lan_enable": "1", "bwl_lan1_enable": "1",
                               "bwl_lan2_enable": "0", "bwl_lan3_enable": "0",
                               "bwl_rules": "1<192.168.1.50<2048<4096<1024<2048<2<0<0<kid"})
        self.assertFalse(self.uci.calls)

    def test_bwlimit_state_is_exported_back_to_the_page(self):
        self.uci.config["freshtomato"] = {"bwlimit": {".type": "bwlimit", "enabled": "1", "lan_enable": "1",
                                                     "rule0": encode_value("1<192.168.1.50<2048<4096<1024<2048<2<0<0<kid>")}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["bwl_enable"], "1")
        self.assertTrue(nv["bwl_rules"].startswith("1<192.168.1.50<2048"))

    def test_firewall_ping_policy_and_syncookies(self):
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            uci = RecordingUci()
            backend = Backend(uci=uci, root=root)
            backend.interface_status = lambda name: {}
            backend.save({"block_wan": "0", "ne_syncookies": "1", "block_wan_limit": "0",
                          "block_wan_limit_icmp": "0", "force_igmpv2": "0", "multicast_pass": "0",
                          "multicast_quickleave": "0", "udpxy_enable": "0", "udpxy_stats": "0",
                          "udpxy_clients": "0", "udpxy_port": "4022", "udpxy_wanface": "",
                          "wan_dhcp_pass": "0", "fw_blackhole": "0", "DSCP_fix_enable": "0",
                          "ne_snat": "0", "nf_loopback": "1", "fw_strict_input": "0",
                          "multicast_custom": ""})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("set firewall.ft_allow_ping=rule", script)
            self.assertIn("set firewall.ft_allow_ping.icmp_type='echo-request'", script)
            self.assertIn("set firewall.ft_allow_ping.target='ACCEPT'", script)
            sysctl = (root / "etc/sysctl.d/10-freshtomato.conf").read_text(encoding="utf-8")
            self.assertIn("net.ipv4.tcp_syncookies=1", sysctl)
            uci.config["firewall"]["ft_allow_ping"] = {".type": "rule", "enabled": "1"}
            backend.refresh()
            backend.save({"block_wan": "1", "ne_syncookies": "0", "block_wan_limit": "0",
                          "block_wan_limit_icmp": "0", "force_igmpv2": "0", "multicast_pass": "0",
                          "multicast_quickleave": "0", "udpxy_enable": "0", "udpxy_stats": "0",
                          "udpxy_clients": "0", "udpxy_port": "4022", "udpxy_wanface": "",
                          "wan_dhcp_pass": "0", "fw_blackhole": "0", "DSCP_fix_enable": "0",
                          "ne_snat": "0", "nf_loopback": "1", "fw_strict_input": "0",
                          "multicast_custom": ""})
            script = "\n".join(uci.calls[-1][0])
            self.assertIn("delete firewall.ft_allow_ping", script)
            self.assertNotIn("set firewall.ft_allow_ping=rule", script)
            self.assertFalse((root / "etc/sysctl.d/10-freshtomato.conf").exists())

    def test_firewall_rejects_unported_options(self):
        with self.assertRaises(Unsupported):
            self.backend.save({"block_wan": "1", "ne_syncookies": "0", "udpxy_enable": "1",
                               "block_wan_limit": "0", "block_wan_limit_icmp": "0", "force_igmpv2": "0",
                               "multicast_pass": "0", "multicast_quickleave": "0", "udpxy_stats": "0",
                               "udpxy_clients": "0", "udpxy_port": "4022", "udpxy_wanface": "",
                               "wan_dhcp_pass": "0", "fw_blackhole": "0", "DSCP_fix_enable": "0",
                               "ne_snat": "0", "nf_loopback": "1", "fw_strict_input": "0",
                               "multicast_custom": ""})
        self.assertFalse(self.uci.calls)

    def test_firewall_state_is_exported_back_to_the_page(self):
        self.uci.config["firewall"]["ft_allow_ping"] = {".type": "rule", "enabled": "1"}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["block_wan"], "0")
        del self.uci.config["firewall"]["ft_allow_ping"]
        self.backend.refresh()
        self.assertEqual(self.backend.nvram()["block_wan"], "1")

    def test_samba_shares_write_samba4_sections(self):
        script, packages = self.script({"smbd_enable": "1", "smbd_user": "", "smbd_passwd": "",
                                        "smbd_protocol": "1", "smbd_wgroup": "HOME", "smbd_cpage": "",
                                        "smbd_custom": "", "smbd_autoshare": "0", "smbd_master": "0",
                                        "smbd_wins": "0", "smbd_ifnames": "br0", "gro_disable": "0",
                                        "smbd_shares": "media</mnt/media<Movies<1<0>backup</mnt/backup<<0<1"})
        self.assertIn("set samba4.@samba[0].enabled='1'", script)
        self.assertIn("set samba4.@samba[0].interface='br0'", script)
        self.assertIn("set samba4.@samba[0].workgroup='HOME'", script)
        self.assertIn("set samba4.@samba[0].server_min_protocol='SMB2'", script)
        self.assertIn("set samba4.ft_share_0=sambashare", script)
        self.assertIn("set samba4.ft_share_0.path='/mnt/media'", script)
        self.assertIn("set samba4.ft_share_0.read_only='0'", script)
        self.assertIn("set samba4.ft_share_0.guest_ok='1'", script)
        self.assertIn("set samba4.ft_share_1.browseable='0'", script)
        self.assertEqual(packages, {"samba4"})

    def test_samba_rejects_authentication_without_credentials(self):
        with self.assertRaises(ValueError):
            self.backend.save({"smbd_enable": "2", "smbd_user": "", "smbd_passwd": "", "smbd_protocol": "1",
                               "smbd_wgroup": "HOME", "smbd_custom": "", "smbd_autoshare": "0",
                               "smbd_master": "0", "smbd_wins": "0", "smbd_ifnames": "br0", "gro_disable": "0",
                               "smbd_shares": ""})
        self.assertFalse(self.uci.calls)

    def test_samba_rejects_manual_shares_and_custom_config(self):
        self.uci.config["samba4"] = {"manual": {".type": "sambashare", "name": "x", "path": "/srv"}}
        with self.assertRaises(Unsupported):
            self.backend.save({"smbd_enable": "1", "smbd_user": "", "smbd_passwd": "", "smbd_protocol": "1",
                               "smbd_wgroup": "HOME", "smbd_custom": "", "smbd_autoshare": "0",
                               "smbd_master": "0", "smbd_wins": "0", "smbd_ifnames": "br0", "gro_disable": "0",
                               "smbd_shares": ""})
        self.assertFalse(self.uci.calls)
        self.uci.config["samba4"] = {}
        self.backend.refresh()
        with self.assertRaises(Unsupported):
            self.backend.save({"smbd_enable": "1", "smbd_custom": "browseable = yes", "smbd_protocol": "1",
                               "smbd_wgroup": "HOME", "smbd_autoshare": "0", "smbd_master": "0",
                               "smbd_wins": "0", "smbd_ifnames": "br0", "gro_disable": "0", "smbd_shares": ""})

    def test_samba_state_is_exported_back_to_the_page(self):
        self.uci.config["samba4"] = {
            "@samba[0]": {".type": "samba", "enabled": "1", "interface": "br0", "workgroup": "HOME",
                          "server_min_protocol": "SMB2"},
            "ft_share_0": {".type": "sambashare", "name": "media", "path": "/mnt/media", "read_only": "0"}}
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["smbd_enable"], "1")
        self.assertEqual(nv["smbd_wgroup"], "HOME")
        self.assertEqual(nv["smbd_ifnames"], "br0")
        self.assertEqual(nv["smbd_shares"], "media</mnt/media<<1<0")

    def test_wan_mac_override_writes_device_section(self):
        script, packages = self.script({"wan_mac": "AA:BB:CC:DD:EE:01"})
        self.assertIn("set network.wan.macaddr='aa:bb:cc:dd:ee:01'", script)
        self.assertEqual(packages, {"network"})

    def test_wan_mac_rejects_multicast(self):
        with self.assertRaises(ValueError):
            self.backend.save({"wan_mac": "01:bb:cc:dd:ee:01"})
        self.assertFalse(self.uci.calls)
        with self.assertRaises(ValueError):
            self.backend.save({"wan_mac": "zz:bb:cc:dd:ee:01"})
        self.assertFalse(self.uci.calls)

    def test_wan_mac_export_is_the_current_runtime_address(self):
        self.backend.refresh()
        nv = self.backend.nvram()
        self.assertEqual(nv["wan_mac"], nv["wan_hwaddr"])


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cron = self.root / "etc/crontabs/root"
        self.cron.parent.mkdir(parents=True)
        self.cron.write_text("0 4 * * * echo manual\n", encoding="utf-8")
        self.uci = RecordingUci()
        self.backend = Backend(uci=self.uci, root=self.root)
        self.backend.interface_status = lambda name: {}

    def tearDown(self):
        self.temp.cleanup()

    def set_uci_schedule(self, schedule):
        self.uci.config.setdefault("freshtomato", {})["schedule"] = dict({".type": "schedule"}, **schedule)
        self.backend.refresh()

    def test_scheduler_writes_uci_marked_crontab_and_scripts(self):
        command = "echo 'hello' && printf '%s\\n' done\r\nreboot\r\n"
        packages, address = self.backend.save({
            "sch_rboot": "1,210,127",
            "sch_rcon": "1,-720,62",
            "sch_c1": "1,-15,31",
            "sch_c1_cmd": command,
            "sch_c2": "0,-30,127",
            "sch_c2_cmd": "echo disabled",
            "sch_c3": "1,0,0",
            "sch_c3_cmd": "logger midnight",
        })
        self.assertEqual(packages, {"freshtomato"})
        self.assertEqual(address, "192.168.1.1")
        script = "\n".join(self.uci.calls[-1][0])
        self.assertIn("set freshtomato.schedule=schedule", script)
        self.assertIn("set freshtomato.schedule.rboot='1,210,127'", script)
        self.assertIn("set freshtomato.schedule.c1='1,-15,31'", script)
        self.assertIn("set freshtomato.schedule.c1_cmd=", script)
        self.assertIn("\\n", script)
        self.assertTrue(all("\x00" not in line for line in script.splitlines()))
        cron = self.cron.read_text(encoding="utf-8")
        self.assertIn("0 4 * * * echo manual\n", cron)
        for line in (
            "30 3 * * * /sbin/reboot",
            "*/720 * * * 1,2,3,4,5 /sbin/ifdown wan; sleep 2; /sbin/ifup wan",
            "*/15 * * * 0,1,2,3,4 /bin/sh /etc/freshtomato/schedules/c1.sh",
            "0 0 * * * /bin/sh /etc/freshtomato/schedules/c3.sh",
        ):
            self.assertIn(line + "\n", cron)
        self.assertNotIn("c2.sh", cron)
        self.assertNotIn("disabled", cron)
        self.assertIn(CRON_BEGIN, cron)
        self.assertIn(CRON_END, cron)
        schedules = self.root / "etc/freshtomato/schedules"
        normalized = command.replace("\r\n", "\n")
        self.assertEqual((schedules / "c1.sh").read_bytes(), normalized.encode("utf-8"))
        self.assertNotIn(b"\r", (schedules / "c1.sh").read_bytes())
        self.assertEqual((schedules / "c3.sh").read_text(encoding="utf-8"), "logger midnight")
        self.assertEqual((schedules / "c2.sh").read_text(encoding="utf-8"), "echo disabled")

    def test_scheduler_disable_removes_block_and_script_but_keeps_manual_cron(self):
        self.backend.save({"sch_c1": "1,15,127", "sch_c1_cmd": "echo hi"})
        self.assertIn(CRON_BEGIN, self.cron.read_text(encoding="utf-8"))
        self.set_uci_schedule({"c1": "1,15,127", "c1_cmd": encode_value("echo hi")})
        self.backend.save({"sch_c1": "0,15,127", "sch_c1_cmd": ""})
        self.assertEqual(self.cron.read_text(encoding="utf-8"), "0 4 * * * echo manual\n")
        self.assertFalse((self.root / "etc/freshtomato/schedules/c1.sh").exists())

    def test_scheduler_validation_aborts_before_uci_and_preserves_crontab(self):
        before = self.cron.read_text(encoding="utf-8")
        cases = [
            ({"sch_c1": "1,1440,127", "sch_c1_cmd": "echo x"}, "时间"),
            ({"sch_rboot": "1,-30,127"}, "间隔"),
            ({"sch_c1": "1,-15,127", "sch_c1_cmd": ""}, "必须填写命令"),
            ({"sch_c1": "1,-15,127", "sch_c1_cmd": "x" * 2049}, "2048"),
            ({"sch_c1": "1,-15,128", "sch_c1_cmd": "echo x"}, "星期"),
            ({"sch_c1": "1,-15,127", "sch_c1_cmd": "echo\x00x"}, "NUL"),
            ({"sch_c2": "not-a-schedule"}, "格式"),
        ]
        for fields, message in cases:
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ValueError, message):
                    self.backend.save(fields)
                self.assertFalse(self.uci.calls)
                self.assertEqual(self.cron.read_text(encoding="utf-8"), before)
                self.assertFalse((self.root / "etc/freshtomato/schedules").exists())

    def test_scheduler_rejects_broken_managed_block_before_uci(self):
        broken = "# >>> freshtomato-ui scheduler >>>\n30 3 * * * /sbin/reboot\n"
        self.cron.write_text(broken, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "标记不完整"):
            self.backend.save({"sch_rboot": "1,180,127"})
        self.assertFalse(self.uci.calls)
        self.assertEqual(self.cron.read_text(encoding="utf-8"), broken)

    def test_scheduler_value_encoding_roundtrips_single_line_uci(self):
        command = "echo 'a/b' \"x\" \\ $(id)\nline2\ttab\r\n中文\x01"
        encoded = encode_value(command)
        self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in encoded))
        self.assertEqual(decode_value(encoded), command)
        export = "package freshtomato\nconfig schedule 'schedule'\n option c1_cmd " + q(encoded) + "\n"
        parsed = parse_export(export)
        self.assertEqual(decode_value(parsed["freshtomato"]["schedule"]["c1_cmd"]), command)
        with self.assertRaises(ValueError):
            decode_value("bad\\q")

    def test_scheduler_nvram_reads_schedule_and_decodes_command(self):
        self.set_uci_schedule({"rboot": "1,180,127", "c1": "1,-5,127", "c1_cmd": encode_value("echo hi\necho bye")})
        nv = self.backend.nvram()
        self.assertEqual(nv["sch_rboot"], "1,180,127")
        self.assertEqual(nv["sch_c1"], "1,-5,127")
        self.assertEqual(nv["sch_c1_cmd"], "echo hi\necho bye")


class TemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (WWW / "defaults.json").exists():
            raise RuntimeError("Run scripts/fetch_gui.py and scripts/build_gui.py before tests")
        cls.backend = Backend(json.loads((WWW / "defaults.json").read_text(encoding="utf-8")), demo=True)
        cls.renderer = Renderer(cls.backend, WWW)

    def test_literals_match_tomato_decoder_and_escape_script_end(self):
        encoded = js({"name": "a'\\\n</script>中文", "items": [1, 2]})
        self.assertNotIn("</script>", encoded)
        self.assertIn("\\x27", encoded)
        self.assertIn("\\x5c", encoded)
        self.assertIn("\\x0a", encoded)
        self.assertIn("中文", encoded)

    def test_primary_pages_render_original_ui_without_asp_tokens(self):
        pages = ["status-overview.asp", "status-data.jsx", "wireless.jsx", "basic-network.asp", "basic-ident.asp", "basic-time.asp", "basic-static.asp", "forward-basic.asp", "status-devices.asp", "tools-wol.asp", "tools-shell.asp", "tools-ping.asp", "isup.jsx"]
        for name in pages:
            with self.subTest(page=name):
                page = self.renderer.render(name, "test-csrf")
                self.assertNotIn("<%", page)
                if name.endswith(".asp"):
                    self.assertIn("FreshTomato", page)
                    self.assertIn("移植状态", page)
                    self.assertIn('<html lang="zh-CN">', page)
                    self.assertIn('<script src="/zh-cn.js"></script>', page)
        scheduler = self.renderer.render("admin-sched.asp", "test-csrf")
        self.assertIn('name="ft-port-mode" content="partial"', scheduler)

    def test_chinese_localization_dictionary_is_valid(self):
        script = (ROOT / "package/freshtomato-ui/files/zh-cn.js").read_text(encoding="utf-8")
        match = re.search(r"var DICT = (\{.*?\});\s*\n\s*var hasOwn", script, re.S)
        self.assertIsNotNone(match)
        dictionary = json.loads(match[1])
        self.assertGreater(len(dictionary), 500)
        self.assertEqual(dictionary["Router Name"], "路由器名称")
        self.assertEqual(dictionary["Save"], "保存")
        self.assertEqual(dictionary["Status"], "状态")
        for key, value in dictionary.items():
            with self.subTest(key=key):
                self.assertIsInstance(key, str)
                self.assertIsInstance(value, str)
                self.assertTrue(key and value.strip())
                self.assertNotIn("</script", value.lower())
                self.assertNotIn("__DICT__", value)
        self.assertIn("MutationObserver", script)

    def test_unknown_template_function_does_not_execute(self):
        with self.assertRaises(ValueError):
            self.renderer.directive("system", ["touch /tmp/owned"], {}, {})

    def test_every_imported_template_has_a_known_handler(self):
        for path in WWW.iterdir():
            if path.suffix in {'.asp', '.jsx'}:
                with self.subTest(page=path.name):
                    self.assertNotIn('<%', self.renderer.render(path.name, 'test-csrf'))

    def test_ajax_data_preserves_inserted_strings_but_removes_template_comments(self):
        self.backend.defaults['literal_comment'] = 'a/* literal */b'
        try:
            text = self.renderer.render('status-data.jsx', 'test', data_only=True)
            self.assertIn("'literal_comment':'a/* literal */b'", text)
            self.assertNotIn(' * Tomato GUI', text)
            self.assertIn("anonupdate={'update':'no'", text)
        finally:
            self.backend.defaults.pop('literal_comment', None)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LimitedServer(("127.0.0.1", 0), Handler)
        cls.server.app = App(WWW, demo=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:" + str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def setUp(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def login(self):
        with self.opener.open(self.base + "/login") as response:
            page = response.read().decode()
        nonce = re.search(r'name="_http_id" value="([^"]+)"', page)[1]
        values = urllib.parse.urlencode({"_http_id": nonce, "password": "preview"}).encode()
        with self.opener.open(self.base + "/login", values) as response:
            response.read()
        with self.opener.open(self.base + "/basic-ident.asp") as response:
            return re.search(r"'http_id':'([^']+)'", response.read().decode())[1]

    def test_unauthenticated_requests_cannot_access_or_execute(self):
        with self.opener.open(self.base + "/status-overview.asp") as response:
            self.assertTrue(response.url.endswith("/login"))
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.opener.open(self.base + "/shell.cgi", b"command=id")
        self.assertEqual(error.exception.code, 403)

    def test_login_cookie_and_authenticated_script(self):
        csrf = self.login()
        values = urllib.parse.urlencode({"_http_id": csrf}).encode()
        request = urllib.request.Request(self.base + "/status-data.jsx", data=values, headers={"Content-Type": "text/plain;charset=UTF-8"})
        with self.opener.open(request) as response:
            self.assertIn("sysinfo=", response.read().decode())
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")

    def test_missing_csrf_and_cross_origin_are_rejected(self):
        csrf = self.login()
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.opener.open(self.base + "/tomato.cgi", b"router_name=bad")
        self.assertEqual(error.exception.code, 403)
        request = urllib.request.Request(self.base + "/tomato.cgi", urllib.parse.urlencode({"_http_id": csrf}).encode(), headers={"Origin": "https://evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.opener.open(request)
        self.assertEqual(error.exception.code, 403)

    def test_demo_cannot_write_or_execute_shell(self):
        csrf = self.login()
        for endpoint, fields in (("tomato.cgi", {"router_name": "bad"}), ("shell.cgi", {"command": "echo bad"})):
            fields["_http_id"] = csrf
            with self.assertRaises(urllib.error.HTTPError) as error:
                self.opener.open(self.base + "/" + endpoint, urllib.parse.urlencode(fields).encode())
            self.assertEqual(error.exception.code, 422)

    def test_iptmon_aggregates_conntrack_counters(self):
        import tempfile as _tempfile
        from server import iptmon_data
        with _tempfile.NamedTemporaryFile("w", suffix=".ct", delete=False, encoding="utf-8") as handle:
            handle.write(
                "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.5 dst=1.1.1.1 sport=5000 dport=443 bytes=1000\n"
                "ipv4 2 udp 17 30 src=192.168.1.5 dst=8.8.8.8 sport=6000 dport=53 bytes=200\n"
                "ipv4 2 tcp 6 431999 ESTABLISHED src=203.0.113.9 dst=192.168.1.7 sport=443 dport=5001 bytes=300\n")
            path = handle.name
        try:
            body = iptmon_data(path)
        finally:
            Path(path).unlink()
        self.assertTrue(body.startswith("iptmon={"))
        self.assertIn("'192.168.1.5':{rx:1200,tx:0}", body)
        self.assertIn("'192.168.1.7':{rx:0,tx:300}", body)

    def test_iptmon_endpoint_is_served(self):
        csrf = self.login()
        data = urllib.parse.urlencode({"_http_id": csrf, "exec": "iptmon"}).encode()
        request = urllib.request.Request(self.base + "/update.cgi", data=data,
                                         headers={"Content-Type": "text/plain;charset=UTF-8"})
        with self.opener.open(request) as response:
            body = response.read().decode()
            self.assertIn("iptmon=", body)
            self.assertIn("application/javascript", response.headers["Content-Type"])

    def test_upnp_lease_endpoint_is_served(self):
        self.login()
        with self.opener.open(self.base + "/upnp.cgi") as response:
            body = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn("s:mupnp_data=", body)
            self.assertIn("application/javascript", response.headers["Content-Type"])

    def test_scheduler_page_is_served_as_writable_partial_page(self):
        self.login()
        with self.opener.open(self.base + "/admin-sched.asp") as response:
            page = response.read().decode()
        self.assertEqual(response.status, 200)
        self.assertIn('name="ft-port-mode" content="partial"', page)
        self.assertIn("sch_c1_cmd", page)

    def test_chinese_localization_script_is_served_after_login(self):
        self.login()
        with self.opener.open(self.base + "/zh-cn.js") as response:
            script = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn("application/javascript", response.headers["Content-Type"])
            self.assertIn("var DICT = {", script)
            self.assertIn("MutationObserver", script)


class BuildTests(unittest.TestCase):
    def test_prepare_removes_all_three_luci_entry_points_and_retains_non_ui_defaults(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = {
                'include/target.mk': 'DEFAULT_PACKAGES.router:=dnsmasq-full firewall4 default-settings luci luci-proto-ipv6 luci-app-upnp curl\n',
                'target/linux/x86/Makefile': 'DEFAULT_PACKAGES += kmod-igc autocore-x86 automount\n',
                'feeds.conf.default': 'src-git packages https://example.org/packages\nsrc-git luci https://example.org/luci\n',
                'package/lean/autocore/Makefile': '\t$(INSTALL_BIN) ./files/x86/autocore $(1)/etc/init.d/autocore\n\t$(INSTALL_DATA) ./files/x86/index.htm $(1)/etc/index.htm\n\t$(INSTALL_BIN) ./files/60-autocore-reload-rpcd $(1)/etc/uci-defaults/\n\t$(CP) ./files/luci-mod-status-autocore.json $(1)/usr/share/rpcd/acl.d/\n',
            }
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            prepare(root)
            self.assertEqual((root/'include/target.mk').read_text().split(), ['DEFAULT_PACKAGES.router:=dnsmasq-full', 'firewall4', 'curl'])
            self.assertNotIn('src-git luci', (root/'feeds.conf.default').read_text())
            self.assertIn('kmod-igc autocore-x86 automount', (root/'target/linux/x86/Makefile').read_text())
            autocore = (root/'package/lean/autocore/Makefile').read_text()
            self.assertIn('init.d/autocore', autocore)
            self.assertNotIn('luci', autocore)
            self.assertNotIn('index.htm', autocore)
            (root/'.config').write_text('CONFIG_PACKAGE_freshtomato-ui=y\nCONFIG_PACKAGE_rpcd-mod-luci=y\n')
            with self.assertRaisesRegex(RuntimeError, 'LuCI selected'):
                check_config(root)

    def test_audit_rejects_luci_and_requires_real_rootfs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifests = root / "bin/targets/x86/64"
            manifests.mkdir(parents=True)
            (manifests / "firmware.manifest").write_text("freshtomato-ui - 0.1\nluci-base - 1\n")
            with self.assertRaisesRegex(RuntimeError, "LuCI packages"):
                audit(root)
            (manifests / "firmware.manifest").write_text("freshtomato-ui - 0.1\n")
            with self.assertRaisesRegex(RuntimeError, "actual x86 root"):
                audit(root)


if __name__ == "__main__":
    unittest.main()
