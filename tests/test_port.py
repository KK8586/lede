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
from uci_backend import Backend, DEMO, Unsupported, parse_export, q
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
            self.backend.save({"router_name": "valid", "qos_enable": "1"})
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
