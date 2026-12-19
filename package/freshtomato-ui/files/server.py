#!/usr/bin/env python3
"""LAN-only HTTPS management server for the FreshTomato/OpenWrt port."""
import argparse
from collections import defaultdict, deque
import ctypes
import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

from template import Renderer, assignment, js
from uci_backend import Backend, Unsupported, integer, read_text, run

LOG = logging.getLogger("freshtomato")
MAX_BODY = 256 * 1024


class RootAuth:
    def __init__(self, demo=False):
        self.demo = demo

    def password_hash(self):
        if self.demo:
            return "preview"
        for line in read_text("/etc/shadow").splitlines():
            fields = line.split(":")
            if fields[0] == "root" and len(fields) >= 2:
                return fields[1]
        raise ValueError("无法读取 root 密码，请通过 SSH 检查 /etc/shadow")

    def empty(self):
        return self.password_hash() == ""

    def verify(self, password):
        if len(password) > 128:
            return False
        if self.demo:
            return secrets.compare_digest(password, "preview")
        hashed = self.password_hash()
        if not hashed or hashed.startswith(("!", "*")):
            return False
        libc = ctypes.CDLL(None)
        crypt = libc.crypt
        crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        crypt.restype = ctypes.c_char_p
        result = crypt(password.encode("utf-8"), hashed.encode("utf-8"))
        return bool(result) and secrets.compare_digest(result, hashed.encode("utf-8"))

    def change(self, password):
        if self.demo:
            raise Unsupported("只读预览不允许修改系统密码")
        if not 8 <= len(password) <= 128 or any(ord(c) < 32 for c in password):
            raise ValueError("密码需要 8 到 128 个字符，不能包含换行或控制字符")
        if shutil.which("chpasswd"):
            run(["chpasswd"], input="root:" + password + "\n")
        else:
            run(["passwd", "root"], input=password + "\n" + password + "\n")


class Sessions:
    def __init__(self):
        self.values = {}
        self.attempts = defaultdict(deque)
        self.lock = threading.RLock()

    def create(self, authenticated=False):
        with self.lock:
            now = time.monotonic()
            self.values = {k: v for k, v in self.values.items() if v["expires"] > now}
            while len(self.values) >= 128:
                self.values.pop(next(iter(self.values)))
            token = secrets.token_urlsafe(32)
            self.values[token] = {"csrf": secrets.token_urlsafe(32), "authenticated": authenticated,
                                  "expires": now + (1800 if authenticated else 300)}
            return token, self.values[token]

    def get(self, token):
        with self.lock:
            session = self.values.get(token)
            if not session or session["expires"] < time.monotonic():
                self.values.pop(token, None)
                return None
            if session["authenticated"]:
                session["expires"] = time.monotonic() + 1800
            return session

    def allow_attempt(self, ip):
        with self.lock:
            now = time.monotonic()
            attempts = self.attempts[ip]
            while attempts and now - attempts[0] >= 60:
                attempts.popleft()
            if len(attempts) >= 8:
                return False
            attempts.append(now)
            if len(self.attempts) > 256:
                self.attempts.pop(next(iter(self.attempts)))
            return True


def iptmon_data(path="/proc/net/nf_conntrack"):
    """Aggregate conntrack byte counters per LAN address for the realtime page."""
    totals = {}
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        if not any(field.startswith("src=") for field in fields):
            continue
        if not any(field.startswith("bytes=") for field in fields):
            continue
        src = dst = None
        rx = tx = 0
        for field in fields:
            if field.startswith("src="):
                src = field[4:]
            elif field.startswith("dst="):
                dst = field[4:]
            elif field.startswith("bytes="):
                try:
                    rx = int(field[6:])
                except ValueError:
                    rx = 0
        if not src or not dst:
            continue
        # Treat the LAN side as the local address and count its traffic in both directions.
        if src.startswith("192.168.") or src.startswith("10.") or src.startswith("172."):
            local, remote, outbound = src, dst, False
        elif dst.startswith("192.168.") or dst.startswith("10.") or dst.startswith("172."):
            local, remote, outbound = dst, src, True
        else:
            continue
        entry = totals.setdefault(local, [0, 0])
        if outbound:
            # The LAN host is the source, so this is upload traffic.
            entry[1] += rx
        else:
            # The LAN host is the destination, so this is download traffic.
            entry[0] += rx
    parts = []
    for address, (received, sent) in sorted(totals.items()):
        parts.append("'" + address + "':{rx:" + str(received) + ",tx:" + str(sent) + "}")
    return "iptmon={" + ",".join(parts) + "}\n"


def document(title, content):
    return '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + html.escape(title) + '</title><style>body{font:15px system-ui;background:#f0f1f3;color:#252525;margin:5vh auto;max-width:960px;padding:20px}main{background:white;padding:30px;border-top:5px solid #b8272f}h1{font-size:25px}input,button{font:inherit;padding:9px;margin:8px 0;max-width:90%}label{display:block}button{background:#a9252b;color:#fff;border:0;cursor:pointer}a{color:#a9252b}td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left}.notice{background:#fff2c6;padding:12px}code{overflow-wrap:anywhere}</style><main><a href="/">FreshTomato / LEDE</a><h1>' + html.escape(title) + '</h1>' + content + '</main></html>'


class App:
    def __init__(self, www, demo=False, auth=None, backend=None):
        self.www = Path(www).resolve()
        defaults = json.loads((self.www / "defaults.json").read_text(encoding="utf-8"))
        self.backend = backend or Backend(defaults, demo=demo)
        self.renderer = Renderer(self.backend, self.www)
        self.auth = auth or RootAuth(demo)
        self.sessions = Sessions()
        self.demo = demo
        self.auth_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "FreshTomato-OpenWrt/0.1"

    @property
    def app(self):
        return self.server.app

    def setup(self):
        super().setup()
        self.connection.settimeout(20)

    def log_message(self, message, *args):
        # URLs can carry CSRF tokens. Never write query strings to the system log.
        LOG.debug("%s %s %s", self.client_address[0], self.command, urlsplit(self.path).path)

    def respond(self, body, status=200, content_type="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        svg = content_type.startswith('image/svg+xml')
        self.send_header("X-Frame-Options", "SAMEORIGIN" if svg else "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "frame-ancestors " + ("'self'" if svg else "'none'") + "; base-uri 'self'; object-src 'self'")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, location, cookie=None):
        headers = {"Location": location}
        if cookie:
            headers["Set-Cookie"] = cookie
        self.respond("", 303, headers=headers)

    def cookie(self, token, *, expire=False):
        secure = "" if self.app.demo else "; Secure"
        return "ft_session=" + token + "; Path=/; HttpOnly; SameSite=Strict" + secure + ("; Max-Age=0" if expire else "")

    def session(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
            token = cookies["ft_session"].value if "ft_session" in cookies else ""
        except Exception:
            token = ""
        return token, self.app.sessions.get(token)

    def fields(self):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Unsupported transfer encoding")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_BODY:
            raise ValueError("请求过大")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0]
        # Upstream XmlHttp.post sends its encoded form as text/plain.
        if content_type not in {"application/x-www-form-urlencoded", "text/plain"}:
            raise ValueError("只接受表单请求")
        values = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True, max_num_fields=4096)
        if any(len(v) != 1 for v in values.values()):
            raise ValueError("表单中有重复字段，请刷新页面")
        return {key: value[0] for key, value in values.items()}

    def same_origin(self):
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc != self.headers.get("Host"):
            raise PermissionError("请求来源不匹配")
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            raise PermissionError("拒绝跨站请求")

    def csrf(self, session, fields):
        self.same_origin()
        if not session or not secrets.compare_digest(session["csrf"], fields.get("_http_id", "")):
            raise PermissionError("会话已过期或校验失败，请刷新页面重新登录")

    def login_page(self):
        token, session = self.app.sessions.create()
        empty = self.app.auth.empty()
        body = '<p>' + ('首次使用，请设置 root 管理密码。此密码同时用于 SSH。' if empty else '使用系统 root 密码登录。') + '</p>'
        if self.app.demo:
            body += '<p class="notice">本地只读预览，演示密码：<code>preview</code>。</p>'
        body += '<form action="/login" method="post"><input type="hidden" name="_http_id" value="' + session["csrf"] + '"><label>' + ('新密码' if empty else 'root 密码') + '<br><input type="password" name="password" required autocomplete="' + ('new-password' if empty else 'current-password') + '"></label>'
        if empty:
            body += '<label>确认新密码<br><input type="password" name="confirm" required autocomplete="new-password"></label>'
        body += '<button>' + ('设置密码并登录' if empty else '登录') + '</button></form>'
        self.respond(document("管理登录", body), headers={"Set-Cookie": self.cookie(token)})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            self.get()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception as error:
            LOG.error("GET failed: %s", type(error).__name__)
            self.respond(document("页面未能加载", html.escape(str(error)) + '<p><a href="/port-status.asp">查看移植状态</a></p>'), 500)

    def get(self):
        split = urlsplit(self.path)
        path = split.path
        token, session = self.session()
        if path == "/login":
            return self.login_page()
        if not session or not session["authenticated"]:
            return self.redirect("/login")
        if path in {"/logout", "/logout.asp"}:
            # Logout changes only this local browser session.
            with self.app.sessions.lock:
                self.app.sessions.values.pop(token, None)
            return self.redirect("/login", self.cookie("", expire=True))
        if path == "/":
            return self.redirect("/status-overview.asp")
        if path == "/upnp.cgi":
            leases = []
            if not self.app.demo:
                for candidate in ("/var/run/miniupnpd.leases", "/tmp/miniupnpd.leases"):
                    if Path(candidate).is_file():
                        for line in read_text(candidate).splitlines():
                            fields = line.split(":")
                            if len(fields) >= 5 and fields[0] in {"TCP", "UDP"}:
                                proto, ext_port, client, int_port, stamp = fields[:5]
                                desc = fields[5] if len(fields) > 5 else ""
                                leases.append(f"{proto} {int(ext_port) if ext_port.isdigit() else 0} {client} "
                                              f"{int(int_port) if int_port.isdigit() else 0} [{stamp}] {desc}")
                        break
            return self.respond("s:mupnp_data='" + "\n".join(leases).replace("'", "\\'") + "'\n",
                                content_type="application/javascript; charset=utf-8")
        if path == "/zh-cn.js":            return self.respond(Path(__file__).with_name("zh-cn.js").read_bytes(), content_type="application/javascript; charset=utf-8")
        if path.startswith("/cfg/") or path == "/config-backup.tar.gz":
            if self.app.demo:
                return self.respond("只读预览不会导出配置", 403, "text/plain; charset=utf-8")
            name = path[len("/cfg/"):] if path.startswith("/cfg/") else "freshtomato-backup"
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
                return self.respond("Not found", 404, "text/plain")
            import datetime as _dt
            self.backend.refresh()
            with self.app.backend.lock:
                from uci_backend import config_backup
                payload = config_backup(self.app.backend.root)
            return self.respond(payload, content_type="application/gzip", headers={
                "Content-Disposition": 'attachment; filename="' + name + '-' +
                _dt.datetime.now().strftime("%Y%m%d") + '.tar.gz"'})
        if path == "/reboot.asp":
            return self.respond(document("正在重启", '<p>请等待约一分钟后重新登录。</p><a href="/login">返回登录</a><meta http-equiv="refresh" content="60;url=/login">'))
        if path in {"/basic.asp", "/admin.asp", "/status.asp", "/forward.asp"}:
            return self.redirect({"/basic.asp": "/basic-ident.asp", "/admin.asp": "/port-status.asp", "/status.asp": "/status-overview.asp", "/forward.asp": "/forward-basic.asp"}[path])
        if path == "/port-status.asp":
            return self.respond(document("移植状态 · 开发版", '<p class="notice">此工程尚未完成整套功能移植，未通过路由器实机验证。请先在虚拟机测试。</p><table><tr><th>功能</th><th>状态</th></tr><tr><td>FreshTomato 原始界面与主题资源</td><td>从记录的上游提交导入；保留完整菜单</td></tr><tr><td>登录、管理密码、主机名、WAN DHCP/静态/PPPoE、LAN IPv4/DHCP 地址池、IPv4 DHCP 绑定、IPv4 端口转发、DMZ、UPnP IGD/PCP、DDNS、静态路由、计划任务、系统脚本、日志设置、NTP</td><td>已编写 OpenWrt 适配，需要固件运行验证</td></tr><tr><td>系统状态、设备列表、实时接口流量、日志、Ping、路由追踪、WOL、Shell</td><td>读取 OpenWrt 数据或调用本机工具；依赖实际安装的命令</td></tr><tr><td>VPN、QoS、NAS、流量历史、IPv6 设置、UPnP 管理以外的网络应用、接入限制、端口触发、无线、备份/恢复/升级</td><td>尚未移植，不能应用配置；OpenWrt 原有服务可通过 SSH 管理</td></tr><tr><td>Broadcom 无线、交换芯片、CFE、NVRAM/JFFS</td><td>通用 x86 不支持；硬件状态不模拟</td></tr><tr><td>LuCI</td><td>构建时移除选择与安装入口，并检查根文件系统</td></tr></table><p><a href="/status-overview.asp">返回原版界面</a> · <a href="/account.asp">修改 root 密码</a></p>'))
        if path == "/account.asp":
            body = '<p>修改系统 root 密码，同时更改 SSH 登录密码。</p><form action="/account" method="post"><input type="hidden" name="_http_id" value="' + session["csrf"] + '"><label>当前密码<br><input type="password" name="current" required autocomplete="current-password"></label><label>新密码<br><input type="password" name="password" minlength="8" required autocomplete="new-password"></label><label>确认新密码<br><input type="password" name="confirm" required autocomplete="new-password"></label><button>保存密码</button></form>'
            return self.respond(document("管理密码", body))
        if path.startswith("/logs/"):
            output = "只读预览没有系统日志" if self.app.demo else run(["logread"], timeout=10)
            return self.respond(output[-200000:], content_type="text/plain; charset=utf-8")
        if not re.fullmatch(r"/[A-Za-z0-9_.-]+", path):
            return self.respond("Not found", 404, "text/plain")
        name = path[1:]
        file = self.app.www / name
        if not file.is_file() or file.suffix not in {".asp", ".jsx", ".js", ".css", ".svg", ".png", ".gif", ".ico", ".html"}:
            return self.respond("Not found", 404, "text/plain")
        types = {".js": "application/javascript; charset=utf-8", ".jsx": "application/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".gif": "image/gif", ".ico": "image/x-icon"}
        if file.suffix in {".asp", ".jsx"}:
            with self.app.backend.lock:
                self.app.backend.refresh()
                body = self.app.renderer.render(name, session["csrf"], {k: v[0] for k, v in parse_qs(split.query).items()})
        elif name == "tomato.js":
            body = file.read_text(encoding="utf-8") + "\n" + Path(__file__).with_name("port.js").read_text(encoding="utf-8")
        else:
            body = file.read_bytes()
        self.respond(body, content_type=types.get(file.suffix, "text/html; charset=utf-8"))

    def do_POST(self):
        try:
            self.post()
        except PermissionError as error:
            self.respond(str(error), 403, "text/plain; charset=utf-8")
        except (Unsupported, ValueError) as error:
            self.respond(str(error), 422, "text/plain; charset=utf-8")
        except subprocess.CalledProcessError:
            self.respond("系统命令执行失败，请通过 SSH 查看日志。", 500, "text/plain; charset=utf-8")
        except subprocess.TimeoutExpired:
            self.respond("命令超时。", 504, "text/plain; charset=utf-8")
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception as error:
            LOG.error("POST failed: %s", type(error).__name__)
            self.respond("服务错误，请通过 SSH 查看日志。", 500, "text/plain; charset=utf-8")

    def post(self):
        path = urlsplit(self.path).path
        fields = self.fields()
        token, session = self.session()
        self.csrf(session, fields)
        if path == "/login":
            if not self.app.sessions.allow_attempt(self.client_address[0]):
                return self.respond("登录尝试过多，请稍后重试。", 429, "text/plain; charset=utf-8")
            password = fields.get("password", "")
            with self.app.auth_lock:
                if self.app.auth.empty():
                    if password != fields.get("confirm"):
                        raise ValueError("两次密码不一致")
                    self.app.auth.change(password)
                elif not self.app.auth.verify(password):
                    return self.respond(document("登录失败", '<p>密码不正确。</p><a href="/login">重新登录</a>'), 401)
            with self.app.sessions.lock:
                self.app.sessions.values.pop(token, None)
            token, _ = self.app.sessions.create(authenticated=True)
            return self.redirect("/", self.cookie(token))
        if not session["authenticated"]:
            raise PermissionError("请先登录")
        if path in {"/logout", "/logout.asp"}:
            with self.app.sessions.lock:
                self.app.sessions.values.pop(token, None)
            return self.redirect("/login", self.cookie("", expire=True))
        if path == "/account":
            with self.app.auth_lock:
                if not self.app.auth.verify(fields.get("current", "")):
                    raise PermissionError("当前密码不正确")
                if fields.get("password") != fields.get("confirm"):
                    raise ValueError("两次密码不一致")
                self.app.auth.change(fields["password"])
            with self.app.sessions.lock:
                self.app.sessions.values.clear()
            return self.redirect("/login", self.cookie("", expire=True))
        if path == "/tomato.cgi":
            if fields.get("_reboot", "0") != "0":
                if self.app.demo:
                    raise Unsupported("只读预览不会执行重启")
                if fields.get("_reboot") != "1" or fields.get("_nvset") != "0":
                    raise Unsupported("本版仅支持单独重启；请先保存配置")
                self.respond("@msg:正在重启。", content_type="text/plain; charset=utf-8", headers={"X-FT-Reboot": "1"})
                threading.Timer(2, lambda: subprocess.Popen(["reboot"])).start()
                return
            packages, address = self.app.backend.save(fields)
            self.respond("@msg:" + ("已保存到 OpenWrt；正在重新加载服务。" if packages else "配置未变更，未执行服务操作。"), content_type="text/plain; charset=utf-8")
            if packages:
                def reload():
                    try:
                        self.app.backend.reload_services(packages)
                    except Exception:
                        LOG.exception("Settings committed, but service reload failed")
                threading.Timer(2, reload).start()
            return
        if path == "/update.cgi":
            name = fields.get("exec", "")
            if name == "showlog":
                output = "只读预览没有系统日志" if self.app.demo else run(["logread"], timeout=10)
                return self.respond(datetime.datetime.now().strftime('%b %d %H:%M:%S %Y') + '\n' + output[-200000:], content_type="text/plain; charset=utf-8")
            if name == "iptmon":
                return self.respond(iptmon_data(), content_type="application/javascript; charset=utf-8")
            if name not in {"devlist", "netdev", "arplist", "activeroutes"}:
                raise Unsupported("此数据接口尚未移植：" + name)
            with self.app.backend.lock:
                self.app.backend.refresh()
                nv = self.app.backend.nvram()
                nv["http_id"] = session["csrf"]
                body = self.app.renderer.directive(name, [], nv, fields)
            return self.respond(body, content_type="application/javascript; charset=utf-8")
        if path.endswith(".jsx"):
            if not re.fullmatch(r'/[A-Za-z0-9_-]+\.jsx', path) or not (self.app.www / path[1:]).is_file():
                raise Unsupported("Unknown data page")
            with self.app.backend.lock:
                self.app.backend.refresh()
                body = self.app.renderer.render(path[1:], session['csrf'], fields, data_only=True)
            return self.respond(body, content_type="application/javascript; charset=utf-8")
        if self.app.demo:
            raise Unsupported("只读预览不会执行系统操作")
        if path == "/shutdown.cgi":
            self.respond("@msg:正在关机，请手动上电后重新连接。", content_type="text/plain; charset=utf-8")
            threading.Timer(2, lambda: subprocess.Popen(["poweroff"])).start()
            return
        if path in {"/ping.cgi", "/trace.cgi"}:
            address = fields.get("addr", "")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", address):
                raise ValueError("目标地址格式不正确")
            if path == "/ping.cgi":
                command = ["ping", "-c", integer(fields.get("count", "4"), 1, 10), "-W", "2", "-s", integer(fields.get("size", "56"), 8, 1400), address]
            else:
                command = ["traceroute", "-m", "12", "-w", "1", address]
            result = subprocess.run(command, capture_output=True, text=True, timeout=40)
            variable = "pingdata" if path == "/ping.cgi" else "tracedata"
            return self.respond(assignment(variable, (result.stdout + result.stderr)[-64000:]), content_type="application/javascript; charset=utf-8")
        if path == "/wakeup.cgi":
            macs = fields.get("mac", "").split()
            if not 1 <= len(macs) <= 16:
                raise ValueError("MAC 地址数量不正确")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                for mac in macs:
                    if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", mac):
                        raise ValueError("MAC 地址格式不正确")
                    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
                    sock.sendto(packet, ("255.255.255.255", 9))
            return self.respond(assignment("cmdresult", "Magic packet sent"), content_type="application/javascript; charset=utf-8")
        if path == "/shell.cgi":
            command = fields.get("command", "")
            if len(command) > 16384:
                raise ValueError("命令过长")
            # Shell is an explicitly authenticated root administration feature.
            # Never run it for template parsing, rendering, status, or config fields.
            result = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=20)
            if fields.get("nojs") == "1":
                return self.respond((result.stdout + result.stderr)[-64000:], content_type="text/plain; charset=utf-8")
            return self.respond(assignment("cmdresult", (result.stdout + result.stderr)[-64000:]), content_type="application/javascript; charset=utf-8")
        raise Unsupported("此操作尚未移植，未执行任何更改：" + path)


class LimitedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(16)
        self.ssl_context = None
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.ssl_context:
                request.settimeout(10)
                request = self.ssl_context.wrap_socket(request, server_side=True)
            super().process_request_thread(request, client_address)
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
        finally:
            self.slots.release()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--http-port", type=int)
    parser.add_argument("--www", default="/usr/share/freshtomato/www")
    parser.add_argument("--certificate")
    parser.add_argument("--private-key")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    if args.demo and not ipaddress.ip_address(args.bind).is_loopback:
        parser.error("Demo mode must bind a loopback address")
    if not args.demo and not (args.certificate and args.private_key):
        parser.error("HTTPS certificate and private key required")
    logging.basicConfig(level=logging.INFO)
    app = App(args.www, args.demo)
    if not args.demo:
        try:
            app.backend.sync_scheduler()
        except Exception:
            LOG.exception("Could not synchronize scheduled tasks")
    server = LimitedServer((args.bind, args.port), Handler)
    server.app = app
    if not args.demo:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.certificate, args.private_key)
        server.ssl_context = context
    if args.http_port:
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                suffix = "" if args.port == 443 else ":" + str(args.port)
                self.send_header("Location", "https://" + args.bind + suffix + "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
        redirect = ThreadingHTTPServer((args.bind, args.http_port), Redirect)
        threading.Thread(target=redirect.serve_forever, daemon=True).start()
    LOG.info("FreshTomato UI listening on %s:%d (demo=%s)", args.bind, args.port, args.demo)
    server.serve_forever()


if __name__ == "__main__":
    main()
