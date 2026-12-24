#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lzuself.py — 兰州大学自助服务平台（https://login.lzu.edu.cn:8800）信息查询脚本。

登录方式（逆向自 Portal.js toSelfService，免验证码）：
  GET /site/sso?data=base64("zh-CN:{用户名}:{md5(密码)}")
  （已在线时也可只传 base64("zh-CN:{用户名}")；标准 Base64 字母表）

用法：
  python3 lzuself.py [--iface IFACE]            # 全部信息
  python3 lzuself.py [--iface IFACE] user       # 用户信息（姓名/状态/钱包）
  python3 lzuself.py [--iface IFACE] online     # 在线设备（IP/上线时间/产品/下线ID）
  python3 lzuself.py [--iface IFACE] mac        # 无感知认证 MAC 绑定列表
  python3 lzuself.py [--iface IFACE] log [N]    # 最近 N 条上网明细（默认 10）
  --iface 可选：Linux SO_BINDTODEVICE 绑定网口（- / default / none 表示不绑定/默认路由）

注意：写操作（下线 /home/delete、解绑 /user/delete-mac-auth、锁定 /user/lock-mac、
开关无感知 /user/open、增加 MAC POST /user/mac-auth）均为 POST 且需 _csrf-8800，
本脚本只做只读查询，写接口参数见 README.md。
"""

import base64
import errno
import hashlib
import html
import http.client
import http.cookiejar
import re
import socket
import ssl
import sys
import urllib.parse
import urllib.request

# ===================== 配置区 =====================
USERNAME = "your_username"   # 上网账号（不含域后缀）
PASSWORD = "your_password"   # 上网密码
# ==================================================

BASE = "https://login.lzu.edu.cn:8800"

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE  # 校内自签证书

_IFACE_CLEAR_WORDS = {"-", "--", "default", "none", "clear", "off", "unbind"}
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", None)


class IfaceBindError(OSError):
    """SO_BINDTODEVICE 绑定失败；不允许静默退回默认路由。"""


def _bind_socket_to_iface(sock: socket.socket, iface: str) -> None:
    if _SO_BINDTODEVICE is None:
        raise IfaceBindError(f"当前平台不支持 SO_BINDTODEVICE，无法绑定网口 {iface!r}")
    try:
        sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, iface.encode("utf-8"))
    except OSError as e:
        if e.errno == errno.EPERM:
            detail = "权限不足（需要 root 或 CAP_NET_RAW）"
        elif e.errno == errno.ENODEV:
            detail = "网口不存在"
        elif e.errno == errno.ENXIO:
            detail = "网口不存在或未启用"
        else:
            detail = e.strerror or str(e)
        raise IfaceBindError(f"绑定网口 {iface!r} 失败: {detail}（errno={e.errno}）") from e


def _create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                       source_address=None, iface=None):
    if iface is None:
        return socket.create_connection(address, timeout=timeout, source_address=source_address)
    host, port = address
    last_err = None
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    for af, socktype, proto, _, sa in infos:
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            _bind_socket_to_iface(sock, iface)
            sock.connect(sa)
            return sock
        except IfaceBindError:
            if sock is not None:
                sock.close()
            raise
        except OSError as e:
            last_err = e
            if sock is not None:
                sock.close()
    raise OSError(f"通过网口 {iface!r} 连接 {host}:{port} 失败: {last_err}") from last_err


class _BoundHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, iface=None, **kwargs):
        self._bind_iface = iface
        super().__init__(*args, **kwargs)

    def connect(self):
        self.sock = _create_connection(
            (self.host, self.port), self.timeout, self.source_address, self._bind_iface)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as e:
            if e.errno != errno.ENOPROTOOPT:
                raise
        if self._tunnel_host:
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, iface, context=None, check_hostname=None):
        super().__init__(context=context, check_hostname=check_hostname)
        self._iface = iface

    def https_open(self, req):
        def factory(host, **kwargs):
            return _BoundHTTPSConnection(host, iface=self._iface, **kwargs)
        return self.do_open(factory, req, context=self._context)


def make_session(iface=None) -> urllib.request.OpenerDirector:
    cj = http.cookiejar.CookieJar()
    if iface:
        return urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj),
            _BoundHTTPSHandler(iface, context=_CTX),
        )
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=_CTX),
    )


def sso_login(opener) -> None:
    data = base64.b64encode(
        f"zh-CN:{USERNAME}:{hashlib.md5(PASSWORD.encode()).hexdigest()}".encode()
    ).decode()
    resp = opener.open(BASE + "/site/sso?data=" + urllib.parse.quote(data), timeout=10)
    page = resp.read().decode("utf-8", "replace")
    if "退出" not in page and "/site/logout" not in page:
        print("自助服务 SSO 登录失败（检查账号密码）")
        sys.exit(1)


def _text_lines(page: str):
    page = re.sub(r"<(script|style)[\s\S]*?</\1>", "", page)
    txt = re.sub(r"<[^>]+>", "\n", page)
    return [l.strip() for l in html.unescape(txt).splitlines() if l.strip()]


def show_user(page: str) -> None:
    lines = _text_lines(page)
    try:
        i = lines.index("用户信息")
        j = lines.index("在线信息")
    except ValueError:
        print("用户信息解析失败")
        return
    seg = lines[i + 1:j]
    print("== 用户信息 ==")
    for k in range(0, len(seg) - 1, 2):
        print(f"  {seg[k]}: {seg[k + 1]}")


def show_online(page: str) -> None:
    rows = re.findall(
        r'data-key="(\d+)">.*?'                       # rad_online_id
        r'data-col-seq="0">([^<]*)</td>.*?'           # 用户名
        r'data-col-seq="1">([^<]*)</td>.*?'           # IP
        r'data-col-seq="3">([^<]*)</td>.*?'           # 上线时间
        r'data-col-seq="10">([^<]*)</td>',            # 产品名称
        page, re.S)
    print("== 在线设备 ==")
    for rid, user, ip, since, product in rows:
        print(f"  {user}  {ip:<16}  {since}  {product}  (id={rid})")
    if not rows:
        print("  (无在线设备或解析失败)")


def show_mac(page: str) -> None:
    print("== 无感知认证 MAC 绑定 ==")
    toggle = "开启" if re.search(r"无感知认证<span[^>]*>开启", page) else "关闭/未知"
    print(f"  无感知认证总开关: {toggle}")
    for mac in re.findall(r'delete-mac-auth\?mac=([0-9a-fA-F%3A]+)', page):
        print(" ", urllib.parse.unquote(mac))


def show_log(page: str, n: int) -> None:
    print(f"== 上网明细（最近 {n} 条）==")
    # 明细表格无 col-seq，直接按行解析
    rows = re.findall(r"<tr[^>]*data-key[^>]*>([\s\S]*?)</tr>", page)
    for row in rows[:n]:
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip()
                 for c in re.findall(r"<td[^>]*>([\s\S]*?)</td>", row)]
        cells = [c for c in cells if c]
        if len(cells) >= 6:
            print("  " + "  ".join(cells[:8]))


def _parse_iface_spec(spec: str):
    s = spec.strip()
    if not s or s.lower() in _IFACE_CLEAR_WORDS:
        return None
    if any(ch.isspace() for ch in s) or "/" in s or "\x00" in s:
        print(f"网口名不合法: {spec!r}（不能包含空白、'/' 或 NUL）")
        sys.exit(2)
    if len(s.encode("utf-8")) > 15:
        print(f"网口名过长: {s!r}（Linux 网口名最多 15 字节）")
        sys.exit(2)
    return s


def _parse_cli_args(argv: list):
    """提取 --iface 选项并返回其余参数（保持原有位置参数 CLI 兼容）。"""
    global CLI_IFACE
    out = []
    i = 0
    usage = "用法: python3 lzuself.py [--iface IFACE] [user|online|mac|log [N]]"
    while i < len(argv):
        arg = argv[i]
        if arg == "--iface":
            if i + 1 >= len(argv):
                print(f"--iface 需要一个网口名（- / default 表示不绑定）\n{usage}")
                sys.exit(2)
            CLI_IFACE = _parse_iface_spec(argv[i + 1])
            i += 2
        elif arg.startswith("--iface="):
            CLI_IFACE = _parse_iface_spec(arg.split("=", 1)[1])
            i += 1
        else:
            out.append(arg)
            i += 1
    return out


CLI_IFACE = None


def main() -> None:
    args = _parse_cli_args(sys.argv[1:])
    if args and args[0] in ("-h", "--help", "help"):
        print("用法: python3 lzuself.py [--iface IFACE] [user|online|mac|log [N]]")
        return
    if USERNAME.startswith("your_"):
        print("请先编辑脚本顶部配置区填写账号密码")
        sys.exit(2)
    cmd = args[0] if args else "all"
    opener = make_session(CLI_IFACE)
    sso_login(opener)
    home = opener.open(BASE + "/home", timeout=10).read().decode("utf-8", "replace")

    if cmd in ("all", "user"):
        show_user(home)
    if cmd in ("all", "online"):
        show_online(home)
    if cmd in ("all", "mac"):
        mac_page = opener.open(BASE + "/user/mac-auth", timeout=10).read().decode("utf-8", "replace")
        show_mac(mac_page)
    if cmd in ("all", "log"):
        n = int(args[1]) if len(args) > 1 else 10
        log_page = opener.open(BASE + "/log/detail", timeout=10).read().decode("utf-8", "replace")
        show_log(log_page, n)


if __name__ == "__main__":
    main()
