#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lzunet.py — 兰州大学校园网（深澜 Srun Portal，ac_id=2）自动登录/注销脚本
适用于软路由（OpenWrt 等，仅需 Python3 标准库）或任意 Linux 主机。

逆向自 http://10.10.0.166/static/themes/pro/js/Portal.js（2026-09 版本）：
  - GET /cgi-bin/get_challenge           取 challenge token（60 秒有效）
  - GET /cgi-bin/srun_portal?action=login    登录（{MD5}hmac-md5 + {SRBX1}XXTEA + sha1 chksum）
  - GET /cgi-bin/rad_user_dm                 注销（MacAuth 无感知环境下必须用此接口，unbind=1 解绑 MAC）
  - GET /cgi-bin/rad_user_info           查询在线状态

账号类型（页面"账号认证"域下拉框）：
  - 校园网账号（@lzu.edu.cn）：domain = ""
  - eLearning 账号（@study）： domain = "@study"
（"统一认证"标签页走的是 CAS 单点登录 /v1/srun_portal_sso，不适合脚本化；
  两种账号均可通过本脚本的账号认证接口登录。）

多账号（配置在脚本同目录 lzunet.conf.json，见文件内注释/ README）：
  - login：主账号优先，任何失败（密码错、设备数达上限等）随机顺序尝试全部副账号，
    任一成功即停；不改变主副配置。
  - switch <用户名>：把某副账号提升为主账号（参数为裸用户名，不带域后缀）。
    严格先注销后登录：DM 注销并轮询确认真离线（被 MacAuth 无感知认证拉回则重试）→
    登录目标账号 → 成功则重写配置完成提升；失败自动回退原主账号（配置不变）；
    回退也失败则随机尝试其余副账号保住在线（不设为主账号）。
  - relogin <秒>：彻底注销当前在线账号，确认离线后等待指定秒数，再重新登录同一账号。
    用于主动刷新会话、恢复被长期连接拉低的 QoS 等级；不改动主副配置。

网口绑定（可选，Linux SO_BINDTODEVICE，支持主/备多网口）：
  - 顶层/账号内均可配置 "ifaces": {"primary": "end0", "backups": ["wlx..."]}；
    兼容旧 "iface": "end0"（视为仅主网口、无备用）。
  - 账号级实际配置优先并完全覆盖全局（不继承全局备用）；未配置则继承全局；都没有则默认路由。
  - 优先级：命令行 --iface > 账号级 ifaces > 全局 ifaces > 默认路由。
  - 账号内按主网口→备用网口顺序尝试；接口不可用/绑定/连接网络失败才回退下一网口，
    账号认证类错误不换网口重试同一账号。显式 --iface 严格只用指定网口，不回退。
  - iface 子命令可查看/修改/清除账号级或全局主备网口并原子保存（权限 600）。

用法：
  python3 lzunet.py [--iface IFACE] login             登录（主账号优先，失败时随机尝试副账号）
  python3 lzunet.py [--iface IFACE] logout            注销当前 IP 的在线会话
  python3 lzunet.py [--iface IFACE] status            查询在线状态
  python3 lzunet.py [--iface IFACE] list              列出已保存账号并标注当前在线账号
  python3 lzunet.py [--iface IFACE] switch <用户名>    把副账号提升为主账号（裸用户名，不带域后缀）
  python3 lzunet.py [--iface IFACE] relogin <秒>       注销当前账号，等待指定秒数后重新登录同一账号
  python3 lzunet.py iface                              查看全局与账号主备网口及有效回退顺序
  python3 lzunet.py iface <用户名> [<网口|->]          查看/快捷设置主网口/清除全部
  python3 lzunet.py iface <用户名> --primary <网口|->  设置/清除主网口（保留备用）
  python3 lzunet.py iface <用户名> --backup <网口|->   添加备用网口（- 清除全部备用）
  python3 lzunet.py iface <用户名> --remove <网口>     移除主/备中的指定网口
  python3 lzunet.py iface <用户名> --clear             清除该账号全部网口配置
  python3 lzunet.py iface --global ...                 全局同样支持上述写法
  --iface 的取值 -/default/none/clear 表示临时强制不绑定（严格只用默认路由，不探测/回退）。
"""

import errno
import hashlib
import hmac as hmac_mod
import http.client
import json
import os
import random
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# ===================== 配置区 =====================
# 账号不在本文件里，在脚本同目录的 lzunet.conf.json（含密码，权限应为 600）：
# {
#   "primary":  {
#     "username": "主账号", "password": "密码",
#     "ifaces": {"primary": "end0", "backups": ["wlx90de802e5bcf"]}  # 可选
#   },
#   "backups":  [{"username": "副账号1", "password": "密码"}, ...],
#   "ifaces":   {"primary": "end0", "backups": ["wlx90de802e5bcf"]},   # 可选，全局默认
#   "domain":   "",                     可选；校园网账号留空，eLearning 填 "@study"
#   "ac_id":    "2",                    可选；门户 ac_id（10.10.0.166 固定为 2）
#   "auth_url": "http://10.10.0.166"    可选
# }
# 兼容旧字段 "iface": "end0"（视为只有主网口、无备用）。
# username 一律为裸用户名（不带 @study 等后缀），domain 由脚本统一拼接。
# 网口优先级：命令行 --iface > 账号级 ifaces > 全局 ifaces > 默认路由。
# 账号级只要解析出有效网口就完全覆盖全局（不继承全局备用）；否则继承全局。
CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lzunet.conf.json")
DEFAULT_DOMAIN   = ""
DEFAULT_AC_ID    = "2"
DEFAULT_AUTH_URL = "http://10.10.0.166"
SYSFS_NET        = "/sys/class/net"
# ==================================================

_IFACE_CLEAR_WORDS = {"-", "--", "default", "none", "clear", "off", "unbind"}
_AUTO = object()          # 表示"未显式指定 iface"，需按优先级自动解析
_CLI_UNSET = object()
CLI_IFACE = _CLI_UNSET    # 命令行 --iface 的值（str / None / _CLI_UNSET）

ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
_B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64MAP = str.maketrans(_B64STD, ALPHA)

_CONFIG_SAMPLE = """配置样例（请写入 %s）：
{
  "primary":  {
    "username": "主账号",
    "password": "密码",
    "ifaces": {"primary": "end0", "backups": ["wlx90de802e5bcf"]}
  },
  "backups":  [
    {
      "username": "副账号1",
      "password": "密码",
      "ifaces": {"primary": "wlx90de802e5bcf", "backups": ["end0"]}
    }
  ],
  "ifaces":   {"primary": "end0", "backups": ["wlx90de802e5bcf"]},
  "domain":   "",
  "ac_id":    "2",
  "auth_url": "http://10.10.0.166"
}"""

CFG = None  # load_config() 的缓存，首次 cfg() 时加载


def _validate_iface_name(name, where: str = "iface") -> str:
    if not isinstance(name, str):
        raise ValueError(f"{where} 必须是字符串")
    s = name.strip()
    if not s:
        raise ValueError(f"{where} 不能为空")
    if any(ch.isspace() for ch in s) or "/" in s or "\x00" in s:
        raise ValueError(f"{where} 网口名不合法: {name!r}（不能包含空白、'/' 或 NUL）")
    if len(s.encode("utf-8")) > 15:
        raise ValueError(f"{where} 网口名过长: {s!r}（Linux 网口名最多 15 字节）")
    return s


def _config_iface(value, where: str = "iface"):
    """解析配置文件中的单个 iface：缺失/null/空白字符串视为未设置。"""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{where} 必须是字符串")
    if not value.strip():
        return None
    return _validate_iface_name(value, where)


def _parse_iface_spec(spec, where: str = "iface"):
    """解析 CLI/设置命令中的网口名；- / -- / default / none / clear 等表示清除。"""
    if spec is None:
        return None
    if not isinstance(spec, str):
        raise ValueError(f"{where} 必须是字符串")
    s = spec.strip()
    if not s or s.lower() in _IFACE_CLEAR_WORDS:
        return None
    return _validate_iface_name(s, where)


def _parse_ifaces_from_config(obj: dict, where: str):
    """解析某一层级的 ifaces（新结构）或 iface（旧兼容）。

    返回规范化 dict {"primary": str?, "backups": [str...]}；
    未配置返回 None。同一层级若 ifaces 有有效值则优先于旧 iface。
    """
    parsed = None
    if "ifaces" in obj:
        raw_block = obj.get("ifaces")
        if raw_block is not None:
            if not isinstance(raw_block, dict):
                raise ValueError(f"{where}.ifaces 必须是对象")
            primary = _config_iface(raw_block.get("primary"), f"{where}.ifaces.primary")
            raw_backups = raw_block.get("backups", [])
            if raw_backups is None:
                raw_backups = []
            if not isinstance(raw_backups, list):
                raise ValueError(f"{where}.ifaces.backups 必须是数组")
            backups = []
            for i, item in enumerate(raw_backups):
                name = _config_iface(item, f"{where}.ifaces.backups[{i}]")
                if name and name != primary and name not in backups:
                    backups.append(name)
            if primary or backups:
                parsed = {}
                if primary:
                    parsed["primary"] = primary
                if backups:
                    parsed["backups"] = backups
    if parsed is None:
        legacy = _config_iface(obj.get("iface"), f"{where}.iface")
        if legacy:
            parsed = {"primary": legacy}
    return parsed


def _ifaces_to_candidates(ifaces) -> list:
    """把规范化 ifaces dict 转为有序去重候选网口列表（不含默认路由 None）。"""
    if not isinstance(ifaces, dict):
        return []
    out = []
    primary = ifaces.get("primary")
    if primary:
        out.append(primary)
    backups = ifaces.get("backups") or []
    if isinstance(backups, list):
        for name in backups:
            if name and name not in out:
                out.append(name)
    return out


def effective_iface_candidates(account=None) -> list:
    """返回当前生效的候选绑定列表（按回退顺序）。

    - CLI --iface 指定网口或强制不绑定：严格只用它，返回单元素列表；
    - 账号级实际配置了有效网口：完全使用账号级列表（不继承全局备用）；
    - 否则使用全局列表；
    - 都没有则返回 [None]（不绑定，跟随默认路由）。
    """
    if CLI_IFACE is not _CLI_UNSET:
        return [CLI_IFACE]
    if isinstance(account, dict):
        cands = _ifaces_to_candidates(account.get("ifaces"))
        if cands:
            return cands
    cands = _ifaces_to_candidates(cfg().get("ifaces"))
    if cands:
        return cands
    return [None]


def effective_iface(account=None):
    """兼容旧接口：返回当前生效候选中的第一个（无配置/不绑定返回 None）。"""
    return effective_iface_candidates(account)[0]


def _bind_iface(iface=_AUTO):
    """供 HTTP 层使用的最终绑定网口；命令行 --iface 永远优先。"""
    if CLI_IFACE is not _CLI_UNSET:
        return CLI_IFACE
    if iface is _AUTO:
        cands = effective_iface_candidates(None)
        return cands[0] if cands else None
    return iface


def cfg() -> dict:
    global CFG
    if CFG is None:
        CFG = load_config()
    return CFG


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        print(f"缺少配置文件，可从 lzunet.conf.example.json 复制修改。\n"
              + _CONFIG_SAMPLE % CONFIG_PATH)
        sys.exit(2)
    except (json.JSONDecodeError, OSError) as e:
        print(f"配置文件 {CONFIG_PATH} 解析失败: {e}\n" + _CONFIG_SAMPLE % CONFIG_PATH)
        sys.exit(2)
    if not isinstance(raw, dict):
        print(f"配置文件 {CONFIG_PATH} 顶层必须是 JSON 对象")
        sys.exit(2)

    def _check(acc, where):
        if not isinstance(acc, dict) or not acc.get("username") or not acc.get("password"):
            print(f"配置文件 {where} 必须是含非空 username/password 的对象")
            sys.exit(2)
        try:
            ifaces = _parse_ifaces_from_config(acc, where)
        except ValueError as e:
            print(f"配置文件 {CONFIG_PATH} 解析失败: {e}")
            sys.exit(2)
        item = {"username": str(acc["username"]), "password": str(acc["password"])}
        if ifaces:
            item["ifaces"] = ifaces
        return item

    if "primary" not in raw:
        print(f"配置文件缺少 primary 账号\n" + _CONFIG_SAMPLE % CONFIG_PATH)
        sys.exit(2)
    backups = raw.get("backups", [])
    if not isinstance(backups, list):
        print("配置文件 backups 必须是数组")
        sys.exit(2)
    try:
        global_ifaces = _parse_ifaces_from_config(raw, "config")
    except ValueError as e:
        print(f"配置文件 {CONFIG_PATH} 解析失败: {e}")
        sys.exit(2)
    result = {
        "primary": _check(raw["primary"], "primary"),
        "backups": [_check(a, f"backups[{i}]") for i, a in enumerate(backups)],
        "domain": str(raw.get("domain", DEFAULT_DOMAIN)),
        "ac_id": str(raw.get("ac_id", DEFAULT_AC_ID)),
        "auth_url": str(raw.get("auth_url", DEFAULT_AUTH_URL)).rstrip("/"),
    }
    if global_ifaces:
        result["ifaces"] = global_ifaces
    return result


def save_config(c: dict) -> None:
    """原子重写配置文件（switch / iface 配置修改时调用），权限固定 600。"""
    def _ifaces_out(ifaces):
        if not isinstance(ifaces, dict):
            return None
        out = {}
        primary = ifaces.get("primary")
        backups = []
        for name in ifaces.get("backups") or []:
            if name and name != primary and name not in backups:
                backups.append(name)
        if primary:
            out["primary"] = primary
        if backups:
            out["backups"] = backups
        return out or None

    def _acc_out(acc: dict) -> dict:
        out = {"username": acc["username"], "password": acc["password"]}
        ifaces = _ifaces_out(acc.get("ifaces"))
        if ifaces:
            out["ifaces"] = ifaces
        return out

    data = {
        "primary": _acc_out(c["primary"]),
        "backups": [_acc_out(a) for a in c["backups"]],
    }
    global_ifaces = _ifaces_out(c.get("ifaces"))
    if global_ifaces:
        data["ifaces"] = global_ifaces
    data.update({
        "domain": c["domain"],
        "ac_id": c["ac_id"],
        "auth_url": c["auth_url"],
    })
    tmp = CONFIG_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    global CFG
    CFG = dict(c)


def _xxtea_encode(data: str, key: str) -> bytes:
    """Portal.js _encodeUserInfo 中的 XXTEA 变体（标准 delta，32 位掩码）。"""
    def str_to_longs(s: str, append_len: bool):
        c = len(s)
        v = []
        for i in range(0, c, 4):
            v.append(
                (ord(s[i]) if i < c else 0)
                | ((ord(s[i + 1]) if i + 1 < c else 0) << 8)
                | ((ord(s[i + 2]) if i + 2 < c else 0) << 16)
                | ((ord(s[i + 3]) if i + 3 < c else 0) << 24)
            )
        if append_len:
            v.append(c)
        return v

    if not data:
        return b""
    v = str_to_longs(data, True)
    k = str_to_longs(key, False)
    while len(k) < 4:
        k.append(0)
    n = len(v) - 1
    z = v[n]
    delta = 0x9E3779B9  # 0x86014019|0x183639A0
    q = 6 + 52 // (n + 1)
    d = 0
    while q > 0:
        q -= 1
        d = (d + delta) & 0xFFFFFFFF
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
            m = (m + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y))) & 0xFFFFFFFF
            m = (m + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF
            z = v[p] = (v[p] + m) & 0xFFFFFFFF
        y = v[0]
        m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
        m = (m + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y))) & 0xFFFFFFFF
        m = (m + (k[(n & 3) ^ e] ^ z)) & 0xFFFFFFFF
        z = v[n] = (v[n] + m) & 0xFFFFFFFF
    out = bytearray()
    for word in v:
        out += bytes((word & 0xFF, (word >> 8) & 0xFF, (word >> 16) & 0xFF, (word >> 24) & 0xFF))
    return bytes(out)


def _b64_custom(raw: bytes) -> str:
    """等价于 $.base64.setAlpha(ALPHA)：标准 base64 后做字母表替换。"""
    import base64
    return base64.b64encode(raw).decode().translate(_B64MAP)


def encode_info(info: dict, token: str) -> str:
    payload = json.dumps(info, separators=(",", ":"), ensure_ascii=False)
    return "{SRBX1}" + _b64_custom(_xxtea_encode(payload, token))


# ===================== Linux 网口绑定（SO_BINDTODEVICE） =====================
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", None)


class NetworkFailure(OSError):
    """网络/网口层失败（接口不可用、绑定失败、连接/超时等），可触发备用网口回退。"""


class IfaceBindError(NetworkFailure):
    """SO_BINDTODEVICE 绑定失败；不允许静默退回默认路由。"""


class NetworkRequestError(NetworkFailure):
    """HTTP 传输/连接层请求失败。"""


def _read_sysfs(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def iface_available(iface) -> tuple[bool, str]:
    """检测 Linux 网口是否可用于绑定：存在、已启用（UP）、有 carrier。

    iface=None 表示按默认路由不绑定，始终视为可用。
    返回 (是否可用, 不可用原因)。"""
    if iface is None:
        return True, ""
    if os.path.isdir(SYSFS_NET):
        base = os.path.join(SYSFS_NET, iface)
        if not os.path.isdir(base):
            return False, "网口不存在"
        flags = _read_sysfs(os.path.join(base, "flags"))
        if flags is not None:
            try:
                if not (int(flags, 16) & 0x1):
                    return False, "网口未启用（DOWN）"
            except ValueError:
                pass
        operstate = _read_sysfs(os.path.join(base, "operstate"))
        if operstate and operstate.lower() not in ("up", "unknown"):
            return False, f"网口未就绪（operstate={operstate}）"
        carrier = _read_sysfs(os.path.join(base, "carrier"))
        if carrier == "0":
            return False, "网口无 carrier（未连接/不可用）"
        return True, ""
    # 没有 sysfs 时用 if_nametoindex 兜底确认网口存在
    if hasattr(socket, "if_nametoindex"):
        try:
            if socket.if_nametoindex(iface):
                return True, ""
        except OSError:
            return False, "网口不存在"
    return False, "无法检测网口（缺少 /sys/class/net 且无 if_nametoindex）"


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
    """在 connect 前对 socket 设置 SO_BINDTODEVICE；失败直接报错，不回退默认路由。"""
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


class _BoundHTTPConnection(http.client.HTTPConnection):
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


class _BoundHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, iface):
        super().__init__()
        self._iface = iface

    def http_open(self, req):
        def factory(host, **kwargs):
            return _BoundHTTPConnection(host, iface=self._iface, **kwargs)
        return self.do_open(factory, req)


class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, iface, context=None, check_hostname=None):
        super().__init__(context=context, check_hostname=check_hostname)
        self._iface = iface

    def https_open(self, req):
        def factory(host, **kwargs):
            return _BoundHTTPSConnection(host, iface=self._iface, **kwargs)
        return self.do_open(factory, req, context=self._context)


def _make_opener(iface=None):
    if iface:
        return urllib.request.build_opener(
            _BoundHTTPHandler(iface), _BoundHTTPSHandler(iface))
    return urllib.request.build_opener()


# ===================== 门户 HTTP 请求 =====================
def _get(path: str, params: dict, iface=_AUTO) -> dict:
    """JSONP GET：剥掉 callback(...) 外壳后按 JSON 解析。
    iface=_AUTO 时按 cmdline/全局配置解析；显式传入最终绑定网口。
    绑定失败/连接失败抛 NetworkFailure（可回退备用网口）；portal JSON 响应不抛。"""
    bind = _bind_iface(iface)
    q = dict(params)
    q["callback"] = "jQuery"
    q["_"] = int(time.time() * 1000)
    url = cfg()["auth_url"] + path + "?" + urllib.parse.urlencode(q)
    opener = _make_opener(bind)
    try:
        with opener.open(url, timeout=10) as resp:
            text = resp.read().decode("utf-8", "replace")
    except NetworkFailure:
        raise
    except urllib.error.URLError as e:
        if isinstance(e.reason, NetworkFailure):
            raise e.reason from e
        raise NetworkRequestError(
            f"网络请求失败（网口 {bind or '默认路由'}）: {e.reason}") from e
    except (OSError, http.client.HTTPException) as e:
        raise NetworkRequestError(
            f"网络请求失败（网口 {bind or '默认路由'}）: {e}") from e
    if text.startswith("jQuery(") and text.endswith(")"):
        text = text[len("jQuery("):-1]
    return json.loads(text)


def get_client_ip() -> str:
    c = cfg()
    acc = c["primary"]
    res = _get("/cgi-bin/get_challenge",
               {"username": acc["username"] + c["domain"], "ip": ""},
               iface=effective_iface(acc))
    return res.get("client_ip") or res.get("online_ip") or ""


def _status_raw(iface=_AUTO) -> dict:
    """查询 rad_user_info，原样返回；请求异常时返回 error=request_failed 不抛异常。"""
    try:
        return _get("/cgi-bin/rad_user_info", {}, iface=iface)
    except Exception as e:
        return {"error": "request_failed", "error_msg": str(e)}


def _all_probe_candidates() -> list:
    """收集 status/list/logout 探测用的候选网口顺序（全局优先，随后各账号）。"""
    c = cfg()
    out = []
    for name in _ifaces_to_candidates(c.get("ifaces")):
        if name not in out:
            out.append(name)
    for acc in [c["primary"]] + c["backups"]:
        for name in effective_iface_candidates(acc):
            if name not in out:
                out.append(name)
    if not out:
        out.append(None)
    return out


def _status_for_session(iface=_AUTO):
    """查询当前在线会话，返回 (结果, 实际使用的网口)。

    显式 iface / 命令行 --iface 时严格只查询该网口（不可用即报错，不探测/回退）；
    否则按全局→各账号候选顺序探测可用网口，跳过不可用网口，优先返回匹配本地账号的
    在线结果；都未匹配时返回首个在线未知账号/明确离线/请求失败结果，不崩溃。"""
    if iface is not _AUTO or CLI_IFACE is not _CLI_UNSET:
        target = CLI_IFACE if CLI_IFACE is not _CLI_UNSET else iface
        ok, reason = iface_available(target)
        if not ok:
            return {"error": "request_failed",
                    "error_msg": f"网口 {target} 不可用: {reason}"}, target
        return _status_raw(iface=target), target

    candidates = _all_probe_candidates()
    unavailable = []
    first_error = None
    first_offline = None
    first_unmatched_online = None
    for candidate in candidates:
        ok, reason = iface_available(candidate)
        if not ok:
            unavailable.append(f"{candidate}: {reason}")
            continue
        res = _status_raw(iface=candidate)
        err = res.get("error")
        if err == "ok":
            online = res.get("user_name") or ""
            if _find_account(online) is not None:
                return res, candidate
            if first_unmatched_online is None:
                first_unmatched_online = (res, candidate)
            continue
        if err == "request_failed":
            if first_error is None:
                first_error = (res, candidate)
            continue
        if first_offline is None:
            first_offline = (res, candidate)
    if first_unmatched_online is not None:
        return first_unmatched_online
    if first_offline is not None:
        return first_offline
    if first_error is not None:
        return first_error
    return {"error": "request_failed",
            "error_msg": "所有候选网口均不可用: " + "; ".join(unavailable)}, None


def status(iface=_AUTO) -> None:
    res, _ = _status_for_session(iface)
    if res.get("error") == "ok":
        print(f"在线：{res.get('user_name')}@{res.get('domain')}  "
              f"IP={res.get('online_ip')}  设备数={res.get('online_device_total')}  "
              f"产品={res.get('products_name')}(id={res.get('products_id')},组={res.get('group_id')})  "
              f"已用流量={res.get('sum_bytes', 0) / 2**30:.2f} GiB")
    else:
        print(f"未在线：{res.get('error')} {res.get('error_msg', '')}")
    return res


def _login_attempt_once(username: str, password: str, strict: bool,
                        iface) -> tuple[str, str]:
    """在单个已选定网口上执行一次登录。返回 (kind, 描述)：
    kind='ok' 成功；'network' 接口/绑定/连接类网络失败（可回退下一网口）；
    'auth' portal 响应/账号认证/协议类失败（不换网口重试同一账号）。"""
    c = cfg()
    user = username + c["domain"]
    ac_id = c["ac_id"]
    try:
        ch = _get("/cgi-bin/get_challenge", {"username": user, "ip": ""}, iface=iface)
    except (NetworkFailure, OSError, http.client.HTTPException) as e:
        return "network", f"{username} 登录请求异常（网口 {iface or '默认路由'}）: {e}"
    except Exception as e:
        return "auth", f"{username} 登录请求异常: {e}"
    if not isinstance(ch, dict) or ch.get("error") != "ok":
        return "auth", f"获取 challenge 失败: {ch}"
    token = ch["challenge"]
    ip = ch.get("client_ip") or ch.get("online_ip") or ""

    hmd5 = hmac_mod.new(token.encode(), password.encode(), hashlib.md5).hexdigest()
    info = encode_info(
        {"username": user, "password": password, "ip": ip,
         "acid": ac_id, "enc_ver": "srun_bx1"},
        token,
    )
    n, type_ = "200", "1"
    chkstr = (token + user + token + hmd5 + token + ac_id + token + ip
              + token + n + token + type_ + token + info)
    chksum = hashlib.sha1(chkstr.encode()).hexdigest()

    try:
        res = _get("/cgi-bin/srun_portal", {
            "action": "login",
            "username": user,
            "password": "{MD5}" + hmd5,
            "os": "Linux",
            "name": "Linux",
            "double_stack": "0",
            "chksum": chksum,
            "info": info,
            "ac_id": ac_id,
            "ip": ip,
            "n": n,
            "type": type_,
        }, iface=iface)
    except (NetworkFailure, OSError, http.client.HTTPException) as e:
        return "network", f"{username} 登录请求异常（网口 {iface or '默认路由'}）: {e}"
    except Exception as e:
        return "auth", f"{username} 登录请求异常: {e}"
    if not isinstance(res, dict):
        return "auth", f"{username} 登录失败: 响应格式异常"
    if res.get("error") == "ok" or res.get("suc_msg"):
        return "ok", f"{username} 登录成功"
    if res.get("error_msg") == "ip_already_online_error":
        if strict:
            return "auth", f"{username} 登录失败: ip_already_online_error（上游旧会话未刷新）"
        return "ok", f"{username}: 该 IP 已在线"
    return "auth", f"{username} 登录失败: {res.get('error')} {res.get('ecode')} {res.get('error_msg')}"


def _login_attempt_with_fallback(username: str, password: str,
                                 strict: bool = False) -> tuple[str, str, object]:
    """按账号有效候选列表依次尝试登录，返回 (kind, 描述, 最后/选中的网口)。
    仅接口不可用或网络失败时尝试下一候选；认证/portal 拒绝立即停止该账号。"""
    account = _find_account(username)
    bindings = effective_iface_candidates(account)
    last_kind = "network"
    last_msg = f"{username} 登录失败: 无可用网口"
    last_iface = bindings[-1] if bindings else None
    for idx, iface in enumerate(bindings):
        last_iface = iface
        ok, reason = iface_available(iface)
        if not ok:
            last_kind = "network"
            last_msg = f"{username} 登录失败: 网口 {iface} 不可用（{reason}）"
            if idx < len(bindings) - 1:
                print(f"{last_msg}，尝试备用网口 {bindings[idx + 1]} "
                      f"（{idx + 2}/{len(bindings)}）...")
            continue
        kind, msg = _login_attempt_once(username, password, strict, iface)
        if kind != "network":
            return kind, msg, iface
        last_kind, last_msg = kind, msg
        if idx < len(bindings) - 1:
            print(f"{msg}，尝试备用网口 {bindings[idx + 1]} "
                  f"（{idx + 2}/{len(bindings)}）...")
    return last_kind, last_msg, last_iface


def _login_attempt(username: str, password: str, strict: bool = False,
                   iface=_AUTO) -> tuple[bool, str]:
    """用指定账号登录。返回 (是否成功, 描述)。
    iface=_AUTO 时按账号候选主备顺序尝试并网络失败回退；显式 iface 严格只用该网口。
    strict=True 时 ip_already_online_error 视为失败（switch 流程要求确定性）。"""
    if iface is _AUTO:
        kind, msg, _ = _login_attempt_with_fallback(username, password, strict=strict)
        return kind == "ok", msg
    bind = _bind_iface(iface)
    ok, reason = iface_available(bind)
    if not ok:
        return False, f"{username} 登录失败: 网口 {bind} 不可用（{reason}）"
    kind, msg = _login_attempt_once(username, password, strict, bind)
    return kind == "ok", msg


def _wait_offline(timeout: float = 10.0, iface=_AUTO) -> bool:
    """轮询 rad_user_info 直到确认不在线；请求失败返回 False，绝不误判为离线。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        res = _status_raw(iface=iface)
        err = res.get("error")
        if err == "request_failed":
            return False
        if err != "ok":
            return True
        time.sleep(2)
    res = _status_raw(iface=iface)
    return res.get("error") not in ("ok", "request_failed")


def _verify_online_as(username: str, tries: int = 3, iface=_AUTO) -> bool:
    """登录后确认在线身份确实是 username（裸用户名），防上游刷新延迟造成假成功。"""
    if iface is _AUTO:
        iface = effective_iface(_find_account(username))
    for i in range(tries):
        info = _status_raw(iface=iface)
        if info.get("error") == "ok" and info.get("user_name") == username:
            return True
        if i < tries - 1:
            time.sleep(2)
    return False


def _logout_dm(iface=_AUTO) -> tuple[bool, str]:
    """DM 注销当前会话。返回 (是否成功, 描述)。
    本校门户开启了 MacAuth 无感知认证（CONFIG.portal.MacAuth=true），
    前端此时走 DM 注销 /cgi-bin/rad_user_dm（unbind=1 同时解绑 MAC），
    否则普通的 srun_portal?action=logout 虽返回 ok，会话会被无感知认证立刻重建。
    用户名用裸用户名（不带域后缀），与前端 _logoutDm 一致。"""
    info = _status_raw(iface=iface)
    if info.get("error") == "request_failed":
        return False, f"查询在线状态失败，未执行注销: {info.get('error_msg', '')}"
    if info.get("error") != "ok":
        return True, "当前不在线，无需注销"
    ip = info.get("online_ip") or ""
    username = info.get("user_name") or cfg()["primary"]["username"]  # 裸用户名，不带 @domain
    ts = str(int(time.time()))
    unbind = "1"
    sign = hashlib.sha1((ts + username + ip + unbind + ts).encode()).hexdigest()
    try:
        res = _get("/cgi-bin/rad_user_dm", {
            "ip": ip,
            "username": username,
            "time": ts,
            "unbind": unbind,
            "sign": sign,
        }, iface=iface)
    except (NetworkFailure, OSError, http.client.HTTPException) as e:
        return False, f"注销请求失败（网口 {_bind_iface(iface) or '默认路由'}）: {e}"
    if res.get("error") == "ok":
        return True, f"注销成功（{username}）"
    return False, f"注销失败: {res.get('error')} {res.get('error_msg')}"


def _logout_until_offline(max_tries: int = 3, iface=_AUTO) -> bool:
    """DM 注销并实测确认真离线；被无感知认证瞬间拉回则重试。返回是否已确认离线。"""
    for i in range(1, max_tries + 1):
        ok, msg = _logout_dm(iface=iface)
        print(msg)
        if not ok:
            if "查询在线状态失败" in msg or "注销请求失败" in msg:
                return False
            continue
        if _wait_offline(iface=iface):
            return True
        print(f"注销后未能确认离线（可能仍在线、被无感知认证拉回或网口网络失败），"
              f"重试 ({i}/{max_tries})...")
    return False


def _select_switch_old_iface(account):
    """为 switch 选择旧主账号注销所用网口。返回 (ok, iface, 错误描述)。

    有在线会话时选其所在可用候选；无在线会话时要求所有候选都可用且明确离线，
    避免因某候选网口不可用/查询失败而误判已离线。显式 --iface 严格只用该网口。"""
    bindings = effective_iface_candidates(account)
    if CLI_IFACE is not _CLI_UNSET:
        iface = bindings[0]
        ok, reason = iface_available(iface)
        if not ok:
            return False, None, f"网口 {iface} 不可用: {reason}"
        info = _status_raw(iface=iface)
        if info.get("error") == "request_failed":
            return False, None, f"查询在线状态失败: {info.get('error_msg', '')}"
        return True, iface, None

    unavailable = []
    failures = []
    first_available = _AUTO
    for iface in bindings:
        ok, reason = iface_available(iface)
        if not ok:
            unavailable.append(f"{iface}: {reason}")
            continue
        if first_available is _AUTO:
            first_available = iface
        info = _status_raw(iface=iface)
        if info.get("error") == "ok":
            return True, iface, None
        if info.get("error") == "request_failed":
            failures.append(f"{iface}: {info.get('error_msg', '')}")
    if first_available is _AUTO:
        return False, None, "所有候选网口均不可用: " + "; ".join(unavailable)
    if unavailable or failures:
        return False, None, "无法确认所有候选网口状态（" + "; ".join(unavailable + failures) + "）"
    return True, first_available, None


def login() -> None:
    """主账号优先；主账号任何失败（密码错、设备数达上限等）随机顺序尝试副账号，
    任一成功即停止。不改动主副配置。每个账号按自己的候选网口列表依次尝试回退。"""
    c = cfg()
    primary = c["primary"]
    ok, msg = _login_attempt(primary["username"], primary["password"])
    print(msg)
    if ok:
        return
    backups = list(c["backups"])
    if not backups:
        print("无可用副账号，登录失败")
        sys.exit(1)
    print("主账号登录失败，尝试副账号...")
    random.shuffle(backups)
    for acc in backups:
        ok, msg = _login_attempt(acc["username"], acc["password"])
        print(msg)
        if ok:
            return
    print("所有账号均登录失败")
    sys.exit(1)


def logout() -> None:
    info, iface = _status_for_session()
    if info.get("error") == "request_failed":
        print(f"查询在线状态失败，未执行注销: {info.get('error_msg', '')}")
        sys.exit(1)
    if info.get("error") != "ok":
        print("当前不在线，无需注销")
        return
    ok, msg = _logout_dm(iface=iface)
    print(msg)
    if not ok:
        sys.exit(1)


def list_accounts() -> None:
    """列出已保存账号（密码打码），并标注当前在线账号及有效网口回退顺序。"""
    c = cfg()
    info, _ = _status_for_session()
    online_user = info.get("user_name") if info.get("error") == "ok" else None

    def show(tag, acc):
        pw = acc["password"]
        masked = (pw[:2] + "*" * max(len(pw) - 3, 4) + pw[-1:]) if len(pw) > 2 else "***"
        mark = "  ← 当前在线" if acc["username"] == online_user else ""
        cand_s = _format_candidate_order(effective_iface_candidates(acc))
        print(f"[{tag}] {acc['username']}  {masked}  网口={cand_s}{mark}")

    show("主", c["primary"])
    for acc in c["backups"]:
        show("副", acc)
    if not c["backups"]:
        print("（无副账号）")
    if info.get("error") == "request_failed":
        print(f"查询在线状态失败：{info.get('error_msg', '')}")
    elif online_user is None:
        print("当前不在线")


def _login_and_verify_with_iface(username: str, password: str,
                                 iface=_AUTO) -> tuple[bool, object]:
    """严格登录 + 核实在线身份；返回 (是否成功, 实际使用的网口)。
    iface=_AUTO 时按账号候选列表回退；显式 iface 时严格只用该网口。"""
    if iface is _AUTO:
        kind, msg, selected = _login_attempt_with_fallback(
            username, password, strict=True)
        print(msg)
        if kind != "ok":
            return False, selected
    else:
        selected = _bind_iface(iface)
        ok, reason = iface_available(selected)
        if not ok:
            print(f"{username} 登录失败: 网口 {selected} 不可用（{reason}）")
            return False, selected
        kind, msg = _login_attempt_once(username, password, True, selected)
        print(msg)
        if kind != "ok":
            return False, selected
    if _verify_online_as(username, iface=selected):
        return True, selected
    print(f"{username} 登录返回成功，但在线身份未确认为该账号"
          f"（网口 {selected or '默认路由'}，上游刷新延迟或会话异常）")
    return False, selected


def _login_and_verify(username: str, password: str, iface=_AUTO) -> bool:
    """严格登录 + 核实在线身份，打印结果（switch/relogin 等需要确定性的场景）。"""
    ok, _ = _login_and_verify_with_iface(username, password, iface=iface)
    return ok


def _find_account(username: str):
    """按裸用户名查找已保存账号，返回账号 dict；未配置则返回 None。"""
    c = cfg()
    for acc in [c["primary"]] + c["backups"]:
        if acc["username"] == username:
            return acc
    return None


def _parse_iface_or_exit(spec, where: str = "iface"):
    try:
        return _parse_iface_spec(spec, where)
    except ValueError as e:
        print(str(e))
        sys.exit(2)


def _validate_remove_name(spec, where: str = "iface --remove") -> str:
    if not isinstance(spec, str) or not spec.strip() or spec.strip().lower() in _IFACE_CLEAR_WORDS:
        print(f"{where} 需要一个明确的网口名（不能使用清除写法）")
        sys.exit(2)
    try:
        return _validate_iface_name(spec, where)
    except ValueError as e:
        print(str(e))
        sys.exit(2)


def _format_ifaces_block(ifaces) -> str:
    if not isinstance(ifaces, dict):
        return "未配置"
    primary = ifaces.get("primary") or "未设置"
    backups = ifaces.get("backups") or []
    backup_s = f"[{', '.join(backups)}]" if backups else "无"
    return f"主网口={primary}，备用网口={backup_s}"


def _format_candidate_order(candidates) -> str:
    if not candidates:
        return "默认路由"
    return " -> ".join(name or "默认路由" for name in candidates)


def _iface_source(account=None) -> str:
    if CLI_IFACE is not _CLI_UNSET:
        return "命令行 --iface 覆盖"
    if isinstance(account, dict) and _ifaces_to_candidates(account.get("ifaces")):
        return "账号级"
    if _ifaces_to_candidates(cfg().get("ifaces")):
        return "全局"
    return "默认路由"


def _working_ifaces(container: dict):
    ifaces = container.get("ifaces")
    if not isinstance(ifaces, dict):
        return None, []
    primary = ifaces.get("primary") or None
    backups = [b for b in (ifaces.get("backups") or []) if b and b != primary]
    return primary, backups


def _store_ifaces(container: dict, primary, backups) -> None:
    primary = primary or None
    cleaned = []
    for name in backups:
        if name and name != primary and name not in cleaned:
            cleaned.append(name)
    if primary or cleaned:
        out = {}
        if primary:
            out["primary"] = primary
        if cleaned:
            out["backups"] = cleaned
        container["ifaces"] = out
    else:
        container.pop("ifaces", None)
    container.pop("iface", None)


def _apply_iface_ops(container: dict, ops: list) -> tuple:
    primary, backups = _working_ifaces(container)
    for op, value in ops:
        if op in ("shortcut", "primary"):
            spec = _parse_iface_or_exit(
                value, "iface" if op == "shortcut" else "iface --primary")
            if spec is None:
                if op == "shortcut":
                    primary, backups = None, []
                else:
                    primary = None
            else:
                primary = spec
                backups = [b for b in backups if b != spec]
        elif op == "backup":
            spec = _parse_iface_or_exit(value, "iface --backup")
            if spec is None:
                backups = []
            elif spec == primary:
                print(f"提示: {spec} 已是主网口，不重复添加为备用")
            elif spec in backups:
                print(f"提示: {spec} 已在备用网口列表中")
            else:
                backups.append(spec)
        elif op == "remove":
            name = _validate_remove_name(value)
            if primary == name:
                primary = None
            backups = [b for b in backups if b != name]
        elif op == "clear_backups":
            backups = []
        elif op == "clear_all":
            primary, backups = None, []
        else:
            raise AssertionError(f"unknown iface op: {op}")
    _store_ifaces(container, primary, backups)
    return primary, backups


def _update_ifaces(global_scope: bool, username, ops: list) -> None:
    c = cfg()
    if global_scope:
        container = c
        label = "全局默认网口"
    else:
        acc = _find_account(username)
        if acc is None:
            print(f"未找到已保存账号: {username}（参数为裸用户名、不带域后缀；用 list 查看已保存账号）")
            sys.exit(2)
        container = acc
        label = f"账号 {username}"
    primary, backups = _apply_iface_ops(container, ops)
    save_config(c)
    if primary or backups:
        print(f"{label} 配置已更新: {_format_ifaces_block(container.get('ifaces'))}")
        print("  候选回退顺序: " + _format_candidate_order(
            _ifaces_to_candidates(container.get("ifaces"))))
    else:
        print(f"{label} 全部网口配置已清除")
        if global_scope:
            print("（未单独配置网口的账号将跟随默认路由）")
        else:
            glob = c.get("ifaces")
            if _ifaces_to_candidates(glob):
                print(f"（该账号将继承全局配置: {_format_ifaces_block(glob)}）")
            else:
                print("（该账号将跟随默认路由）")


def show_global_iface() -> None:
    c = cfg()
    print(f"全局默认网口配置: {_format_ifaces_block(c.get('ifaces'))}")
    if CLI_IFACE is not _CLI_UNSET:
        print(f"命令行 --iface 覆盖: {CLI_IFACE or '不绑定（默认路由，不探测/回退）'}")
    print("  有效回退顺序: " + _format_candidate_order(
        effective_iface_candidates(None)))


def show_account_iface(username: str) -> None:
    c = cfg()
    acc = _find_account(username)
    if acc is None:
        print(f"未找到已保存账号: {username}（参数为裸用户名、不带域后缀；用 list 查看已保存账号）")
        sys.exit(2)
    own_cands = _ifaces_to_candidates(acc.get("ifaces"))
    print(f"账号 {username}:")
    own_desc = _format_ifaces_block(acc.get("ifaces"))
    if own_cands:
        own_desc += "（完全覆盖全局，不继承全局备用）"
    print(f"  账号级配置: {own_desc}")
    print(f"  全局默认配置: {_format_ifaces_block(c.get('ifaces'))}")
    if CLI_IFACE is not _CLI_UNSET:
        print(f"  命令行 --iface 覆盖: {CLI_IFACE or '不绑定（默认路由，不探测/回退）'}")
    print("  有效回退顺序: " + _format_candidate_order(
        effective_iface_candidates(acc)) + f"（{_iface_source(acc)}）")


def show_ifaces() -> None:
    c = cfg()
    print(f"全局默认网口配置: {_format_ifaces_block(c.get('ifaces'))}")
    if CLI_IFACE is not _CLI_UNSET:
        print(f"命令行 --iface 覆盖: {CLI_IFACE or '不绑定（默认路由，不探测/回退）'}")
    for tag, acc in [("主", c["primary"])] + [("副", a) for a in c["backups"]]:
        eff = _format_candidate_order(effective_iface_candidates(acc))
        own = _format_ifaces_block(acc.get("ifaces"))
        print(f"[{tag}] {acc['username']}  账号级={own}  "
              f"有效回退={eff}（{_iface_source(acc)}）")


def _cmd_iface(args: list) -> None:
    if any(a in ("-h", "--help") for a in args):
        print(USAGE)
        return
    global_scope = False
    list_mode = False
    positionals = []
    ops = []

    def need_value(opt: str, idx: int) -> str:
        if idx + 1 >= len(args):
            print(f"{opt} 需要一个参数\n{USAGE}")
            sys.exit(2)
        return args[idx + 1]

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--list", "-l"):
            list_mode = True
            i += 1
        elif arg == "--global":
            global_scope = True
            i += 1
        elif arg == "--primary":
            ops.append(("primary", need_value(arg, i)))
            i += 2
        elif arg.startswith("--primary="):
            ops.append(("primary", arg.split("=", 1)[1]))
            i += 1
        elif arg in ("--backup", "--add-backup"):
            ops.append(("backup", need_value(arg, i)))
            i += 2
        elif arg.startswith("--backup="):
            ops.append(("backup", arg.split("=", 1)[1]))
            i += 1
        elif arg.startswith("--add-backup="):
            ops.append(("backup", arg.split("=", 1)[1]))
            i += 1
        elif arg in ("--remove", "--rm", "--delete"):
            ops.append(("remove", need_value(arg, i)))
            i += 2
        elif arg.startswith("--remove="):
            ops.append(("remove", arg.split("=", 1)[1]))
            i += 1
        elif arg in ("--clear-backups", "--clear-backup"):
            ops.append(("clear_backups", None))
            i += 1
        elif arg == "--clear":
            ops.append(("clear_all", None))
            i += 1
        elif arg in ("-", "--"):
            positionals.append(arg)
            i += 1
        elif arg.startswith("-"):
            print(f"未知参数: {arg}\n{USAGE}")
            sys.exit(2)
        else:
            positionals.append(arg)
            i += 1

    if list_mode:
        if global_scope or ops or positionals:
            print(f"iface --list 不接受额外参数\n{USAGE}")
            sys.exit(2)
        show_ifaces()
        return
    if global_scope:
        if len(positionals) > 1:
            print(f"用法: python3 lzunet.py iface --global [<网口|->] "
                  f"[--primary ...] [--backup ...] [--remove ...] [--clear]\n{USAGE}")
            sys.exit(2)
        if positionals:
            ops.insert(0, ("shortcut", positionals[0]))
        if not ops:
            show_global_iface()
            return
        _update_ifaces(True, None, ops)
        return

    if len(positionals) == 0:
        if ops:
            print(f"缺少用户名\n{USAGE}")
            sys.exit(2)
        show_ifaces()
        return
    if len(positionals) == 1:
        username = positionals[0]
        if not ops:
            show_account_iface(username)
            return
        _update_ifaces(False, username, ops)
        return
    if len(positionals) == 2:
        username = positionals[0]
        ops.insert(0, ("shortcut", positionals[1]))
        _update_ifaces(False, username, ops)
        return
    print(f"参数过多\n{USAGE}")
    sys.exit(2)


def relogin(delay: int) -> None:
    """彻底注销当前在线账号，等待 delay 秒后重新登录同一账号。

    用于主动刷新会话、恢复被长期连接拉低的 QoS 等级。注销必须走
    DM + unbind=1 并轮询确认离线：MacAuth 无感知认证可能在普通注销后
    立刻重建会话，未确认离线就重登会造成旧会话残留。
    锁定在线账号当前实际所在网口后，注销/轮询/重登/状态核实全程只用该网口，
    中途该网口不可用或查询失败直接中止，绝不误判已离线或切到别网口重登。
    """
    info, selected_iface = _status_for_session()
    if info.get("error") == "request_failed":
        print(f"查询在线状态失败，中止 relogin: {info.get('error_msg', '')}")
        sys.exit(1)
    if info.get("error") != "ok":
        print(f"当前不在线（{info.get('error')}），无需 relogin")
        return

    online = info.get("user_name") or ""
    account = _find_account(online)
    if account is None:
        print(f"当前在线账号 {online or '(未知)'} 不在本地配置中，"
              "无法确认其密码，中止 relogin（未注销，保持现状）")
        sys.exit(1)
    acc_iface = selected_iface

    # 每轮都要求"彻底注销 → 确认离线 → 完整等待 delay 秒"；
    # 等待期间被 MacAuth 重建则重新注销并重新计时，确保 QoS 冷却时间足够。
    max_rounds = 3
    for attempt in range(1, max_rounds + 1):
        if attempt == 1:
            print(f"当前在线: {online}（网口 {acc_iface or '默认路由'}），开始彻底注销...")
        else:
            print(f"会话再次被自动重建，重新彻底注销（{attempt}/{max_rounds}）...")
        if not _logout_until_offline(iface=acc_iface):
            print("无法确认当前会话已注销（可能被无感知认证持续拉回或网口网络失败），中止 relogin")
            sys.exit(1)

        print(f"已确认离线，等待 {delay} 秒后重新登录...")
        time.sleep(delay)

        check = _status_raw(iface=acc_iface)
        if check.get("error") == "request_failed":
            print(f"等待后查询在线状态失败，中止 relogin（未登录）: "
                  f"{check.get('error_msg', '')}")
            sys.exit(1)
        if check.get("error") != "ok":
            break
    else:
        print(f"连续 {max_rounds} 次注销后会话仍在等待期间被重建，中止 relogin（未登录）")
        sys.exit(1)

    print(f"重新登录当前账号 {online}（网口 {acc_iface or '默认路由'}）...")
    ok, _ = _login_and_verify_with_iface(
        account["username"], account["password"], iface=acc_iface)
    if not ok:
        print("relogin 失败：当前账号未能重新登录")
        sys.exit(1)
    print(f"relogin 完成，已重新登录 {online}")
    status(iface=acc_iface)


def switch(target: str) -> None:
    """把副账号 target 提升为主账号。严格先注销后登录：
    注销并确认真离线 → 登录目标账号 → 成功则持久化主副调换；
    失败回退原主账号；回退也失败则随机尝试其余副账号（不设为主账号）。
    注销/登录/回退/在线核实均使用对应账号的可用候选网口。"""
    c = cfg()
    old = c["primary"]
    backups = c["backups"]
    if target == old["username"]:
        print(f"{target} 已是主账号，执行登录确保在线...")
        ok, msg = _login_attempt(old["username"], old["password"])
        print(msg)
        sys.exit(0 if ok else 1)
    new = next((a for a in backups if a["username"] == target), None)
    if new is None:
        print(f"未找到已保存账号: {target}（参数为裸用户名、不带域后缀；用 list 查看已保存账号）")
        sys.exit(2)

    print(f"切换主账号: {old['username']} → {target}")
    # 1. 先注销旧会话（DM + unbind=1），并轮询确认真离线——
    #    防无感知认证"看似退出实际毫秒级重认证"，旧会话没退干净绝不登新账号。
    ok, old_iface, err = _select_switch_old_iface(old)
    if not ok:
        print(f"无法确认旧会话可注销（{err}），中止切换，配置未改动")
        sys.exit(1)
    if not _logout_until_offline(iface=old_iface):
        print("无法确认旧会话已注销（可能被无感知认证持续拉回或网口网络失败），"
              "中止切换，配置未改动")
        sys.exit(1)

    # 2. 登录目标账号（自动按目标账号候选主备网口回退），成功则持久化：
    #    目标升主、原主转副
    ok, new_iface = _login_and_verify_with_iface(
        new["username"], new["password"], iface=_AUTO)
    if ok:
        c["primary"] = new
        c["backups"] = [old] + [a for a in backups if a["username"] != target]
        save_config(c)
        print(f"切换成功：{target} 已设为主账号，{old['username']} 转为副账号")
        status(iface=new_iface)
        return

    # 3. 回退原主账号（配置不变；同样按原主账号候选主备网口回退）
    print(f"切换失败，回退原主账号 {old['username']}...")
    if _login_and_verify(old["username"], old["password"], iface=_AUTO):
        print("已回退，主账号配置未改动")
        sys.exit(1)

    # 4. 回退也失败：随机尝试其余副账号保住在线（不设为主账号）
    rest = [a for a in backups if a["username"] not in (target, old["username"])]
    if rest:
        print("回退失败，尝试其余备用账号（不设为主账号）...")
        random.shuffle(rest)
        for acc in rest:
            if _login_and_verify(acc["username"], acc["password"], iface=_AUTO):
                print(f"当前以副账号 {acc['username']} 在线；主账号配置未改动")
                sys.exit(1)
    print("所有账号均登录失败，当前离线")
    sys.exit(1)


USAGE = """用法:
  python3 lzunet.py [--iface IFACE] login             登录（主账号优先，失败时随机尝试副账号）
  python3 lzunet.py [--iface IFACE] logout            注销当前 IP 的在线会话
  python3 lzunet.py [--iface IFACE] status            查询在线状态
  python3 lzunet.py [--iface IFACE] list              列出已保存账号并标注当前在线账号
  python3 lzunet.py [--iface IFACE] switch <用户名>    把副账号提升为主账号（裸用户名，不带域后缀）
  python3 lzunet.py [--iface IFACE] relogin <秒>       注销当前账号，等待指定秒数后重新登录同一账号

网口绑定（可选，Linux SO_BINDTODEVICE，主/备多网口）：
  优先级：命令行 --iface > 账号级 ifaces > 全局 ifaces > 不绑定（默认路由）
  账号级有效配置完全覆盖全局（不继承全局备用）；未配置则继承全局
  账号内按 主网口 -> 备用网口 顺序尝试，接口不可用/网络失败才回退；
  账号认证错误不换网口重试同一账号
  --iface NAME 严格只用该网口，不回退；--iface -/default/none/clear/off/unbind 强制不绑定

配置管理（保存保持原子替换与 600 权限）：
  python3 lzunet.py iface                             列出全局与所有账号主备网口及有效回退顺序
  python3 lzunet.py iface --list                      同上
  python3 lzunet.py iface <用户名>                     查看该账号主备配置与有效回退顺序
  python3 lzunet.py iface <用户名> <网口|->            快捷设置主网口（保留已有备用并去重）；- 清除全部
  python3 lzunet.py iface <用户名> --primary <网口|->  设置/清除主网口（保留备用）
  python3 lzunet.py iface <用户名> --backup <网口|->   添加备用网口（- 清除全部备用）
  python3 lzunet.py iface <用户名> --remove <网口>     从主/备中移除指定网口
  python3 lzunet.py iface <用户名> --clear             清除该账号全部网口配置
  python3 lzunet.py iface --global [<网口|->]          查看全局配置 / 快捷设置全局主网口 / - 清除全部
  python3 lzunet.py iface --global --primary <网口|->  设置/清除全局主网口（保留备用）
  python3 lzunet.py iface --global --backup <网口|->   添加/清除（-）全局备用网口
  python3 lzunet.py iface --global --remove <网口>     移除全局指定网口
  python3 lzunet.py iface --global --clear             清除全局全部网口配置
  清除写法：-、--、default、none、clear、off、unbind"""


def _extract_global_iface_args(argv: list) -> list:
    """提取任意位置的 --iface 选项（支持 --iface X / --iface=X），返回剩余参数。"""
    global CLI_IFACE
    out = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--iface":
            if i + 1 >= len(argv):
                print(f"--iface 需要一个网口名（- / default 表示临时强制不绑定）\n{USAGE}")
                sys.exit(2)
            raw = argv[i + 1]
            try:
                CLI_IFACE = _parse_iface_spec(raw, "--iface")
            except ValueError as e:
                print(f"{e}\n{USAGE}")
                sys.exit(2)
            i += 2
        elif arg.startswith("--iface="):
            raw = arg.split("=", 1)[1]
            try:
                CLI_IFACE = _parse_iface_spec(raw, "--iface")
            except ValueError as e:
                print(f"{e}\n{USAGE}")
                sys.exit(2)
            i += 1
        else:
            out.append(arg)
            i += 1
    return out


if __name__ == "__main__":
    argv = _extract_global_iface_args(sys.argv[1:])
    if argv and argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        sys.exit(0)
    cmd = argv[0] if argv else "status"
    if cmd == "switch":
        if len(argv) < 2:
            print(USAGE)
            sys.exit(2)
        switch(argv[1])
    elif cmd == "relogin":
        if len(argv) < 2:
            print(USAGE)
            sys.exit(2)
        try:
            delay = int(argv[1])
        except ValueError:
            print(f"relogin 的延迟时间必须是非负整数秒: {argv[1]}\n{USAGE}")
            sys.exit(2)
        if delay < 0:
            print(f"relogin 的延迟时间必须是非负整数秒: {argv[1]}\n{USAGE}")
            sys.exit(2)
        relogin(delay)
    elif cmd == "iface":
        _cmd_iface(argv[1:])
    elif cmd in ("login", "logout", "status"):
        {"login": login, "logout": logout, "status": status}[cmd]()
    elif cmd == "list":
        list_accounts()
    else:
        print(f"未知命令: {cmd}\n{USAGE}")
        sys.exit(2)
