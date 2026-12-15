#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析 NODE_LINK 并启动 sing-box 本地代理（socks5://127.0.0.1:1080）。

替代原先从外部域名拉取执行的 setup_proxy.sh：脚本随仓库走，不再远程执行。
支持 vless / vmess / trojan / hysteria2 / tuic / anytls / socks5 / ss，
主机可以是域名、IPv4 或 [IPv6]，凭证里的 URL 编码会正确解码。
"""

import base64
import json
import os
import platform
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
from urllib.parse import parse_qsl, unquote, urlparse

FALLBACK_VERSION = "1.13.16"


def _truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes")


def _query(parsed):
    return dict(parse_qsl(parsed.query, keep_blank_values=True))


def _host_port(parsed):
    host = parsed.hostname
    if not host:
        raise ValueError("节点链接缺少服务器地址")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("节点链接端口不合法")
    if not port:
        raise ValueError("节点链接缺少端口")
    return host, port


def _tls(q, server, default_enabled=True):
    security = (q.get("security") or "").lower()
    enabled = default_enabled
    if security in ("none", "false", "0"):
        enabled = False
    elif security in ("tls", "reality", "xtls"):
        enabled = True
    tls = {"enabled": enabled}
    if not enabled:
        return tls
    tls["server_name"] = q.get("sni") or q.get("peer") or q.get("host") or server
    if _truthy(q.get("insecure")) or _truthy(q.get("allowInsecure")):
        tls["insecure"] = True
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a]
    fingerprint = q.get("fp") or q.get("fingerprint")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if security == "reality":
        reality = {"enabled": True, "public_key": q.get("pbk", "")}
        if q.get("sid"):
            reality["short_id"] = q["sid"]
        tls["reality"] = reality
    return tls


def _transport(q):
    ttype = (q.get("type") or q.get("net") or "tcp").lower()
    if ttype in ("tcp", "none", "raw", ""):
        return None
    if ttype == "grpc":
        transport = {"type": "grpc"}
        if q.get("serviceName") or q.get("path"):
            transport["service_name"] = unquote(q.get("serviceName") or q["path"]).strip("/")
        return transport
    if ttype in ("ws", "http", "httpupgrade", "quic"):
        transport = {"type": ttype, "path": unquote(q.get("path") or "/")}
        host = q.get("host")
        if host:
            transport["headers"] = {"Host": host}
        return transport
    raise ValueError(f"sing-box 不支持的传输类型: {ttype}")


def _base(outbound_type, server, port):
    return {"type": outbound_type, "tag": "proxy", "server": server, "server_port": port}


def parse_node(link):
    link = (link or "").strip()
    if not link:
        raise ValueError("NODE_LINK 为空")
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""

    if scheme == "vmess" and "@" not in link:
        return _parse_vmess_b64(link)

    parsed = urlparse(link)
    q = _query(parsed)
    server, port = _host_port(parsed)
    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")

    if scheme == "vless":
        outbound = _base("vless", server, port)
        outbound["uuid"] = username
        if q.get("flow"):
            outbound["flow"] = q["flow"]
        transport = _transport(q)
        if transport:
            outbound["transport"] = transport
        outbound["tls"] = _tls(q, server, default_enabled=False)
        return outbound

    if scheme == "vmess":
        outbound = _base("vmess", server, port)
        outbound["uuid"] = username
        outbound["security"] = q.get("scy") or q.get("encryption") or "auto"
        if q.get("aid"):
            outbound["alter_id"] = int(q["aid"])
        transport = _transport(q)
        if transport:
            outbound["transport"] = transport
        outbound["tls"] = _tls(q, server, default_enabled=False)
        return outbound

    if scheme == "trojan":
        outbound = _base("trojan", server, port)
        outbound["password"] = username + ((":" + password) if password else "")
        transport = _transport(q)
        if transport:
            outbound["transport"] = transport
        outbound["tls"] = _tls(q, server)
        return outbound

    if scheme in ("hysteria2", "hy2"):
        outbound = _base("hysteria2", server, port)
        outbound["password"] = username + ((":" + password) if password else "")
        if q.get("obfs"):
            outbound["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
        if q.get("upmbps") or q.get("up"):
            outbound["up_mbps"] = int(q.get("upmbps") or q["up"])
        if q.get("downmbps") or q.get("down"):
            outbound["down_mbps"] = int(q.get("downmbps") or q["down"])
        outbound["tls"] = _tls(q, server)
        return outbound

    if scheme == "tuic":
        outbound = _base("tuic", server, port)
        outbound["uuid"] = username
        if password:
            outbound["password"] = password
        outbound["congestion_control"] = q.get("congestion_control") or q.get("cc") or "bbr"
        relay_mode = (q.get("udp_relay_mode") or "").lower()
        if relay_mode in ("native", "quic"):
            outbound["udp_relay_mode"] = relay_mode
        outbound["udp_over_stream"] = relay_mode != "native"
        if _truthy(q.get("zero_rtt_handshake")) or _truthy(q.get("0rtt")):
            outbound["zero_rtt_handshake"] = True
        if q.get("heartbeat"):
            outbound["heartbeat"] = q["heartbeat"]
        outbound["tls"] = _tls(q, server)
        if _truthy(q.get("disable_sni")):
            outbound["tls"]["disable_sni"] = True
        return outbound

    if scheme == "anytls":
        outbound = _base("anytls", server, port)
        outbound["password"] = username + ((":" + password) if password else "")
        outbound["tls"] = _tls(q, server)
        return outbound

    if scheme in ("socks", "socks5", "socks5h"):
        outbound = _base("socks", server, port)
        outbound["version"] = "5"
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password
        return outbound

    if scheme in ("ss", "shadowsocks"):
        userinfo = username
        if password:
            method, ss_password = username, password
        else:
            padded = userinfo + "=" * (-len(userinfo) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode()
            method, _, ss_password = decoded.partition(":")
        outbound = _base("shadowsocks", server, port)
        outbound["method"] = method
        outbound["password"] = ss_password
        return outbound

    raise ValueError(f"不支持的节点协议: {scheme or '未知'}")


def _parse_vmess_b64(link):
    payload = link.split("://", 1)[1].split("#", 1)[0]
    payload += "=" * (-len(payload) % 4)
    data = json.loads(base64.b64decode(payload).decode())
    server = str(data.get("add") or "")
    if not server:
        raise ValueError("VMess 链接缺少服务器地址")
    outbound = _base("vmess", server, int(data.get("port") or 443))
    outbound["uuid"] = str(data.get("id") or "")
    outbound["security"] = data.get("scy") or "auto"
    if data.get("aid"):
        outbound["alter_id"] = int(data["aid"])
    q = {
        "type": data.get("net") or "tcp",
        "path": data.get("path") or "/",
        "host": data.get("host") or "",
        "security": data.get("tls") or "",
        "sni": data.get("sni") or "",
        "fp": data.get("fp") or "",
        "alpn": data.get("alpn") or "",
        "serviceName": data.get("path") or "",
    }
    transport = _transport(q)
    if transport:
        outbound["transport"] = transport
    outbound["tls"] = _tls(q, server, default_enabled=False)
    return outbound


def build_config(outbound):
    return {
        "log": {"level": "info"},
        "inbounds": [
            {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080},
            {"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 1081},
        ],
        "outbounds": [outbound],
        "route": {"final": "proxy"},
    }


def _arch():
    machine = platform.machine().lower()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
            "armv7l": "armv7", "i386": "386", "i686": "386"}.get(machine, machine)


def _latest_version():
    try:
        request = urllib.request.Request(
            "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
            headers={"User-Agent": "auto-renew-bothosting"},
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            tag = json.load(response).get("tag_name") or ""
        version = tag.lstrip("v")
        parts = version.split(".")
        if len(parts) >= 3 and all(p.isdigit() for p in parts[:3]):
            return version
    except Exception as error:
        print(f"[WARN] 获取 sing-box 最新版本失败，使用备用版本 {FALLBACK_VERSION}: {error}")
    return FALLBACK_VERSION


def download_sing_box():
    if os.path.exists("./sing-box"):
        return
    version = _latest_version()
    for candidate in dict.fromkeys([version, FALLBACK_VERSION]):
        url = (f"https://github.com/SagerNet/sing-box/releases/download/"
               f"v{candidate}/sing-box-{candidate}-linux-{_arch()}.tar.gz")
        archive = f"sing-box-{candidate}.tar.gz"
        try:
            print(f"[INFO] 下载 sing-box v{candidate} ({_arch()})")
            urllib.request.urlretrieve(url, archive)
            with tarfile.open(archive) as tar:
                member = next(m for m in tar.getmembers()
                              if m.isfile() and os.path.basename(m.name) == "sing-box")
                source = tar.extractfile(member)
                with open("./sing-box", "wb") as target:
                    target.write(source.read())
            os.chmod("./sing-box", 0o755)
            os.remove(archive)
            return
        except Exception as error:
            print(f"[WARN] sing-box v{candidate} 下载失败: {error}")
            if os.path.exists(archive):
                os.remove(archive)
    raise RuntimeError("sing-box 下载失败")


def _write_github_env(values):
    path = os.environ.get("GITHUB_ENV")
    if path:
        with open(path, "a", encoding="utf-8") as env_file:
            for key, value in values.items():
                env_file.write(f"{key}={value}\n")


def main():
    node_link = os.environ.get("NODE_LINK", "").strip()
    if not node_link:
        print("[INFO] 未配置代理，直连模式")
        _write_github_env({"IS_PROXY": "false"})
        return 0

    outbound = parse_node(node_link)
    print(f"[INFO] 协议: {outbound['type']}，服务器: {outbound['server']}:{outbound['server_port']}")

    # GitHub Actions 标准 runner 没有 IPv6 出口，IPv6 节点在上面必然连不上
    if ":" in outbound["server"]:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            probe.connect((outbound["server"], outbound["server_port"]))
            print(f"[INFO] IPv6 路由可用，本机地址: {probe.getsockname()[0]}")
        except OSError as error:
            print(f"[ERROR] 本机没有到该 IPv6 服务器的路由: {error}")
            print("[ERROR] GitHub Actions 标准 runner 不支持 IPv6 出口，"
                  "请把 NODE_LINK 里的 [IPv6] 换成服务器的 IPv4 地址（sni 不变），"
                  "或换一个 IPv4/域名节点")
            return 1
        finally:
            probe.close()
    with open("sing-box-config.json", "w", encoding="utf-8") as config_file:
        json.dump(build_config(outbound), config_file, ensure_ascii=False, indent=2)

    download_sing_box()
    check = subprocess.run(["./sing-box", "check", "-c", "sing-box-config.json"],
                           capture_output=True, text=True)
    if check.returncode != 0:
        print(f"[ERROR] sing-box 配置检查失败:\n{check.stderr.strip()}")
        return 1

    subprocess.run(["pkill", "-f", "sing-box"], capture_output=True)
    time.sleep(1)
    log_file = open("sing-box.log", "wb")
    process = subprocess.Popen(["./sing-box", "run", "-c", "sing-box-config.json"],
                               stdout=log_file, stderr=subprocess.STDOUT,
                               start_new_session=True)
    time.sleep(3)
    if process.poll() is not None:
        log_file.close()
        with open("sing-box.log", encoding="utf-8", errors="replace") as log:
            print(f"[ERROR] sing-box 启动失败:\n{log.read()}")
        return 1

    for attempt in range(1, 4):
        test = subprocess.run(
            ["curl", "-x", "socks5://127.0.0.1:1080", "-s", "--max-time", "15",
             "https://api.ipify.org"],
            capture_output=True, text=True)
        if test.returncode == 0 and test.stdout.strip():
            print("[INFO] 代理连接成功")
            _write_github_env({"IS_PROXY": "true", "PROXY_SERVER": "socks5://127.0.0.1:1080"})
            return 0
        detail = (test.stderr or "").strip().splitlines()
        print(f"[WARN] 代理测试 {attempt}/3 失败" + (f": {detail[-1]}" if detail else ""))
        time.sleep(3)

    print("[ERROR] 代理连接失败，sing-box 日志尾部:")
    try:
        with open("sing-box.log", encoding="utf-8", errors="replace") as log:
            for line in log.read().splitlines()[-20:]:
                print(f"   {line}")
    except OSError:
        pass
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"[ERROR] {error}")
        sys.exit(1)
