#!/usr/bin/env python3
"""通过 Mac 的校园网 VPN 临时向同一局域网转发 204 Web。"""

import argparse
from datetime import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


UPSTREAM = "http://222.204.3.204:18080"
PORT = 18084
LABEL = "local.proxy-sentinel-204-preview"
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

NGINX_CONFIG = """\
worker_processes 1;
pid nginx.pid;
error_log error.log warn;

events {
    worker_connections 128;
}

http {
    access_log off;
    server_tokens off;
    client_body_temp_path client-body;
    proxy_temp_path proxy-temp;

    map "$request_method:$uri" $preview_method_allowed {
        default 0;
        ~^(GET|HEAD): 1;
        "POST:/api/v1/auth/login" 1;
        "POST:/api/v1/auth/logout" 1;
    }

    server {
        listen __LISTEN__ ssl;
        server_name __ADDRESS__;
        ssl_certificate server.crt;
        ssl_certificate_key server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_tickets off;

        allow __NETWORK__;
        deny all;

        if ($http_host != "__LISTEN__") { return 421; }
        if ($preview_method_allowed = 0) { return 405; }

        location ~ ^/(?:metrics|healthz|readyz)(?:/|$) {
            return 404;
        }

        location ~ ^/api/v1/(?:integrations|actions/callback)(?:/|$) {
            return 404;
        }

        location / {
            proxy_pass __UPSTREAM__/;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Connection "";
            proxy_set_header Forwarded "";
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_cookie_flags ~ secure;
            proxy_connect_timeout 5s;
            proxy_read_timeout 60s;
        }
    }
}
"""


def command_output(*args):
    return subprocess.check_output(args, text=True).strip()


def job_info(target):
    result = subprocess.run(["launchctl", "print", target], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else ""


def running(info):
    return bool(re.search(r"(?m)^\tstate = running$", info))


def lan_network(interface):
    if interface is None:
        route = command_output("route", "-n", "get", "default")
        match = re.search(r"(?m)^\s*interface: (\S+)$", route)
        interface = match.group(1) if match else ""
    if not re.fullmatch(r"en[0-9]+", interface):
        raise ValueError("无法确定局域网接口，请用 --interface en0 指定 Wi-Fi 或有线接口。")

    details = command_output("ifconfig", interface)
    match = re.search(r"(?m)^\s+inet (\S+) netmask (0x[0-9a-fA-F]+)\b", details)
    if not match:
        raise ValueError(f"接口 {interface} 没有 IPv4 地址。")
    address = ipaddress.IPv4Address(match.group(1))
    mask = ipaddress.IPv4Address(int(match.group(2), 16))
    network = ipaddress.IPv4Network(f"{address}/{mask}", strict=False)
    if not any(network.subnet_of(private) for private in PRIVATE_NETWORKS):
        raise ValueError(f"接口 {interface} 的网段 {network} 不属于私有局域网。")
    return address, network


def http_status(url, certificate=None):
    args = ["curl", "--noproxy", "*", "--silent", "--max-time", "4", "-o", "/dev/null", "-w", "%{http_code}"]
    if certificate is not None:
        args.extend(["--cacert", str(certificate)])
    result = subprocess.run([*args, url], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def nginx_command(nginx, directory):
    return [nginx, "-p", f"{directory}/", "-c", "nginx.conf"]


def create_config(directory, address, network, minutes):
    listen = f"{address}:{PORT}"
    cert_config = directory / "cert.cnf"
    cert_config.write_text(
        "[req]\ndistinguished_name = dn\nx509_extensions = server\n"
        f"[dn]\n[server]\nsubjectAltName = IP:{address}\n"
        "basicConstraints = critical,CA:FALSE\nextendedKeyUsage = serverAuth\n"
    )
    result = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-days", str((minutes + 1439) // 1440 + 1), "-subj", f"/CN={address}",
            "-config", str(cert_config), "-keyout", str(directory / "server.key"),
            "-out", str(directory / "server.crt"),
        ],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise ValueError(f"生成临时证书失败：{result.stderr.strip()}")
    config = (
        NGINX_CONFIG.replace("__LISTEN__", listen)
        .replace("__ADDRESS__", str(address))
        .replace("__NETWORK__", str(network))
        .replace("__UPSTREAM__", UPSTREAM)
    )
    (directory / "nginx.conf").write_text(config)
    return f"https://{listen}/"


def show_status(root, target):
    if not running(job_info(target)):
        print("204 临时代理已关闭。")
        return
    state_file = root / "state.json"
    if not state_file.exists():
        print("204 临时代理正在运行，由先前的启动方式管理。")
        return
    state = json.loads(state_file.read_text())
    deadline = datetime.fromtimestamp(state["deadline"]).astimezone()
    print(f"访问地址 {state['url']}")
    print(f"允许网段 {state['network']}，自动关闭时间 {deadline:%Y-%m-%d %H:%M:%S %Z}")
    print(f"临时证书 {state['certificate']}")


def stop(root, target):
    if job_info(target):
        subprocess.run(["launchctl", "bootout", target], check=True)
    (root / "state.json").unlink(missing_ok=True)
    for directory in root.glob("preview-*"):
        if directory.is_dir() and not directory.is_symlink():
            shutil.rmtree(directory)


def start(args, root, domain, target):
    if running(job_info(target)):
        show_status(root, target)
        return

    nginx = shutil.which("nginx")
    if not nginx:
        raise ValueError("找不到 nginx，请先安装并确认终端可以运行 nginx。")
    address, network = lan_network(args.interface)
    if http_status(UPSTREAM + "/") != "200":
        raise ValueError("无法访问 204 的 Web 入口，请检查校园网 VPN。")
    if http_status(UPSTREAM + "/api/v1/session") != "401":
        raise ValueError("未能确认 204 要求登录，代理未启动。")

    stop(root, target)
    directory = Path(tempfile.mkdtemp(prefix="preview-", dir=root))
    try:
        url = create_config(directory, address, network, args.minutes)
        subprocess.run([*nginx_command(nginx, directory), "-t"], check=True, capture_output=True)
        deadline = int(time.time()) + args.minutes * 60
        certificate = directory / "server.crt"
        (root / "state.json").write_text(json.dumps({
            "url": url, "network": str(network), "deadline": deadline, "certificate": str(certificate),
        }))
        plist_path = directory / f"{LABEL}.plist"
        plist_path.write_bytes(plistlib.dumps({
            "Label": LABEL,
            "RunAtLoad": True,
            "KeepAlive": False,
            "ProgramArguments": [
                sys.executable, str(Path(__file__).resolve()), "_serve",
                str(directory), nginx, str(deadline),
            ],
            "StandardOutPath": str(directory / "launch.log"),
            "StandardErrorPath": str(directory / "launch-error.log"),
        }))
        subprocess.run(["launchctl", "bootstrap", domain, str(plist_path)], check=True)
        for _ in range(8):
            if running(job_info(target)) and http_status(url, certificate) == "200":
                show_status(root, target)
                return
            time.sleep(0.25)
        log = directory / "error.log"
        detail = "\n".join(log.read_text().splitlines()[-4:]) if log.exists() else ""
        raise ValueError(f"本地 HTTPS 入口未能通过检查。{detail}")
    except (Exception, KeyboardInterrupt):
        stop(root, target)
        raise


def serve(directory, nginx, deadline):
    def exit_on_signal(_signum, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, exit_on_signal)
    try:
        if time.time() >= deadline:
            return 0
        process = subprocess.Popen([*nginx_command(nginx, directory), "-g", "daemon off;"])
        try:
            while (remaining := deadline - time.time()) > 0:
                try:
                    return process.wait(timeout=min(remaining, 15))
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    finally:
        (directory / "server.key").unlink(missing_ok=True)
    return 0


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "_serve":
        return serve(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]))

    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    start_parser = subcommands.add_parser("start", help="开启局域网 HTTPS 代理")
    start_parser.add_argument("minutes", type=int, nargs="?", default=240, help="持续分钟数，默认 240")
    start_parser.add_argument("--interface", help="指定局域网接口，例如 en0")
    subcommands.add_parser("status", help="查看访问地址和自动关闭时间")
    subcommands.add_parser("stop", help="立即关闭代理")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("此脚本使用 macOS launchd。")
    if args.action == "start" and not 1 <= args.minutes <= 1440:
        parser.error("持续时间须在 1 到 1440 分钟之间。")

    os.umask(0o077)
    root = Path(command_output("getconf", "DARWIN_USER_TEMP_DIR")) / "proxy-sentinel-204"
    root.mkdir(mode=0o700, exist_ok=True)
    domain = f"gui/{os.getuid()}"
    target = f"{domain}/{LABEL}"
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "start":
            start(args, root, domain, target)
        elif args.action == "status":
            show_status(root, target)
        else:
            stop(root, target)
            show_status(root, target)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        detail = error.stderr or str(error)
        if isinstance(detail, bytes):
            detail = detail.decode(errors="replace")
        sys.exit(detail.strip())
    except (OSError, ValueError) as error:
        sys.exit(str(error))
