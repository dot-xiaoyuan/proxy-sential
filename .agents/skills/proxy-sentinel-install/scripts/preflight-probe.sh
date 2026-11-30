#!/usr/bin/env bash
# 只读环境探针：在目标 Linux 服务器上一次性采集 OS、硬件、磁盘、Docker、端口、网卡、时钟与已有安装状态。
set -euo pipefail

echo "=== OS & KERNEL ==="
uname -srm
if [[ -r /etc/os-release ]]; then
  grep -E '^(ID|ID_LIKE|VERSION_ID|PRETTY_NAME)=' /etc/os-release || true
else
  echo "MISSING=/etc/os-release"
fi

echo "=== CPU & MEMORY ==="
nproc 2>/dev/null || echo "cpu=unknown"
mem_kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
mem_gib="$(( mem_kb / 1024 / 1024 ))"
if (( mem_gib < 16 )); then
  rec_size="small"
elif (( mem_gib < 32 )); then
  rec_size="medium"
else
  rec_size="large"
fi
echo "mem_gib=${mem_gib} recommended_size=${rec_size}"

echo "=== DISK ==="
df -h / /opt 2>/dev/null | awk 'NR==1 || !seen[$0]++'

echo "=== DOCKER & COMPOSE ==="
if command -v docker >/dev/null 2>&1; then
  docker --version
  systemctl is-active docker 2>/dev/null || true
  docker compose version 2>/dev/null || echo "docker_compose=unavailable"
else
  echo "docker=missing"
fi

echo "=== PORT USAGE (80/443/18080/18082/25432/28123/29000) ==="
if command -v ss >/dev/null 2>&1; then
  ss -ltnp 2>/dev/null | grep -E ':(80|443|18080|18082|25432|28123|29000)\b' || echo "all_target_ports_free"
else
  echo "ss=unavailable"
fi

echo "=== NETWORK INTERFACES ==="
ip -br link show 2>/dev/null | grep -vE '^(lo|docker|br-|veth)' || true

echo "=== CLOCK & NTP ==="
date -u '+%Y-%m-%dT%H:%M:%SZ'
timedatectl status 2>/dev/null | grep -E 'System clock synchronized|NTP service' || true

echo "=== EXISTING INSTALLATION ==="
if [[ -L /opt/proxy-sentinel/current ]]; then
  echo "current=$(readlink -f /opt/proxy-sentinel/current)"
  systemctl list-units 'proxy-sentinel*' --no-legend --no-pager 2>/dev/null || true
  docker ps --filter 'name=proxy-sentinel' --format '{{.Names}}\t{{.Status}}\t{{.Image}}' 2>/dev/null || true
else
  echo "installed=false"
fi
