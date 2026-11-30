#!/usr/bin/env bash
# Cross-distribution Linux helper library for Proxy Sentinel installers and CLI.

ps_supported_distro() {
  local id="${1:-}" id_like="${2:-}" token
  if [[ "${PROXY_SENTINEL_ALLOW_ANY_LINUX:-false}" == true ]]; then
    return 0
  fi
  for token in "$id" $id_like; do
    case "$(printf '%s' "$token" | tr '[:upper:]' '[:lower:]')" in
      openeuler|ubuntu|debian|rhel|centos|rocky|almalinux|ol|anolis|kylin|uos|fedora|sles|opensuse*)
        return 0
        ;;
    esac
  done
  return 1
}

ps_check_supported_linux() {
  local os_release="${1:-/etc/os-release}"
  local arch="${2:-$(uname -m)}"
  local target_arch="${PROXY_SENTINEL_TARGET_ARCH:-x86_64}"
  local kernel="${3:-$(uname -s)}"
  [[ "$kernel" == "Linux" ]] || { echo "unsupported kernel: $kernel (Linux required)" >&2; return 1; }
  if [[ "$target_arch" != "any" && "$arch" != "$target_arch" ]]; then
    echo "unsupported architecture: $arch (expected $target_arch)" >&2
    return 1
  fi
  [[ -r "$os_release" ]] || { echo "missing OS release file: $os_release" >&2; return 1; }
  local ID="" ID_LIKE=""
  # shellcheck disable=SC1090
  source "$os_release"
  if ! ps_supported_distro "${ID:-}" "${ID_LIKE:-}"; then
    echo "unsupported Linux distribution: ID=${ID:-unknown} ID_LIKE=${ID_LIKE:-none} (supported: openEuler, Ubuntu, Debian, RHEL/Rocky/Alma/CentOS, Anolis, Kylin, UOS; set PROXY_SENTINEL_ALLOW_ANY_LINUX=true to override)" >&2
    return 1
  fi
  return 0
}

ps_validate_storage_image() {
  local image="${1:-}" offline="${2:-false}"
  [[ -n "$image" ]] || { echo "storage image reference is empty" >&2; return 1; }
  [[ "$image" != *[[:space:]]* ]] || { echo "storage image reference must not contain whitespace" >&2; return 1; }
  if [[ "$offline" == true ]]; then
    [[ "$image" =~ ^[A-Za-z0-9._/-]+(:[0-9]+)?(/[A-Za-z0-9._/-]+)?:airgap-[a-f0-9]{64}$ ]] || {
      echo "offline storage image must use verified :airgap-<sha256> tag: $image" >&2
      return 1
    }
    return 0
  fi
  [[ "$image" != *:latest && "$image" != *:latest@* ]] || {
    echo "latest image references are forbidden: $image" >&2
    return 1
  }
  [[ "$image" =~ ^[A-Za-z0-9._/-]+(:[0-9]+)?(/[A-Za-z0-9._/-]+)*(:[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}$ ]] || {
    echo "storage image must be pinned by @sha256 digest: $image" >&2
    return 1
  }
  return 0
}

ps_resolve_cmd() {
  local name="$1" fallback="${2:-$1}" resolved=""
  resolved="$(command -v "$name" 2>/dev/null || true)"
  if [[ -n "$resolved" ]]; then
    printf '%s\n' "$resolved"
  else
    printf '%s\n' "$fallback"
  fi
}

ps_open_firewall_port() {
  local port="$1"
  [[ "$port" =~ ^[0-9]+$ ]] || { echo "invalid TCP port: $port" >&2; return 1; }
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd --permanent --add-port="${port}/tcp"
    firewall-cmd --reload
    return 0
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status:[[:space:]]*active'; then
    ufw allow "${port}/tcp" >/dev/null
    return 0
  fi
  echo "no active firewalld/ufw detected; ensure TCP port ${port} is reachable as needed"
  return 0
}

ps_detect_total_mem_gib() {
  local meminfo="${1:-/proc/meminfo}" kb=""
  if [[ -r "$meminfo" ]]; then
    kb="$(awk '/^MemTotal:/ {print $2; exit}' "$meminfo")"
  fi
  if [[ "$kb" =~ ^[0-9]+$ ]]; then
    echo $(( kb / 1024 / 1024 ))
  else
    echo 32
  fi
}

ps_apply_resource_profile() {
  local requested="${1:-${PROXY_SENTINEL_RESOURCE_PROFILE:-auto}}"
  local mem_gib="${2:-$(ps_detect_total_mem_gib)}"
  local profile="$requested"
  if [[ "$profile" == "auto" ]]; then
    if (( mem_gib < 16 )); then
      profile="small"
    elif (( mem_gib < 32 )); then
      profile="medium"
    else
      profile="large"
    fi
  fi
  case "$profile" in
    small)
      : "${POSTGRES_CPUS:=1.0}"
      : "${POSTGRES_MEMORY:=2g}"
      : "${POSTGRES_SHARED_BUFFERS:=512MB}"
      : "${POSTGRES_EFFECTIVE_CACHE_SIZE:=2GB}"
      : "${CLICKHOUSE_CPUS:=2.0}"
      : "${CLICKHOUSE_MEMORY:=4g}"
      ;;
    medium)
      : "${POSTGRES_CPUS:=2.0}"
      : "${POSTGRES_MEMORY:=4g}"
      : "${POSTGRES_SHARED_BUFFERS:=1GB}"
      : "${POSTGRES_EFFECTIVE_CACHE_SIZE:=6GB}"
      : "${CLICKHOUSE_CPUS:=4.0}"
      : "${CLICKHOUSE_MEMORY:=6g}"
      ;;
    large)
      : "${POSTGRES_CPUS:=2.0}"
      : "${POSTGRES_MEMORY:=6g}"
      : "${POSTGRES_SHARED_BUFFERS:=3GB}"
      : "${POSTGRES_EFFECTIVE_CACHE_SIZE:=12GB}"
      : "${CLICKHOUSE_CPUS:=8.0}"
      : "${CLICKHOUSE_MEMORY:=12g}"
      ;;
    *)
      echo "unsupported resource profile: $profile (expected auto|small|medium|large)" >&2
      return 1
      ;;
  esac
  PROXY_SENTINEL_EFFECTIVE_RESOURCE_PROFILE="$profile"
  export POSTGRES_CPUS POSTGRES_MEMORY POSTGRES_SHARED_BUFFERS POSTGRES_EFFECTIVE_CACHE_SIZE
  export CLICKHOUSE_CPUS CLICKHOUSE_MEMORY PROXY_SENTINEL_EFFECTIVE_RESOURCE_PROFILE
  return 0
}
