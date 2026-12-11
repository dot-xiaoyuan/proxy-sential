#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  echo "usage: install-openeuler.sh --version VERSION --archive FILE --checksum FILE --env-file FILE [--admin-secret FILE] [--size auto|small|medium|large] [--skip-backup] [--prepare-only] [--quiesce-writers]" >&2
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -r "$script_dir/platform-lib.sh" ]]; then
  # shellcheck disable=SC1091
  source "$script_dir/platform-lib.sh"
fi

version=""; archive=""; checksum=""; env_file=""; admin_secret=""; resource_size="${PROXY_SENTINEL_RESOURCE_PROFILE:-auto}"; preflight_only=false; skip_backup=false; prepare_only=false; quiesce_writers=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version="${2:-}"; shift 2 ;;
    --archive) archive="${2:-}"; shift 2 ;;
    --checksum) checksum="${2:-}"; shift 2 ;;
    --env-file) env_file="${2:-}"; shift 2 ;;
    --admin-secret) admin_secret="${2:-}"; shift 2 ;;
    --size) resource_size="${2:-}"; shift 2 ;;
    --preflight-only) preflight_only=true; shift ;;
    --quiesce-writers) quiesce_writers=true; shift ;;
    --prepare-only) prepare_only=true; shift ;;
    --skip-backup) skip_backup=true; shift ;;
    *) usage; exit 2 ;;
  esac
done
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || { echo "invalid release version" >&2; exit 2; }
for file in "$archive" "$checksum" "$env_file"; do [[ -f "$file" ]] || { echo "required file is missing: $file" >&2; exit 2; }; done
[[ $(id -u) -eq 0 ]] || { echo "installer must run as root" >&2; exit 1; }

set -a
# shellcheck disable=SC1090
source "$env_file"
if [[ -r /opt/proxy-sentinel/config/control-plane-secrets.env ]]; then
  # shellcheck disable=SC1091
  source /opt/proxy-sentinel/config/control-plane-secrets.env
fi
set +a
root="${PROXY_SENTINEL_ROOT:-/opt/proxy-sentinel}"
[[ "$root" == /opt/* && "$root" != /opt ]] || { echo "unsafe PROXY_SENTINEL_ROOT: $root" >&2; exit 2; }
release_dir="$root/releases/$version"
stage_dir="$root/releases/.staging-$version"
runtime_env="$root/config/runtime.env"
compose_file="$release_dir/deploy/compose/storage.yml"
interface="${PROXY_SENTINEL_MIRROR_INTERFACE:-ens1f1}"
control_addr="${PROXY_SENTINEL_CONTROL_ADDR:-0.0.0.0:18080}"
health_url="${PROXY_SENTINEL_INSTALL_HEALTH_URL:-${PROXY_SENTINEL_HEALTH_URL:-http://127.0.0.1:18080/readyz}}"
sensor_id="${PROXY_SENTINEL_SENSOR_ID:-office-30}"
read_only="${PROXY_SENTINEL_READ_ONLY:-false}"
license_enforce="${PROXY_SENTINEL_LICENSE_ENFORCE:-true}"
license_online_check="${PROXY_SENTINEL_LICENSE_ONLINE_CHECK:-true}"
manage_suricata="${PROXY_SENTINEL_MANAGE_SURICATA:-true}"
manage_device_signals="${PROXY_SENTINEL_MANAGE_DEVICE_SIGNALS:-$manage_suricata}"
manage_handshake_signals="${PROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS:-$manage_device_signals}"
zeek_capture_mode="${PROXY_SENTINEL_ZEEK_CAPTURE_MODE:-dhcp}"
zeek_detected_bin="$(command -v zeek 2>/dev/null || true)"
if [[ -z "$zeek_detected_bin" && -x /usr/local/zeek/bin/zeek ]]; then
  zeek_detected_bin="/usr/local/zeek/bin/zeek"
fi
if [[ -n "${PROXY_SENTINEL_MANAGE_ZEEK+x}" ]]; then
  manage_zeek="$PROXY_SENTINEL_MANAGE_ZEEK"
elif [[ -n "$zeek_detected_bin" && ( "$manage_device_signals" == true || "$manage_suricata" == true ) ]]; then
  manage_zeek="true"
else
  manage_zeek="false"
fi
ingest_enabled="${PROXY_SENTINEL_INGEST_ENABLED:-true}"
eve_path="${PROXY_SENTINEL_EVE_PATH:-/var/log/suricata/eve.json}"
zeek_log_dir="${PROXY_SENTINEL_ZEEK_LOG_DIR:-$root/data/zeek/logs/current}"
device_signal_path="${PROXY_SENTINEL_DEVICE_SIGNAL_PATH:-$root/data/device-signals/ttl.jsonl}"
device_signal_router_only="${PROXY_SENTINEL_DEVICE_SIGNAL_ROUTER_ONLY:-true}"
device_signal_bucket="${PROXY_SENTINEL_DEVICE_SIGNAL_BUCKET:-5s}"
handshake_signal_path="${PROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH:-$root/data/device-signals/handshake.jsonl}"
handshake_signal_bucket="${PROXY_SENTINEL_HANDSHAKE_SIGNAL_BUCKET:-30s}"
handshake_bucket_limit_explicit="${PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT:-}"
handshake_bucket_limit="${handshake_bucket_limit_explicit:-2000}"
manage_router_prober="${PROXY_SENTINEL_MANAGE_ROUTER_PROBER:-false}"
router_probe_signal_path="${PROXY_SENTINEL_ROUTER_PROBE_SIGNAL_PATH:-$root/data/device-signals/router-probe.jsonl}"
fingerprint_bundle_path="${PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE:-}"
capture_scope_path="${PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG:-}"
collector_instance_id="${PROXY_SENTINEL_COLLECTOR_INSTANCE_ID:-}"
shared_access_config_path="${PROXY_SENTINEL_SHARED_ACCESS_CONFIG:-}"
shared_observation_enabled="${PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED:-}"
campus_id="${PROXY_SENTINEL_CAMPUS_ID:-}"
access_domain="${PROXY_SENTINEL_ACCESS_DOMAIN:-mirror}"
auto_configure_shared_observation="${PROXY_SENTINEL_AUTO_CONFIGURE_SHARED_OBSERVATION:-true}"
offline_install="${PROXY_SENTINEL_OFFLINE:-false}"
if [[ "$manage_zeek" == true ]]; then
  : "${PROXY_SENTINEL_ZEEK_DHCP_PATH:=$zeek_log_dir/dhcp.log}"
  export PROXY_SENTINEL_ZEEK_DHCP_PATH
  if [[ "$zeek_capture_mode" == "full" ]]; then
    : "${PROXY_SENTINEL_ZEEK_SOFTWARE_PATH:=$zeek_log_dir/software.log}"
    : "${PROXY_SENTINEL_ZEEK_MDNS_PATH:=$zeek_log_dir/mdns.log}"
    : "${PROXY_SENTINEL_ZEEK_NBNS_PATH:=$zeek_log_dir/nbns.log}"
    : "${PROXY_SENTINEL_ZEEK_LLMNR_PATH:=$zeek_log_dir/llmnr.log}"
    PROXY_SENTINEL_ZEEK_CONN_PATH="${PROXY_SENTINEL_ZEEK_CONN_PATH-$zeek_log_dir/conn.log}"
    : "${PROXY_SENTINEL_ZEEK_DNS_PATH:=$zeek_log_dir/dns.log}"
    : "${PROXY_SENTINEL_ZEEK_HTTP_PATH:=$zeek_log_dir/http.log}"
    : "${PROXY_SENTINEL_ZEEK_SSL_PATH:=$zeek_log_dir/ssl.log}"
    : "${PROXY_SENTINEL_ZEEK_X509_PATH:=$zeek_log_dir/x509.log}"
    : "${PROXY_SENTINEL_ZEEK_LLDP_PATH:=$zeek_log_dir/lldp.log}"
    : "${PROXY_SENTINEL_ZEEK_SSDP_PATH:=$zeek_log_dir/ssdp.log}"
    : "${PROXY_SENTINEL_ZEEK_SNMP_PATH:=$zeek_log_dir/snmp.log}"
    export PROXY_SENTINEL_ZEEK_SOFTWARE_PATH PROXY_SENTINEL_ZEEK_MDNS_PATH PROXY_SENTINEL_ZEEK_NBNS_PATH PROXY_SENTINEL_ZEEK_LLMNR_PATH
    export PROXY_SENTINEL_ZEEK_CONN_PATH PROXY_SENTINEL_ZEEK_DNS_PATH PROXY_SENTINEL_ZEEK_HTTP_PATH PROXY_SENTINEL_ZEEK_SSL_PATH PROXY_SENTINEL_ZEEK_X509_PATH PROXY_SENTINEL_ZEEK_LLDP_PATH PROXY_SENTINEL_ZEEK_SSDP_PATH PROXY_SENTINEL_ZEEK_SNMP_PATH
  fi
fi
ingest_source_args="--eve $eve_path"
shadow_zeek_args=""

log() { echo "[proxy-sentinel deploy] $*"; }
die() { echo "[proxy-sentinel deploy] $*" >&2; exit 1; }
on_error() {
  local status=$? line="${BASH_LINENO[0]:-unknown}" command="${BASH_COMMAND:-unknown}"
  trap - ERR
  echo "[proxy-sentinel deploy] failed: line=$line exit=$status command=$command" >&2
  exit "$status"
}
trap on_error ERR
require_value() { [[ -n "${!1:-}" && "${!1}" != replace-* ]] || die "$1 is required"; }
random_secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
append_ingest_source() {
  local variable="$1" flag="$2" path="${!1:-}"
  [[ -z "$path" ]] && return
  [[ "$path" =~ ^/[A-Za-z0-9._/:+-]+$ ]] || die "$variable must be a safe absolute path"
  ingest_source_args+=" $flag $path"
}

pin_legacy_image() {
  local variable="$1" container="$2" image="${!1:-}"
  if [[ "$image" == *:latest && -n "$(docker ps -aq -f name="^/$container$")" ]]; then
    local repo digest
    repo="${image%:latest}"
    digest="$(docker image inspect "$(docker inspect -f '{{.Image}}' "$container")" --format '{{join .RepoDigests "\n"}}' | head -n 1)"
    [[ "$digest" == *@sha256:* ]] || die "cannot resolve immutable digest for legacy image $image"
    printf -v "$variable" '%s@%s' "$repo" "${digest##*@}"
    export "$variable"
    log "converted legacy $variable latest reference to its running digest"
  fi
}

preflight() {
  # Supports openEuler and mainstream systemd Linux x86_64 distributions.
  if declare -F ps_check_supported_linux >/dev/null 2>&1; then
    ps_check_supported_linux /etc/os-release "$(uname -m)" "$(uname -s)" || die "unsupported platform"
  else
    . /etc/os-release
    [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] || die "only Linux x86_64 is supported"
    [[ "${ID:-}" == "openEuler" || "${PROXY_SENTINEL_ALLOW_ANY_LINUX:-false}" == true ]] || die "unsupported Linux distribution: ${ID:-unknown}"
  fi
  if declare -F ps_apply_resource_profile >/dev/null 2>&1; then
    ps_apply_resource_profile "$resource_size" || die "invalid resource profile: $resource_size"
    log "resource profile=${PROXY_SENTINEL_EFFECTIVE_RESOURCE_PROFILE} (pg=${POSTGRES_MEMORY}/${POSTGRES_SHARED_BUFFERS}, ch=${CLICKHOUSE_CPUS}c/${CLICKHOUSE_MEMORY})"
  fi
  for command in docker systemctl curl ip ss tar gzip sha256sum flock; do command -v "$command" >/dev/null || die "missing command: $command"; done
  docker info >/dev/null || die "Docker daemon is unavailable"
  if [[ -f "$root/config/proxy-source-scope.json" ]]; then command -v python3 >/dev/null || die "managed proxy sources require Python3"; fi
  systemctl --version >/dev/null || die "systemd is unavailable"
  if [[ "$manage_suricata" == true || "$manage_zeek" == true || "$manage_device_signals" == true || "$manage_handshake_signals" == true ]]; then
    if declare -F ps_normalize_interfaces >/dev/null 2>&1; then
      interface="$(ps_normalize_interfaces "$interface")" || die "unsafe interface value: $interface"
      ps_verify_interfaces "$interface" || die "mirror interface does not exist: $interface"
    else
      IFS=',' read -r -a _check_nics <<< "$interface"
      for _nic in "${_check_nics[@]}"; do
        [[ -n "$_nic" && "$_nic" =~ ^[A-Za-z0-9._:-]+$ ]] || die "unsafe interface value: $interface"
        ip link show "$_nic" >/dev/null || die "mirror interface does not exist: $_nic"
      done
    fi
  fi
  [[ -r /proc/sys/net/core/rmem_max ]] || die "required network kernel sysctls are unavailable"
  pin_legacy_image POSTGRES_IMAGE proxy-sentinel-postgres
  pin_legacy_image CLICKHOUSE_IMAGE proxy-sentinel-clickhouse
  for name in POSTGRES_IMAGE CLICKHOUSE_IMAGE POSTGRES_PASSWORD CLICKHOUSE_PASSWORD PROXY_SENTINEL_POSTGRES_DSN PROXY_SENTINEL_CLICKHOUSE_DSN; do require_value "$name"; done
  if [[ -z "${PROXY_SENTINEL_IDENTITY_INGEST_KEY:-}" ]]; then PROXY_SENTINEL_IDENTITY_INGEST_KEY="$(random_secret)"; export PROXY_SENTINEL_IDENTITY_INGEST_KEY; fi
  if [[ -z "${PROXY_SENTINEL_ACTION_MASTER_KEY:-}" ]]; then PROXY_SENTINEL_ACTION_MASTER_KEY="$(random_secret)"; export PROXY_SENTINEL_ACTION_MASTER_KEY; fi
  if [[ "$offline_install" == true ]]; then
    for name in POSTGRES_IMAGE_ID CLICKHOUSE_IMAGE_ID POSTGRES_IMAGE_SOURCE_DIGEST CLICKHOUSE_IMAGE_SOURCE_DIGEST; do require_value "$name"; done
    if declare -F ps_validate_storage_image >/dev/null 2>&1; then
      ps_validate_storage_image "$POSTGRES_IMAGE" true || die "POSTGRES_IMAGE must use the verified airgap digest tag"
      ps_validate_storage_image "$CLICKHOUSE_IMAGE" true || die "CLICKHOUSE_IMAGE must use the verified airgap digest tag"
    else
      [[ "$POSTGRES_IMAGE" =~ :airgap-[a-f0-9]{64}$ ]] || die "POSTGRES_IMAGE must use the verified airgap digest tag"
      [[ "$CLICKHOUSE_IMAGE" =~ :airgap-[a-f0-9]{64}$ ]] || die "CLICKHOUSE_IMAGE must use the verified airgap digest tag"
    fi
    [[ "$POSTGRES_IMAGE_ID" =~ ^sha256:[a-f0-9]{64}$ && "$CLICKHOUSE_IMAGE_ID" =~ ^sha256:[a-f0-9]{64}$ ]] || die "offline image IDs are invalid"
    [[ "$POSTGRES_IMAGE_SOURCE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ && "$CLICKHOUSE_IMAGE_SOURCE_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] || die "offline source digests are invalid"
  else
    if declare -F ps_validate_storage_image >/dev/null 2>&1; then
      ps_validate_storage_image "$POSTGRES_IMAGE" false || die "POSTGRES_IMAGE must be a digest-pinned image"
      ps_validate_storage_image "$CLICKHOUSE_IMAGE" false || die "CLICKHOUSE_IMAGE must be a digest-pinned image"
    else
      [[ "$POSTGRES_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]] || die "POSTGRES_IMAGE must be a digest-pinned image"
      [[ "$CLICKHOUSE_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]] || die "CLICKHOUSE_IMAGE must be a digest-pinned image"
      [[ "$POSTGRES_IMAGE$CLICKHOUSE_IMAGE" != *latest* ]] || die "latest image references are forbidden"
    fi
  fi
  [[ "$read_only" == true || "$read_only" == false ]] || die "PROXY_SENTINEL_READ_ONLY must be true or false"
  [[ "$license_enforce" == true || "$license_enforce" == false ]] || die "PROXY_SENTINEL_LICENSE_ENFORCE must be true or false"
  [[ "$license_online_check" == true || "$license_online_check" == false ]] || die "PROXY_SENTINEL_LICENSE_ONLINE_CHECK must be true or false"
  [[ "$manage_suricata" == true || "$manage_suricata" == false ]] || die "PROXY_SENTINEL_MANAGE_SURICATA must be true or false"
  [[ "$manage_zeek" == true || "$manage_zeek" == false ]] || die "PROXY_SENTINEL_MANAGE_ZEEK must be true or false"
  [[ "$zeek_capture_mode" == "dhcp" || "$zeek_capture_mode" == "full" ]] || die "PROXY_SENTINEL_ZEEK_CAPTURE_MODE must be dhcp or full"
  [[ "$manage_device_signals" == true || "$manage_device_signals" == false ]] || die "PROXY_SENTINEL_MANAGE_DEVICE_SIGNALS must be true or false"
  [[ "$manage_handshake_signals" == true || "$manage_handshake_signals" == false ]] || die "PROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS must be true or false"
  [[ "$ingest_enabled" == true || "$ingest_enabled" == false ]] || die "PROXY_SENTINEL_INGEST_ENABLED must be true or false"
  [[ "$offline_install" == true || "$offline_install" == false ]] || die "PROXY_SENTINEL_OFFLINE must be true or false"
  [[ "$sensor_id" =~ ^[A-Za-z0-9._-]+$ && "$interface" =~ ^[A-Za-z0-9._:,-]+$ ]] || die "unsafe sensor or interface value"
	[[ "$device_signal_bucket" =~ ^[1-9][0-9]*s$ ]] || die "PROXY_SENTINEL_DEVICE_SIGNAL_BUCKET must be a positive second duration"
	[[ "$handshake_signal_bucket" =~ ^[1-9][0-9]*s$ ]] || die "PROXY_SENTINEL_HANDSHAKE_SIGNAL_BUCKET must be a positive second duration"
	[[ "$handshake_bucket_limit" =~ ^[1-9][0-9]*$ ]] || die "PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT must be a positive integer"
	if [[ -n "$fingerprint_bundle_path" ]]; then
		[[ "$fingerprint_bundle_path" =~ ^/[A-Za-z0-9._/:+-]+$ && -r "$fingerprint_bundle_path" ]] || die "PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE must be a readable safe absolute file"
	fi
	[[ -z "$collector_instance_id" || "$collector_instance_id" =~ ^[A-Za-z0-9._-]+$ ]] || die "unsafe PROXY_SENTINEL_COLLECTOR_INSTANCE_ID"
	if [[ -n "$capture_scope_path" ]]; then
		[[ "$capture_scope_path" =~ ^/[A-Za-z0-9._/:+-]+$ && -f "$capture_scope_path" ]] || die "PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG must be a readable safe absolute file"
		[[ -n "$collector_instance_id" ]] || die "PROXY_SENTINEL_COLLECTOR_INSTANCE_ID is required with a capture scope"
		ingest_source_args+=" --capture-scope-config $capture_scope_path --collector-instance-id $collector_instance_id"
	fi
  [[ "$control_addr" =~ ^[A-Za-z0-9.:-]+$ ]] || die "unsafe control address"
  [[ "$eve_path" =~ ^/[A-Za-z0-9._/:+-]+$ ]] || die "PROXY_SENTINEL_EVE_PATH must be a safe absolute path"
  append_ingest_source PROXY_SENTINEL_ZEEK_DHCP_PATH --zeek-dhcp
  append_ingest_source PROXY_SENTINEL_ZEEK_SOFTWARE_PATH --zeek-software
  append_ingest_source PROXY_SENTINEL_ZEEK_MDNS_PATH --zeek-mdns
  append_ingest_source PROXY_SENTINEL_ZEEK_NBNS_PATH --zeek-nbns
  append_ingest_source PROXY_SENTINEL_ZEEK_LLMNR_PATH --zeek-llmnr
  append_ingest_source PROXY_SENTINEL_ZEEK_TTL_PATH --zeek-ttl
  append_ingest_source PROXY_SENTINEL_ZEEK_CONN_PATH --zeek-conn
  append_ingest_source PROXY_SENTINEL_ZEEK_DNS_PATH --zeek-dns
  append_ingest_source PROXY_SENTINEL_ZEEK_HTTP_PATH --zeek-http
  append_ingest_source PROXY_SENTINEL_ZEEK_HTTP_DEVICE_PATH --zeek-http-device
  append_ingest_source PROXY_SENTINEL_ZEEK_SSL_PATH --zeek-ssl
  append_ingest_source PROXY_SENTINEL_ZEEK_X509_PATH --zeek-x509
  append_ingest_source PROXY_SENTINEL_ZEEK_LLDP_PATH --zeek-lldp
  append_ingest_source PROXY_SENTINEL_ZEEK_SSDP_PATH --zeek-ssdp
  append_ingest_source PROXY_SENTINEL_ZEEK_SNMP_PATH --zeek-snmp
  if [[ "$manage_device_signals" == true ]]; then
    PROXY_SENTINEL_DEVICE_SIGNAL_PATH="$device_signal_path"
    export PROXY_SENTINEL_DEVICE_SIGNAL_PATH
    append_ingest_source PROXY_SENTINEL_DEVICE_SIGNAL_PATH --device-signals
  fi
  if [[ "$manage_handshake_signals" == true ]]; then
    PROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH="$handshake_signal_path"
    export PROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH
    append_ingest_source PROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH --handshake-signals
  fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_DHCP_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-dhcp $PROXY_SENTINEL_ZEEK_DHCP_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_SOFTWARE_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-software $PROXY_SENTINEL_ZEEK_SOFTWARE_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_CONN_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-conn $PROXY_SENTINEL_ZEEK_CONN_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_DNS_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-dns $PROXY_SENTINEL_ZEEK_DNS_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_HTTP_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-http $PROXY_SENTINEL_ZEEK_HTTP_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_HTTP_DEVICE_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-http-device $PROXY_SENTINEL_ZEEK_HTTP_DEVICE_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_SSL_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-ssl $PROXY_SENTINEL_ZEEK_SSL_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_X509_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-x509 $PROXY_SENTINEL_ZEEK_X509_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_LLDP_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-lldp $PROXY_SENTINEL_ZEEK_LLDP_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_SSDP_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-ssdp $PROXY_SENTINEL_ZEEK_SSDP_PATH"; fi
  if [[ -n "${PROXY_SENTINEL_ZEEK_SNMP_PATH:-}" ]]; then shadow_zeek_args+=" --zeek-snmp $PROXY_SENTINEL_ZEEK_SNMP_PATH"; fi
  (cd "$(dirname "$archive")" && sha256sum -c "$(basename "$checksum")")
  tar -tzf "$archive" >/dev/null
  [[ ! -e "$release_dir" && ! -e "$stage_dir" ]] || die "release version already exists: $version"
  local free_kb database_kb minimum_kb
  if [[ -e "$root" ]]; then
    free_kb="$(df -Pk "$root" | awk 'NR==2 {print $4}')"
  else
    free_kb="$(df -Pk /opt | awk 'NR==2 {print $4}')"
  fi
  database_kb=0
  if [[ "$skip_backup" != true && -d "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}" ]]; then database_kb="$({ du -sk "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}" 2>/dev/null || true; } | awk 'NR==1 {print $1}')"; fi
  database_kb="${database_kb:-0}"
  minimum_kb="${PROXY_SENTINEL_MIN_FREE_KB:-5242880}"
  (( free_kb > minimum_kb + database_kb )) || die "insufficient disk: free=${free_kb}KB required>$((minimum_kb + database_kb))KB"
  local postgres_port="${POSTGRES_HOST_PORT:-25432}" clickhouse_port="${CLICKHOUSE_HTTP_HOST_PORT:-28123}" control_port="${control_addr##*:}"
  if ss -ltnH "sport = :$postgres_port" | grep -q . && ! docker ps --format '{{.Names}}' | grep -qx proxy-sentinel-postgres; then die "PostgreSQL port $postgres_port is occupied"; fi
  if ss -ltnH "sport = :$clickhouse_port" | grep -q . && ! docker ps --format '{{.Names}}' | grep -qx proxy-sentinel-clickhouse; then die "ClickHouse port $clickhouse_port is occupied"; fi
  if ss -ltnH "sport = :$control_port" | grep -q . &&
     ! systemctl is-active --quiet proxy-sentinel-control-plane.service &&
     ! systemctl is-active --quiet proxy-sentinel-control-plane-eventbus.service; then
    die "control-plane port $control_port is occupied"
  fi
}

has_compose() {
  docker compose version >/dev/null 2>&1
}

storage_replacement_allowed() {
  # A missing current release is a fresh or incomplete installation. Once an
  # application is serving, never replace storage as a side effect of an
  # upgrade while its ready check is already failing.
  [[ ! -e "$root/current" && ! -L "$root/current" ]] && return 0
  curl -fsS --max-time 3 "$health_url" >/dev/null 2>&1 ||
    die "refusing storage container replacement while $health_url is not ready"
}

start_storage_direct() {
  local container
  log "Docker Compose v2 is unavailable; using the compatible single-host Docker runtime"
  mkdir -p "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/postgres" \
    "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/data" \
    "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/logs"
  # A running container on the pinned image is kept: recreating it is never
  # needed for an application upgrade, and "docker rm -f" kills PostgreSQL
  # without a checkpoint, forcing crash recovery that on large databases
  # outlasts the health wait. Replacement stops the server cleanly first.
  local postgres_keep=false clickhouse_keep=false
  storage_container_current proxy-sentinel-postgres "$POSTGRES_IMAGE" && postgres_keep=true
  storage_container_current proxy-sentinel-clickhouse "$CLICKHOUSE_IMAGE" && clickhouse_keep=true
  if [[ "$postgres_keep" == true && "$clickhouse_keep" == true ]]; then
    log "storage containers already run the pinned images; keeping them"
    return
  fi
  storage_replacement_allowed
  for container in proxy-sentinel-postgres proxy-sentinel-clickhouse; do
    [[ "$container" == proxy-sentinel-postgres && "$postgres_keep" == true ]] && continue
    [[ "$container" == proxy-sentinel-clickhouse && "$clickhouse_keep" == true ]] && continue
    if docker inspect "$container" >/dev/null 2>&1; then
      log "replacing $container after a clean stop"
      docker stop --time 300 "$container" >/dev/null 2>&1 || true
      docker rm "$container" >/dev/null
    fi
  done
  if [[ "$postgres_keep" != true ]]; then
  local -a postgres_memory_args=(--memory "${POSTGRES_MEMORY:-3g}")
  if [[ -n "${POSTGRES_MEMORY_SWAP:-}" ]]; then
    postgres_memory_args+=(--memory-swap "$POSTGRES_MEMORY_SWAP")
  fi
  docker run -d --name proxy-sentinel-postgres --restart unless-stopped \
    --log-driver json-file --log-opt max-size=20m --log-opt max-file=5 \
    --cpus "${POSTGRES_CPUS:-2.0}" "${postgres_memory_args[@]}" \
    -e POSTGRES_DB -e POSTGRES_USER -e POSTGRES_PASSWORD -e PGDATA=/var/lib/postgresql/data/pgdata \
    -p "127.0.0.1:${POSTGRES_HOST_PORT:-25432}:5432" \
    -v "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/postgres:/var/lib/postgresql" \
    --health-cmd='pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' --health-interval=10s --health-timeout=5s --health-retries=12 \
    "$POSTGRES_IMAGE" \
    postgres -c "shared_buffers=${POSTGRES_SHARED_BUFFERS:-3GB}" -c "effective_cache_size=${POSTGRES_EFFECTIVE_CACHE_SIZE:-12GB}" >/dev/null
  fi
  if [[ "$clickhouse_keep" != true ]]; then
  docker run -d --name proxy-sentinel-clickhouse --restart unless-stopped \
    --log-driver json-file --log-opt max-size=20m --log-opt max-file=5 \
    --cpus "${CLICKHOUSE_CPUS:-8.0}" --memory "${CLICKHOUSE_MEMORY:-12g}" \
    -e CLICKHOUSE_DB -e CLICKHOUSE_USER -e CLICKHOUSE_PASSWORD -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
    -p "127.0.0.1:${CLICKHOUSE_HTTP_HOST_PORT:-28123}:8123" \
    -p "127.0.0.1:${CLICKHOUSE_NATIVE_HOST_PORT:-29000}:9000" \
    -v "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/data:/var/lib/clickhouse" \
    -v "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/logs:/var/log/clickhouse-server" \
    -v "${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/config.d/production-system-logs.xml:/etc/clickhouse-server/config.d/production-system-logs.xml:ro" \
    --ulimit nofile=262144:262144 \
    --health-cmd='clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "SELECT 1"' \
    --health-interval=10s --health-timeout=5s --health-retries=18 \
    "$CLICKHOUSE_IMAGE" >/dev/null
  fi
}

storage_container_current() {
  local container="$1" image="$2" running configured
  running="$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || true)"
  configured="$(docker inspect -f '{{.Config.Image}}' "$container" 2>/dev/null || true)"
  [[ "$running" == true && "$configured" == "$image" ]]
}

install_clickhouse_system_log_policy() {
  local dir="${PROXY_SENTINEL_DATA_DIR:-$root/data/db}/clickhouse/config.d"
  mkdir -p "$dir"
  # System-log policy ships with the release. A running container on the pinned image is
  # kept, so it picks the policy up when it is next recreated, never by a forced restart.
  # A separate marker records the post-recovery decision to enable query_log TTL;
  # old host XML alone cannot authorize it because 184 previously staged that TTL.
  python3 "$stage_dir/scripts/converge-clickhouse-system-logs.py" \
    --materialize-staged-policy --apply \
    --base-policy "$stage_dir/deploy/clickhouse/production-system-logs.xml" \
    --query-log-template "$stage_dir/deploy/clickhouse/production-query-log-retention.xml" \
    --policy-file "$dir/production-system-logs.xml"
}

start_storage() {
  install_clickhouse_system_log_policy
  if has_compose; then
    docker compose --env-file "$runtime_env" -f "$stage_dir/deploy/compose/storage.yml" config --quiet
    # The policy file is staged on the host, but adding its bind mount to an
    # existing container would recreate ClickHouse during an application
    # upgrade. Keep already-running pinned storage and activate the mount in a
    # separate, healthy maintenance window.
    if storage_container_current proxy-sentinel-postgres "$POSTGRES_IMAGE" &&
      storage_container_current proxy-sentinel-clickhouse "$CLICKHOUSE_IMAGE"; then
      log "storage containers already run pinned images; keeping them (ClickHouse log policy activation deferred)"
      return
    fi
    storage_replacement_allowed
    docker compose --env-file "$runtime_env" -f "$stage_dir/deploy/compose/storage.yml" up -d
  else
    start_storage_direct
  fi
}

pull_images() {
  if [[ "$offline_install" == true ]]; then
    log "verifying storage images loaded from the offline bundle"
    local actual_id
    actual_id="$(docker image inspect "$POSTGRES_IMAGE" --format '{{.Id}}' 2>/dev/null)" || die "offline PostgreSQL image is missing: $POSTGRES_IMAGE"
    [[ "$actual_id" == "$POSTGRES_IMAGE_ID" ]] || die "offline PostgreSQL image ID mismatch: expected=$POSTGRES_IMAGE_ID actual=$actual_id"
    actual_id="$(docker image inspect "$CLICKHOUSE_IMAGE" --format '{{.Id}}' 2>/dev/null)" || die "offline ClickHouse image is missing: $CLICKHOUSE_IMAGE"
    [[ "$actual_id" == "$CLICKHOUSE_IMAGE_ID" ]] || die "offline ClickHouse image ID mismatch: expected=$CLICKHOUSE_IMAGE_ID actual=$actual_id"
    return
  fi
  log "authenticating and verifying immutable storage images"
  if [[ -n "${CODING_REGISTRY_USERNAME:-}" && -n "${CODING_REGISTRY_PASSWORD:-}" && "$CODING_REGISTRY_USERNAME$CODING_REGISTRY_PASSWORD" != *replace-* ]]; then
    printf '%s' "$CODING_REGISTRY_PASSWORD" | docker login "${CODING_REGISTRY:-srun-docker.pkg.coding.net}" --username "$CODING_REGISTRY_USERNAME" --password-stdin >/dev/null
  fi
  for image in "$POSTGRES_IMAGE" "$CLICKHOUSE_IMAGE"; do
    docker pull "$image" >/dev/null
    local digest="${image##*@}"
    docker image inspect "$image" --format '{{join .RepoDigests "\n"}}' | grep -Fq "@$digest" || die "pulled image digest mismatch: $image"
  done
}

wait_storage() {
  for container in proxy-sentinel-postgres proxy-sentinel-clickhouse; do
    # Crash or archive recovery of a large PostgreSQL cluster can take several
    # minutes before it accepts connections.
    for _ in $(seq 1 "${PROXY_SENTINEL_STORAGE_HEALTH_WAIT_STEPS:-450}"); do
      status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || true)"
      [[ "$status" == healthy || "$status" == running ]] && break
      sleep 2
    done
    status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || true)"
    [[ "$status" == healthy || "$status" == running ]] || die "$container failed to become healthy"
  done
}

mkdir -p "$root/config"
exec 9>"$root/config/application-upgrade.lock"
flock -n 9 || die "another installation or application upgrade is running"
preflight
pull_images
if [[ "$preflight_only" == true ]]; then
  log "preflight completed; current release was not modified"
  exit 0
fi
mkdir -p "$root/releases" "$root/config" "$root/data/device-fingerprints" "$root/data/device-signals" "$root/data/applications" "$root/backups"
chmod 0700 "$root/config" "$root/backups"
mkdir "$stage_dir"
paused_writers=()
restore_writers() {
  local unit
  for unit in ${paused_writers[@]+"${paused_writers[@]}"}; do
    systemctl start "$unit" || log "failed to restore writer $unit"
  done
  paused_writers=()
}
trap 'restore_writers; rm -rf "$stage_dir"' EXIT
tar -C "$stage_dir" -xzf "$archive"
(cd "$stage_dir" && sha256sum -c SHA256SUMS >/dev/null)
python3 "$stage_dir/scripts/verify-service-expectations.py" --root "$root"
chmod 0755 "$stage_dir/bin/proxy-sentinel" "$stage_dir/scripts/proxy-sentinelctl"

had_storage=false
if docker inspect proxy-sentinel-postgres proxy-sentinel-clickhouse >/dev/null 2>&1; then had_storage=true; fi
if [[ "$had_storage" == true && "$skip_backup" == true ]]; then
  log "skipping logical database backup as requested; migrations are forward-only and cannot be undone"
elif [[ "$had_storage" == true ]]; then
  log "creating logical database backup before migration"
  PROXY_SENTINEL_ROOT="$root" PROXY_SENTINEL_ENV_FILE="$env_file" PROXY_SENTINEL_COMPOSE_FILE="$stage_dir/deploy/compose/storage.yml" "$stage_dir/scripts/proxy-sentinelctl" backup >/dev/null
fi

if [[ "$auto_configure_shared_observation" == true && ( "$manage_device_signals" == true || "$manage_handshake_signals" == true ) && -f "$stage_dir/scripts/configure-shared-observation.py" ]]; then
  # 统一标准单机 A 链路：自动生成规范 capture-scope.json；若存在 4K 认证源配置，
  # 同步自动生成 shared-access-sources.json 并默认启用实时共享归因定性引擎。
  _shared_cfg_args=(
    --root "$root"
    --sensor-id "$sensor_id"
    --interface "$interface"
    --access-domain "$access_domain"
    --print-env
  )
  [[ -n "$campus_id" ]] && _shared_cfg_args+=(--campus-id "$campus_id")
  [[ -n "$collector_instance_id" ]] && _shared_cfg_args+=(--collector-instance-id "$collector_instance_id")
  [[ -n "$capture_scope_path" ]] && _shared_cfg_args+=(--capture-scope-path "$capture_scope_path")
  [[ -n "$shared_access_config_path" ]] && _shared_cfg_args+=(--shared-access-config-path "$shared_access_config_path")
  [[ -n "${PROXY_SENTINEL_IDENTITY_SOURCES_CONFIG:-}" ]] && _shared_cfg_args+=(--identity-sources-path "$PROXY_SENTINEL_IDENTITY_SOURCES_CONFIG")
  [[ -n "${PROXY_SENTINEL_IDENTITY_HEALTH_BRIDGE_ID:-}" ]] && _shared_cfg_args+=(--health-bridge-id "$PROXY_SENTINEL_IDENTITY_HEALTH_BRIDGE_ID")
  _generated_env="$(python3 "$stage_dir/scripts/configure-shared-observation.py" "${_shared_cfg_args[@]}")"
  _explicit_shared_enabled="$shared_observation_enabled"
  eval "$_generated_env"
  capture_scope_path="${PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG:-$capture_scope_path}"
  collector_instance_id="${PROXY_SENTINEL_COLLECTOR_INSTANCE_ID:-$collector_instance_id}"
  campus_id="${PROXY_SENTINEL_CAMPUS_ID:-$campus_id}"
  access_domain="${PROXY_SENTINEL_ACCESS_DOMAIN:-$access_domain}"
  shared_access_config_path="${PROXY_SENTINEL_SHARED_ACCESS_CONFIG:-$shared_access_config_path}"
  if [[ -n "$_explicit_shared_enabled" ]]; then
    shared_observation_enabled="$_explicit_shared_enabled"
  else
    shared_observation_enabled="${PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED:-false}"
  fi
  if [[ -n "$capture_scope_path" && -n "$collector_instance_id" && "$ingest_source_args" != *"--capture-scope-config"* ]]; then
    ingest_source_args+=" --capture-scope-config $capture_scope_path --collector-instance-id $collector_instance_id"
  fi
fi
if [[ "$manage_router_prober" == true && -n "$capture_scope_path" ]]; then
  if [[ "$ingest_source_args" != *"--router-probe-signals"* ]]; then
    ingest_source_args+=" --router-probe-signals $router_probe_signal_path"
  fi
fi

grep -Ev '^(CODING_REGISTRY_(USERNAME|PASSWORD)|POSTGRES_(IMAGE|CPUS|MEMORY|SHARED_BUFFERS|EFFECTIVE_CACHE_SIZE)|CLICKHOUSE_(IMAGE|CPUS|MEMORY)|PROXY_SENTINEL_(IDENTITY_INGEST_KEY|ACTION_MASTER_KEY|SENSOR_ID|MIRROR_INTERFACE|CONTROL_ADDR|READ_ONLY|LICENSE_ENFORCE|LICENSE_ONLINE_CHECK|MANAGE_SURICATA|MANAGE_ZEEK|ZEEK_CAPTURE_MODE|MANAGE_DEVICE_SIGNALS|MANAGE_HANDSHAKE_SIGNALS|INGEST_ENABLED|EVE_PATH|ZEEK_LOG_DIR|DEVICE_SIGNAL_PATH|HANDSHAKE_SIGNAL_PATH|HANDSHAKE_SIGNAL_BUCKET|HANDSHAKE_BUCKET_LIMIT|DEVICE_FINGERPRINT_BUNDLE|CAPTURE_SCOPE_CONFIG|COLLECTOR_INSTANCE_ID|SHARED_ACCESS_CONFIG|SHARED_OBSERVATION_ENABLED|CAMPUS_ID|ACCESS_DOMAIN|OFFLINE|RESOURCE_PROFILE))=' "$env_file" > "$root/config/runtime.env.next"
printf "POSTGRES_IMAGE='%s'\nCLICKHOUSE_IMAGE='%s'\nPOSTGRES_CPUS='%s'\nPOSTGRES_MEMORY='%s'\nPOSTGRES_SHARED_BUFFERS='%s'\nPOSTGRES_EFFECTIVE_CACHE_SIZE='%s'\nCLICKHOUSE_CPUS='%s'\nCLICKHOUSE_MEMORY='%s'\nPROXY_SENTINEL_RESOURCE_PROFILE='%s'\nPROXY_SENTINEL_IDENTITY_INGEST_KEY='%s'\nPROXY_SENTINEL_ACTION_MASTER_KEY='%s'\nPROXY_SENTINEL_SENSOR_ID='%s'\nPROXY_SENTINEL_MIRROR_INTERFACE='%s'\nPROXY_SENTINEL_CONTROL_ADDR='%s'\nPROXY_SENTINEL_READ_ONLY='%s'\nPROXY_SENTINEL_LICENSE_ENFORCE='%s'\nPROXY_SENTINEL_LICENSE_ONLINE_CHECK='%s'\nPROXY_SENTINEL_MANAGE_SURICATA='%s'\nPROXY_SENTINEL_MANAGE_ZEEK='%s'\nPROXY_SENTINEL_ZEEK_CAPTURE_MODE='%s'\nPROXY_SENTINEL_MANAGE_DEVICE_SIGNALS='%s'\nPROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS='%s'\nPROXY_SENTINEL_INGEST_ENABLED='%s'\nPROXY_SENTINEL_EVE_PATH='%s'\nPROXY_SENTINEL_ZEEK_LOG_DIR='%s'\nPROXY_SENTINEL_DEVICE_SIGNAL_PATH='%s'\nPROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH='%s'\nPROXY_SENTINEL_HANDSHAKE_SIGNAL_BUCKET='%s'\nPROXY_SENTINEL_OFFLINE='%s'\n" \
  "$POSTGRES_IMAGE" "$CLICKHOUSE_IMAGE" "${POSTGRES_CPUS:-2.0}" "${POSTGRES_MEMORY:-6g}" "${POSTGRES_SHARED_BUFFERS:-3GB}" "${POSTGRES_EFFECTIVE_CACHE_SIZE:-12GB}" "${CLICKHOUSE_CPUS:-8.0}" "${CLICKHOUSE_MEMORY:-12g}" "${PROXY_SENTINEL_EFFECTIVE_RESOURCE_PROFILE:-${resource_size:-auto}}" \
  "$PROXY_SENTINEL_IDENTITY_INGEST_KEY" "$PROXY_SENTINEL_ACTION_MASTER_KEY" \
  "$sensor_id" "$interface" "$control_addr" "$read_only" "$license_enforce" "$license_online_check" "$manage_suricata" "$manage_zeek" "$zeek_capture_mode" "$manage_device_signals" "$manage_handshake_signals" "$ingest_enabled" "$eve_path" "$zeek_log_dir" "$device_signal_path" "$handshake_signal_path" "$handshake_signal_bucket" "$offline_install" >> "$root/config/runtime.env.next"
# 仅在托管握手采集或显式配置上限时写入 runtime.env，避免默认值 2000 覆盖站点 systemd drop-in 限流配置。
if [[ "$manage_handshake_signals" == true || -n "$handshake_bucket_limit_explicit" ]]; then
  printf "PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT='%s'\n" "$handshake_bucket_limit" >> "$root/config/runtime.env.next"
fi
[[ -n "$campus_id" ]] && printf "PROXY_SENTINEL_CAMPUS_ID='%s'\n" "$campus_id" >> "$root/config/runtime.env.next"
[[ -n "$access_domain" ]] && printf "PROXY_SENTINEL_ACCESS_DOMAIN='%s'\n" "$access_domain" >> "$root/config/runtime.env.next"
[[ -n "$collector_instance_id" ]] && printf "PROXY_SENTINEL_COLLECTOR_INSTANCE_ID='%s'\n" "$collector_instance_id" >> "$root/config/runtime.env.next"
[[ -n "$capture_scope_path" ]] && printf "PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG='%s'\n" "$capture_scope_path" >> "$root/config/runtime.env.next"
[[ -n "$shared_access_config_path" ]] && printf "PROXY_SENTINEL_SHARED_ACCESS_CONFIG='%s'\n" "$shared_access_config_path" >> "$root/config/runtime.env.next"
[[ -n "$shared_observation_enabled" ]] && printf "PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED='%s'\n" "$shared_observation_enabled" >> "$root/config/runtime.env.next"
chmod 0600 "$root/config/runtime.env.next"
mv -f "$root/config/runtime.env.next" "$runtime_env"

log "starting digest-pinned PostgreSQL and ClickHouse"
start_storage
wait_storage

if [[ "$quiesce_writers" == true ]]; then
  for unit in proxy-sentinel-ncu-identity-sync.service proxy-sentinel-ingest.service proxy-sentinel-identity-materializer.service proxy-sentinel-ncu-identity-materializer.service proxy-sentinel-recognition-materializer.service proxy-sentinel-passive-discovery.service proxy-sentinel-discovery.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service; do
    if systemctl is-active --quiet "$unit"; then paused_writers+=("$unit"); fi
  done
  if (( ${#paused_writers[@]} > 0 )); then systemctl stop "${paused_writers[@]}"; fi
fi
log "applying forward-compatible migrations before application switch"
PROXY_SENTINEL_STORAGE_MODE=db "$stage_dir/bin/proxy-sentinel" migrate \
  --postgres-dir "$stage_dir/migrations/postgres" \
  --clickhouse-dir "$stage_dir/migrations/clickhouse" \
  --timeout "${PROXY_SENTINEL_MIGRATION_TIMEOUT:-2h}" >/dev/null
restore_writers
completed_backfills="$(docker exec proxy-sentinel-postgres sh -c 'psql -Atq -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT count(*) FROM application_read_model_backfills WHERE status='"'"'completed'"'"' AND name IN ('"'"'latest-observations-v1'"'"','"'"'normalized-event-features-v1'"'"','"'"'activity-chart-buckets-v2'"'"','"'"'application-observation-buckets-v2'"'"')"')"
if [[ "${PROXY_SENTINEL_RUN_LEGACY_BACKFILL:-false}" == true && "$completed_backfills" != 4 ]]; then
  log "preparing historical statistics read models"
  PROXY_SENTINEL_STORAGE_MODE=db "$stage_dir/bin/proxy-sentinel" migrate \
    --postgres-dir "$stage_dir/migrations/postgres" \
    --clickhouse-dir "$stage_dir/migrations/clickhouse" \
    --backfill-application-read-model \
    --timeout "${PROXY_SENTINEL_MIGRATION_TIMEOUT:-2h}" >/dev/null
elif [[ "$completed_backfills" == 4 ]]; then
  log "historical statistics read models are already complete; skipping synchronous backfill"
else
  log "legacy historical backfill is disabled; bounded v3 models start at cutover"
fi

admin_count="$(docker exec proxy-sentinel-postgres sh -c 'psql -Atq -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT count(*) FROM local_users"')"
if [[ "$admin_count" == 0 ]]; then
  [[ -r "$admin_secret" ]] || die "initial administrator secret was not provided"
  admin_password="$(head -n 1 "$admin_secret")"
  [[ ${#admin_password} -ge 12 ]] || die "initial administrator password must be at least 12 characters"
  PROXY_SENTINEL_ADMIN_PASSWORD="$admin_password" "$stage_dir/bin/proxy-sentinel" control-plane bootstrap-admin --username "${PROXY_SENTINEL_ADMIN_USERNAME:-admin}" --name "${PROXY_SENTINEL_ADMIN_DISPLAY_NAME:-系统管理员}" >/dev/null
  if [[ -n "${PROXY_SENTINEL_INITIAL_ADMIN_FILE:-}" && ! -e "$PROXY_SENTINEL_INITIAL_ADMIN_FILE" ]]; then
    mkdir -p "$(dirname "$PROXY_SENTINEL_INITIAL_ADMIN_FILE")"
    (umask 077 && printf 'username=%s\npassword=%s\n' "${PROXY_SENTINEL_ADMIN_USERNAME:-admin}" "$admin_password" > "$PROXY_SENTINEL_INITIAL_ADMIN_FILE")
    chmod 0600 "$PROXY_SENTINEL_INITIAL_ADMIN_FILE"
  fi
  unset admin_password PROXY_SENTINEL_ADMIN_PASSWORD
fi
rm -f "$admin_secret" 2>/dev/null || true

if [[ "$prepare_only" == true ]]; then
  mkdir -p "$root/prepared"
  [[ ! -e "$root/prepared/$version" ]] || die "prepared version already exists"
  mv "$stage_dir" "$root/prepared/$version"
  trap - EXIT
  log "schema and candidate prepared at $root/prepared/$version; current application was not switched"
  exit 0
fi
mv "$stage_dir" "$release_dir"
trap - EXIT
cat > "$release_dir/deployment-manifest.json" <<EOF
{"version":"$version","installed_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","postgres_image":"$POSTGRES_IMAGE","postgres_version":"${POSTGRES_IMAGE_VERSION:-unknown}","clickhouse_image":"$CLICKHOUSE_IMAGE","clickhouse_version":"${CLICKHOUSE_IMAGE_VERSION:-unknown}"}
EOF

unit_backup="$(mktemp -d /tmp/proxy-sentinel-units.XXXXXX)"
old_target="$(readlink -f "$root/current" 2>/dev/null || true)"
if [[ "$old_target" == "$root/current" || "$old_target" != "$root/releases/"* || ! -d "$old_target" ]]; then
  old_target=""
fi
for unit in proxy-sentinel-control-plane.service proxy-sentinel-ingest.service proxy-sentinel-risk-materializer.service proxy-sentinel-device-signal.service proxy-sentinel-handshake-signal.service proxy-sentinel-shadow.service proxy-sentinel-shadow.timer proxy-sentinel-suricata.service proxy-sentinel-zeek.service proxy-sentinel-zeek-cleanup.service proxy-sentinel-zeek-cleanup.timer proxy-sentinel-logrotate.service proxy-sentinel-logrotate.timer proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service proxy-sentinel-proxy-source-refresh.service proxy-sentinel-proxy-source-refresh.timer; do
  [[ -f "/etc/systemd/system/$unit" ]] && cp -a "/etc/systemd/system/$unit" "$unit_backup/$unit"
done
site_units=()
for unit in proxy-sentinel-suricata.service proxy-sentinel-zeek.service proxy-sentinel-device-signal.service proxy-sentinel-handshake-signal.service proxy-sentinel-ingest.service; do
  if systemctl is-active --quiet "$unit" 2>/dev/null && ! grep -qxF '# Managed by proxy-sentinel install-openeuler.sh' "/etc/systemd/system/$unit" 2>/dev/null; then
    site_units+=("$unit")
  fi
done
rollback_install() {
  log "health check failed; rolling application and systemd units back"
  systemctl stop proxy-sentinel-control-plane.service proxy-sentinel-ingest.service proxy-sentinel-risk-materializer.service \
    proxy-sentinel-device-signal.service proxy-sentinel-handshake-signal.service proxy-sentinel-suricata.service proxy-sentinel-zeek.service proxy-sentinel-zeek-cleanup.timer proxy-sentinel-zeek-cleanup.service \
    proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service \
    proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service proxy-sentinel-proxy-source-refresh.timer proxy-sentinel-proxy-source-refresh.service >/dev/null 2>&1 || true
  if [[ -n "$old_target" ]]; then ln -sfn "$old_target" "$root/current.next"; mv -Tf "$root/current.next" "$root/current"; else rm -f "$root/current"; fi
  for unit in proxy-sentinel-control-plane.service proxy-sentinel-ingest.service proxy-sentinel-risk-materializer.service proxy-sentinel-device-signal.service proxy-sentinel-handshake-signal.service proxy-sentinel-shadow.service proxy-sentinel-shadow.timer proxy-sentinel-suricata.service proxy-sentinel-zeek.service proxy-sentinel-zeek-cleanup.service proxy-sentinel-zeek-cleanup.timer proxy-sentinel-logrotate.service proxy-sentinel-logrotate.timer proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service proxy-sentinel-proxy-source-refresh.service proxy-sentinel-proxy-source-refresh.timer; do
    if [[ -f "$unit_backup/$unit" ]]; then cp -a "$unit_backup/$unit" "/etc/systemd/system/$unit"; else rm -f "/etc/systemd/system/$unit"; fi
  done
  systemctl daemon-reload
  if [[ "$manage_suricata" == true ]]; then systemctl start proxy-sentinel-suricata.service proxy-sentinel-logrotate.timer >/dev/null 2>&1 || true; fi
  if [[ "$manage_zeek" == true ]]; then systemctl start proxy-sentinel-zeek.service >/dev/null 2>&1 || true; fi
  if [[ "$manage_device_signals" == true ]]; then systemctl start proxy-sentinel-device-signal.service >/dev/null 2>&1 || true; fi
  if [[ "$manage_handshake_signals" == true ]]; then systemctl start proxy-sentinel-handshake-signal.service >/dev/null 2>&1 || true; fi
  if [[ "$ingest_enabled" == true ]]; then systemctl restart proxy-sentinel-ingest.service >/dev/null 2>&1 || true; fi
  for unit in ${site_units[@]+"${site_units[@]}"}; do systemctl start "$unit" >/dev/null 2>&1 || true; done
  systemctl start proxy-sentinel-risk-materializer.service proxy-sentinel-shadow.timer >/dev/null 2>&1 || true
  # The stop above also took the projection workers down. Restarting only the
  # control plane leaves the read model, recognition, inventory, identity and
  # application layers silently disabled after a rollback, so bring every enabled
  # worker back and clear the failed state left by a SIGKILL timeout.
  for unit in proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service; do
    systemctl is-enabled --quiet "$unit" 2>/dev/null || continue
    systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    systemctl restart "$unit" >/dev/null 2>&1 || log "failed to restore $unit after rollback"
  done
  systemctl restart proxy-sentinel-control-plane.service >/dev/null 2>&1 || true
}
trap rollback_install ERR

if [[ -n "$old_target" ]]; then ln -sfn "$old_target" "$root/previous.next"; mv -Tf "$root/previous.next" "$root/previous"; fi
ln -sfn "$release_dir" "$root/current.next"
mv -Tf "$root/current.next" "$root/current"

cat > /etc/systemd/system/proxy-sentinel-control-plane.service <<EOF
[Unit]
Description=Proxy Sentinel production control plane
After=network-online.target docker.service
Wants=network-online.target docker.service
[Service]
Type=simple
WorkingDirectory=$root/current
EnvironmentFile=$runtime_env
EnvironmentFile=-$root/config/proxy-source.env
Environment=PROXY_SENTINEL_ACTIVITY_READ_MODEL_V3=true
ExecStart=$root/current/bin/proxy-sentinel control-plane serve --addr $control_addr --shadow-dir $root/data/shadow --sensor-id $sensor_id --frontend-dir $root/current/frontend/dist --storage-mode db --read-only=$read_only --applications-dir $root/data/applications --device-fingerprint-dir $root/data/device-fingerprints --device-fingerprint-auto-update=false --postgres-migrations-dir $root/current/migrations/postgres
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EOF

for unit in proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service proxy-sentinel-proxy-source-refresh.service proxy-sentinel-proxy-source-refresh.timer; do
  sed "s#/opt/proxy-sentinel#$root#g" "$release_dir/deploy/systemd/$unit" > "/etc/systemd/system/$unit"
done

if [[ "$ingest_enabled" == true ]]; then
  mkdir -p "$(dirname "$eve_path")"
  [[ -e "$eve_path" ]] || install -m 0640 /dev/null "$eve_path"
  cat > /etc/systemd/system/proxy-sentinel-ingest.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel realtime normalized-event ingest
After=network-online.target docker.service proxy-sentinel-suricata.service proxy-sentinel-zeek.service proxy-sentinel-device-signal.service proxy-sentinel-handshake-signal.service
Wants=network-online.target docker.service
[Service]
Type=simple
WorkingDirectory=$root/current
EnvironmentFile=$runtime_env
EnvironmentFile=-$root/config/proxy-source.env
# Per-event id lookups scanned the whole normalized_events table (no time-ordered
# sort key) and capped ingest throughput. The table already keeps a ClickHouse
# block deduplication window, so replayed blocks are dropped without the scan.
Environment=PROXY_SENTINEL_EVENT_ID_IDEMPOTENCY=clickhouse
ExecStart=$root/current/bin/proxy-sentinel ingest run --sensor-id $sensor_id $ingest_source_args --poll-interval ${PROXY_SENTINEL_INGEST_POLL_INTERVAL:-2s} --max-batch-bytes ${PROXY_SENTINEL_INGEST_MAX_BATCH_BYTES:-8388608} --store-timeout ${PROXY_SENTINEL_INGEST_STORE_TIMEOUT:-2m} --heartbeat-interval ${PROXY_SENTINEL_INGEST_HEARTBEAT_INTERVAL:-30s}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$root/data $(dirname "$eve_path")
[Install]
WantedBy=multi-user.target
EOF
fi

cat > /etc/systemd/system/proxy-sentinel-risk-materializer.service <<EOF
[Unit]
Description=Proxy Sentinel one-minute rolling risk materializer
After=network-online.target docker.service proxy-sentinel-ingest.service
Wants=network-online.target docker.service
[Service]
Type=simple
WorkingDirectory=$root/current
EnvironmentFile=$runtime_env
ExecStart=$root/current/bin/proxy-sentinel risk materialize --sensor-id $sensor_id --window 10m --interval 1m --event-limit ${PROXY_SENTINEL_RISK_EVENT_LIMIT:-200000}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
NoNewPrivileges=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/proxy-sentinel-shadow.service <<EOF
[Unit]
Description=Proxy Sentinel shadow risk analysis
After=docker.service
Wants=docker.service
[Service]
Type=oneshot
WorkingDirectory=$root/current
EnvironmentFile=$runtime_env
ExecStart=$root/current/bin/proxy-sentinel shadow run --eve $eve_path$shadow_zeek_args --state $root/data/shadow/state.json --out-dir $root/data/shadow --sensor-id $sensor_id --window 10m --min-level suspicious --limit 50 --retention 168h --storage-mode db
EOF
cat > /etc/systemd/system/proxy-sentinel-shadow.timer <<EOF
[Unit]
Description=Run Proxy Sentinel shadow analysis every 10 minutes
[Timer]
OnActiveSec=2min
OnUnitActiveSec=10min
Persistent=true
Unit=proxy-sentinel-shadow.service
[Install]
WantedBy=timers.target
EOF
systemctl disable --now proxy-sentinel-shadow-evaluation.timer proxy-sentinel-shadow-evaluation.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/proxy-sentinel-shadow-evaluation.timer /etc/systemd/system/proxy-sentinel-shadow-evaluation.service

if [[ "$manage_suricata" == true ]]; then
  command -v suricata >/dev/null || die "Suricata is required when PROXY_SENTINEL_MANAGE_SURICATA=true"
  mkdir -p /var/log/suricata /var/lib/suricata/rules
  [[ -s "$release_dir/assets/suricata/proxy-sentinel.rules" ]] || die "release contains no Suricata rule pack"
  install -m 0644 "$release_dir/assets/suricata/proxy-sentinel.rules" /var/lib/suricata/rules/suricata.rules
  rule_count="$(grep -Ec '^[[:space:]]*(alert|drop|reject|pass)[[:space:]]' /var/lib/suricata/rules/suricata.rules || true)"
  (( rule_count > 0 )) || die "Suricata rule count is zero"
  sed -ri 's/^([[:space:]]*)#[[:space:]]*ja3-fingerprints:[[:space:]].*/\1ja3-fingerprints: yes/' /etc/suricata/suricata.yaml
  # Mirror ports and virtual NICs commonly expose pre-offload packets with an
  # unfinished checksum. Stream checksum rejection would skip rule inspection
  # even though the transmitted frame is valid after NIC offload.
  sed -ri 's/^  checksum-validation:[[:space:]]*yes([[:space:]]*#.*)?$/  checksum-validation: no\1/' /etc/suricata/suricata.yaml
  suricata -T -c /etc/suricata/suricata.yaml >/tmp/proxy-sentinel-suricata-test.log 2>&1 || { cat /tmp/proxy-sentinel-suricata-test.log >&2; die "Suricata configuration or bundled rules failed validation"; }
  suricata_iface_args=""
  IFS=',' read -r -a _suricata_nics <<< "$interface"
  for _nic in "${_suricata_nics[@]}"; do
    [[ -n "$_nic" ]] || continue
    suricata_iface_args+=" -i $_nic"
  done
  cat > /etc/systemd/system/proxy-sentinel-suricata.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel Suricata mirror capture
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
# systemd tracks the foreground process; a separate pid file can survive an
# unclean stop and block every subsequent restart.
ExecStart=$(command -v suricata) -c /etc/suricata/suricata.yaml$suricata_iface_args -l /var/log/suricata
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  systemctl_bin="$(command -v systemctl 2>/dev/null || echo /usr/bin/systemctl)"
  logrotate_bin="$(command -v logrotate 2>/dev/null || echo /usr/sbin/logrotate)"
  cat > /etc/logrotate.d/proxy-sentinel-suricata <<EOF
$eve_path {
  hourly
  size ${PROXY_SENTINEL_EVE_ROTATE_SIZE:-512M}
  rotate ${PROXY_SENTINEL_EVE_ROTATE_COUNT:-8}
  missingok
  compress
  delaycompress
  notifempty
  create 0640 root root
  sharedscripts
  postrotate
    $systemctl_bin kill -s HUP proxy-sentinel-suricata.service >/dev/null 2>&1 || true
  endscript
}
$(dirname "$eve_path")/stats.log $(dirname "$eve_path")/fast.log $(dirname "$eve_path")/suricata.log {
  hourly
  size ${PROXY_SENTINEL_SURICATA_AUX_ROTATE_SIZE:-64M}
  rotate ${PROXY_SENTINEL_SURICATA_AUX_ROTATE_COUNT:-4}
  missingok
  compress
  delaycompress
  notifempty
  create 0640 root root
  sharedscripts
  postrotate
    $systemctl_bin kill -s HUP proxy-sentinel-suricata.service >/dev/null 2>&1 || true
  endscript
}
EOF
  cat > /etc/systemd/system/proxy-sentinel-logrotate.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Rotate Proxy Sentinel Suricata EVE log
[Service]
Type=oneshot
ExecStart=$logrotate_bin --state $root/data/logrotate.state /etc/logrotate.d/proxy-sentinel-suricata /etc/logrotate.d/proxy-sentinel-device-signals
EOF
  cat > /etc/systemd/system/proxy-sentinel-logrotate.timer <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Check Proxy Sentinel EVE rotation hourly
[Timer]
OnCalendar=hourly
Persistent=true
Unit=proxy-sentinel-logrotate.service
[Install]
WantedBy=timers.target
EOF
fi

# Signal sidecars reopen their output path for every bucket, so plain rename
# rotation is safe. Ship their configs and the timer that drives them.
for config in proxy-sentinel-shared-signals proxy-sentinel-flow-syn-signals; do
  sed "s#/opt/proxy-sentinel#$root#g" "$release_dir/deploy/logrotate/$config" > "/etc/logrotate.d/$config"
  chmod 0644 "/etc/logrotate.d/$config"
done
packet_logrotate_dir="$root/config/logrotate"
install -d -m 0755 "$packet_logrotate_dir"
sed "s#/opt/proxy-sentinel#$root#g" "$release_dir/deploy/logrotate/proxy-sentinel-router-signals" > "$packet_logrotate_dir/proxy-sentinel-router-signals"
chmod 0644 "$packet_logrotate_dir/proxy-sentinel-router-signals"
sed -e "s#/opt/proxy-sentinel/data/device-signals/handshake.jsonl#$handshake_signal_path#g" \
    -e "s#/opt/proxy-sentinel#$root#g" \
    "$release_dir/deploy/logrotate/proxy-sentinel-handshake-signals" > "$packet_logrotate_dir/proxy-sentinel-handshake-signals"
chmod 0644 "$packet_logrotate_dir/proxy-sentinel-handshake-signals"
# Move old managed rules and archived copies out of the distribution include.
# Older openEuler logrotate builds can treat suffixes like .pre-retention-* as config.
packet_logrotate_legacy=""
for legacy_rule in /etc/logrotate.d/proxy-sentinel-router-signals /etc/logrotate.d/proxy-sentinel-router-signals.pre-* /etc/logrotate.d/proxy-sentinel-handshake-signals /etc/logrotate.d/proxy-sentinel-handshake-signals.pre-*; do
  [[ -f "$legacy_rule" ]] || continue
  if [[ -z "$packet_logrotate_legacy" ]]; then
    packet_logrotate_legacy="$(mktemp -d "$packet_logrotate_dir/legacy.XXXXXX")"
  fi
  mv -- "$legacy_rule" "$packet_logrotate_legacy/"
done
for unit in proxy-sentinel-shared-logrotate.service proxy-sentinel-shared-logrotate.timer; do
  sed "s#/opt/proxy-sentinel#$root#g" "$release_dir/deploy/systemd/$unit" > "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable proxy-sentinel-shared-logrotate.timer >/dev/null 2>&1 || true
# enable --now leaves an already active timer running with its stale schedule, and
# the reload above would clear the next elapse of a monotonic timer. Restart it so
# the shipped schedule actually takes effect on an in-place upgrade.
systemctl restart proxy-sentinel-shared-logrotate.timer >/dev/null 2>&1 || true

if [[ "$manage_device_signals" == true ]]; then
  mkdir -p "$(dirname "$device_signal_path")"
  touch "$device_signal_path"
  chmod 0640 "$device_signal_path"
  local_systemctl_bin="$(command -v systemctl 2>/dev/null || echo /usr/bin/systemctl)"
  cat > /etc/logrotate.d/proxy-sentinel-device-signals <<EOF
$device_signal_path {
  hourly
  size ${PROXY_SENTINEL_DEVICE_SIGNAL_ROTATE_SIZE:-256M}
  rotate ${PROXY_SENTINEL_DEVICE_SIGNAL_ROTATE_COUNT:-4}
  missingok
  compress
  delaycompress
  notifempty
  create 0640 root root
  sharedscripts
  postrotate
    $local_systemctl_bin restart proxy-sentinel-device-signal.service >/dev/null 2>&1 || true
  endscript
}
EOF
  device_signal_mode_flag=""
  if [[ "$device_signal_router_only" == true ]]; then
    device_signal_mode_flag=" --router-protocols-only"
  fi
  cat > /etc/systemd/system/proxy-sentinel-device-signal.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel lightweight router protocol and device signal collector
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=$root/current/bin/proxy-sentinel device-signal run --interface $interface --sensor-id $sensor_id --output $device_signal_path --bucket $device_signal_bucket${device_signal_mode_flag}${collector_instance_id:+ --collector-instance-id $collector_instance_id}${capture_scope_path:+ --capture-scope-config $capture_scope_path}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
fi

if [[ "$manage_router_prober" == true && -n "$capture_scope_path" ]]; then
  mkdir -p "$(dirname "$router_probe_signal_path")"
  touch "$router_probe_signal_path"
  chmod 0640 "$router_probe_signal_path"
  cat > /etc/systemd/system/proxy-sentinel-router-prober.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel active router HTTP management interface prober
After=network-online.target proxy-sentinel-recognition-materializer.service
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=$runtime_env
ExecStart=$root/current/bin/proxy-sentinel router-prober run --postgres-dsn \${PROXY_SENTINEL_POSTGRES_DSN} --sensor-id \${PROXY_SENTINEL_SENSOR_ID} --output $router_probe_signal_path --capture-scope-config $capture_scope_path --controlled-interface \${PROXY_SENTINEL_MIRROR_INTERFACE}
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
CPUQuota=20%
MemoryMax=128M
LimitNOFILE=4096
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
fi

if [[ "$manage_handshake_signals" == true ]]; then
  mkdir -p "$(dirname "$handshake_signal_path")"
  touch "$handshake_signal_path"
  chmod 0640 "$handshake_signal_path"
  cat > /etc/systemd/system/proxy-sentinel-handshake-signal.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel lightweight HTTP and TLS handshake collector
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=$runtime_env
Environment=PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2=true
Environment=PROXY_SENTINEL_HANDSHAKE_BUCKET_LIMIT=$handshake_bucket_limit
ExecStart=$root/current/bin/proxy-sentinel device-signal run --handshake-only --interface $interface --sensor-id $sensor_id --output $handshake_signal_path --bucket $handshake_signal_bucket${collector_instance_id:+ --collector-instance-id $collector_instance_id}${capture_scope_path:+ --capture-scope-config $capture_scope_path}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
fi

[[ -s "$release_dir/assets/device-fingerprints/bootstrap.tar.gz" ]] || die "release contains no device fingerprint pack"
[[ -s "$release_dir/assets/applications/bootstrap.tar.gz" ]] || die "release contains no application bootstrap pack"
"$release_dir/bin/proxy-sentinel" device-fingerprint verify --bundle "$release_dir/assets/device-fingerprints/bootstrap.tar.gz" >/dev/null
if [[ -n "$fingerprint_bundle_path" ]]; then
  log "verifying and installing full offline device fingerprint pack: $fingerprint_bundle_path"
  "$release_dir/bin/proxy-sentinel" device-fingerprint verify --bundle "$fingerprint_bundle_path" >/dev/null
  "$release_dir/bin/proxy-sentinel" device-fingerprint install --bundle "$fingerprint_bundle_path" --dir "$root/data/device-fingerprints" >/dev/null
elif [[ -f "$root/data/device-fingerprints/current/manifest.json" ]]; then
  log "preserving installed device fingerprint pack; bootstrap is for first install only"
else
  "$release_dir/bin/proxy-sentinel" device-fingerprint install --bundle "$release_dir/assets/device-fingerprints/bootstrap.tar.gz" --dir "$root/data/device-fingerprints" >/dev/null
  log "installed minimal bootstrap device fingerprint pack; import a full offline OUI/Fingerbank bundle via PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE or 'proxy-sentinel device-fingerprint install' for complete endpoint type and vendor recognition"
fi

if [[ "$manage_device_signals" == true || "$manage_handshake_signals" == true || "$manage_suricata" == true || "$manage_zeek" == true ]]; then
  if [[ -f "$release_dir/deploy/sysctl/90-proxy-sentinel-capture-rmem.conf" ]]; then
    install -d -m 0755 /etc/sysctl.d
    install -m 0644 "$release_dir/deploy/sysctl/90-proxy-sentinel-capture-rmem.conf" /etc/sysctl.d/90-proxy-sentinel-capture-rmem.conf
    if command -v sysctl >/dev/null 2>&1; then
      sysctl -p /etc/sysctl.d/90-proxy-sentinel-capture-rmem.conf >/dev/null 2>&1 || true
    fi
    log "capture socket buffer limit applied: net.core.rmem_max=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo unknown)"
  fi
  if declare -F ps_prepare_mirror_interfaces >/dev/null 2>&1; then
    ps_prepare_mirror_interfaces "$interface"
  fi
fi

manage_zeek_cluster=false
if [[ "$manage_zeek" == true ]]; then
  zeek_bin="$zeek_detected_bin"
  [[ -n "$zeek_bin" ]] || die "Zeek is required when PROXY_SENTINEL_MANAGE_ZEEK=true"
  mkdir -p "$zeek_log_dir"
  zeek_dhcp_filter="(udp and (port 67 or port 68)) or (vlan and udp and (port 67 or port 68))"
  IFS=',' read -r -a _zeek_nics <<< "$interface"
  if (( ${#_zeek_nics[@]} > 1 )); then
    zeekctl_bin="$(command -v zeekctl 2>/dev/null || true)"
    if [[ -z "$zeekctl_bin" && -x /usr/local/zeek/bin/zeekctl ]]; then
      zeekctl_bin="/usr/local/zeek/bin/zeekctl"
    fi
    [[ -n "$zeekctl_bin" ]] || die "多网卡 Zeek 采集需要 zeekctl 集群支持（请安装 zeekctl 或关闭 PROXY_SENTINEL_MANAGE_ZEEK）"
    zeek_prefix="$(cd "$(dirname "$zeekctl_bin")/.." && pwd)"
    zeek_node_cfg="$zeek_prefix/etc/node.cfg"
    mkdir -p "$(dirname "$zeek_node_cfg")"
    {
      echo "# Managed by proxy-sentinel install-openeuler.sh (multi-interface cluster)"
      echo "[logger-1]"
      echo "type=logger"
      echo "host=localhost"
      echo ""
      echo "[manager]"
      echo "type=manager"
      echo "host=localhost"
      echo ""
      echo "[proxy-1]"
      echo "type=proxy"
      echo "host=localhost"
      local_idx=0
      for _nic in "${_zeek_nics[@]}"; do
        echo ""
        echo "[worker-${local_idx}]"
        echo "type=worker"
        echo "host=localhost"
        echo "interface=${_nic}"
        local_idx=$((local_idx + 1))
      done
    } > "$zeek_node_cfg"
    zeek_site_local="$zeek_prefix/share/zeek/site/local.zeek"
    mkdir -p "$(dirname "$zeek_site_local")"
    if [[ "$zeek_capture_mode" == "dhcp" ]]; then
      cat > "$zeek_site_local" <<EOF
@load $root/current/assets/zeek/local-device-signals.zeek
@load base/frameworks/packet-filter

redef LogAscii::use_json = T;
redef PacketFilter::default_capture_filter = "$zeek_dhcp_filter";
EOF
    else
      cat > "$zeek_site_local" <<EOF
@load $root/current/assets/zeek/local-device-signals.zeek
@load policy/protocols/dhcp/software.zeek
@load policy/protocols/conn/mac-logging.zeek
@load $root/current/assets/zeek/proxy-transactions.zeek

redef LogAscii::use_json = T;
EOF
    fi
    cat > /etc/systemd/system/proxy-sentinel-zeek-cluster.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel Zeek multi-interface cluster (mode=$zeek_capture_mode)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=true
WorkingDirectory=$zeek_prefix
ExecStart=$zeekctl_bin deploy
ExecReload=$zeekctl_bin deploy
ExecStop=$zeekctl_bin stop
TimeoutStartSec=2min
TimeoutStopSec=1min
[Install]
WantedBy=multi-user.target
EOF
    manage_zeek_cluster=true
  else
    if [[ "$zeek_capture_mode" == "dhcp" ]]; then
      zeek_exec_cmd="$zeek_bin -C -i $interface -f \"$zeek_dhcp_filter\" $root/current/assets/zeek/local-device-signals.zeek LogAscii::use_json=T Log::default_rotation_interval=1hr"
    else
      zeek_exec_cmd="$zeek_bin -C -i $interface $root/current/assets/zeek/local-device-signals.zeek policy/protocols/dhcp/software.zeek policy/protocols/conn/mac-logging.zeek $root/current/assets/zeek/proxy-transactions.zeek LogAscii::use_json=T Log::default_rotation_interval=1hr"
    fi
    cat > /etc/systemd/system/proxy-sentinel-zeek.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Proxy Sentinel Zeek device-signal capture (mode=$zeek_capture_mode)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
WorkingDirectory=$zeek_log_dir
ExecStartPre=/usr/bin/test -w $zeek_log_dir
ExecStart=$zeek_exec_cmd
Restart=always
RestartSec=5
TimeoutStopSec=30
CPUQuota=200%
MemoryMax=2G
[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/systemd/system/proxy-sentinel-zeek-cleanup.service <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Prune rotated Zeek logs older than 24 hours
[Service]
Type=oneshot
ExecStart=/usr/bin/find $zeek_log_dir -maxdepth 1 -type f -name '*.[0-9][0-9][0-9][0-9]-*.log' -mmin +1440 -delete
EOF
    cat > /etc/systemd/system/proxy-sentinel-zeek-cleanup.timer <<EOF
# Managed by proxy-sentinel install-openeuler.sh
[Unit]
Description=Prune rotated Zeek logs hourly
[Timer]
OnCalendar=hourly
Persistent=true
Unit=proxy-sentinel-zeek-cleanup.service
[Install]
WantedBy=timers.target
EOF
  fi
elif [[ "$manage_device_signals" == true || "$manage_suricata" == true ]]; then
  log "Zeek is disabled or not installed; DHCP-driven mobile/tablet/OS recognition requires Zeek (install Zeek 8.x and set PROXY_SENTINEL_MANAGE_ZEEK=true with PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp)"
fi

install -m 0755 "$release_dir/scripts/proxy-sentinelctl" /usr/local/bin/proxy-sentinelctl
mkdir -p /usr/local/lib/proxy-sentinel
install -m 0700 "$0" /usr/local/lib/proxy-sentinel/install-openeuler.sh
if [[ -f "$release_dir/scripts/platform-lib.sh" ]]; then
  install -m 0644 "$release_dir/scripts/platform-lib.sh" /usr/local/lib/proxy-sentinel/platform-lib.sh
elif [[ -f "$script_dir/platform-lib.sh" ]]; then
  install -m 0644 "$script_dir/platform-lib.sh" /usr/local/lib/proxy-sentinel/platform-lib.sh
fi
if [[ -f "$release_dir/scripts/install-linux.sh" ]]; then
  install -m 0700 "$release_dir/scripts/install-linux.sh" /usr/local/lib/proxy-sentinel/install-linux.sh
elif [[ -f "$script_dir/install-linux.sh" ]]; then
  install -m 0700 "$script_dir/install-linux.sh" /usr/local/lib/proxy-sentinel/install-linux.sh
fi
systemctl daemon-reload
if [[ -f "$root/config/proxy-source-scope.json" ]]; then
  command -v python3 >/dev/null || die "managed proxy sources require Python3"
  systemctl enable --now proxy-sentinel-proxy-source-refresh.timer
fi
# A disabled flag only retires units this installer generated. Sites may run
# hand-maintained collector or ingest units (custom capture filters, drop-ins);
# stopping those during a schema upgrade silently cuts the event pipeline.
disable_installer_units() {
  local unit
  for unit in "$@"; do
    if grep -qxF '# Managed by proxy-sentinel install-openeuler.sh' "/etc/systemd/system/$unit" 2>/dev/null; then
      systemctl disable --now "$unit" >/dev/null 2>&1 || true
    elif systemctl is-enabled --quiet "$unit" 2>/dev/null || systemctl is-active --quiet "$unit" 2>/dev/null; then
      log "keeping site-managed $unit unchanged; it was not generated by this installer"
    fi
  done
}
if [[ "$manage_suricata" == true ]]; then systemctl enable --now proxy-sentinel-suricata.service proxy-sentinel-logrotate.timer; else disable_installer_units proxy-sentinel-suricata.service proxy-sentinel-logrotate.timer; fi
if [[ "$manage_zeek" == true && "$manage_zeek_cluster" == true ]]; then
  disable_installer_units proxy-sentinel-zeek.service proxy-sentinel-zeek-cleanup.timer proxy-sentinel-zeek-cleanup.service
  systemctl enable --now proxy-sentinel-zeek-cluster.service
elif [[ "$manage_zeek" == true ]]; then
  disable_installer_units proxy-sentinel-zeek-cluster.service
  systemctl enable --now proxy-sentinel-zeek.service proxy-sentinel-zeek-cleanup.timer
else
  disable_installer_units proxy-sentinel-zeek.service proxy-sentinel-zeek-cluster.service proxy-sentinel-zeek-cleanup.timer proxy-sentinel-zeek-cleanup.service
fi
if [[ "$manage_device_signals" == true ]]; then systemctl enable --now proxy-sentinel-device-signal.service; else disable_installer_units proxy-sentinel-device-signal.service; fi
if [[ "$manage_router_prober" == true && -n "$capture_scope_path" ]]; then systemctl enable --now proxy-sentinel-router-prober.service; else disable_installer_units proxy-sentinel-router-prober.service; fi
if [[ "$manage_handshake_signals" == true ]]; then systemctl enable --now proxy-sentinel-handshake-signal.service; else disable_installer_units proxy-sentinel-handshake-signal.service; fi
if [[ "$ingest_enabled" == true ]]; then systemctl enable --now proxy-sentinel-ingest.service; else disable_installer_units proxy-sentinel-ingest.service; fi
systemctl disable --now proxy-sentinel-risk-materializer.service proxy-sentinel-shadow.timer >/dev/null 2>&1 || true
systemctl enable --now proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service proxy-sentinel-control-plane.service
# `enable --now` does not restart an already running service during an
# in-place upgrade. Restart each enabled long-running worker so no process
# keeps executing the binary from the previous release symlink.
if [[ "$manage_suricata" == true ]]; then systemctl restart proxy-sentinel-suricata.service; fi
if [[ "$manage_zeek" == true && "$manage_zeek_cluster" == true ]]; then systemctl restart proxy-sentinel-zeek-cluster.service; elif [[ "$manage_zeek" == true ]]; then systemctl restart proxy-sentinel-zeek.service; fi
if [[ "$manage_device_signals" == true ]]; then systemctl restart proxy-sentinel-device-signal.service; fi
if [[ "$manage_router_prober" == true && -n "$capture_scope_path" ]]; then systemctl restart proxy-sentinel-router-prober.service; fi
if [[ "$manage_handshake_signals" == true ]]; then systemctl restart proxy-sentinel-handshake-signal.service; fi
if [[ "$ingest_enabled" == true ]]; then systemctl restart proxy-sentinel-ingest.service; fi
for unit in ${site_units[@]+"${site_units[@]}"}; do systemctl restart "$unit"; done
for unit in proxy-sentinel-read-model-realtime.service proxy-sentinel-read-model-coarse.service proxy-sentinel-recognition-materializer.service proxy-sentinel-inventory.service proxy-sentinel-inventory-backfill.service proxy-sentinel-identity-materializer.service proxy-sentinel-application-materializer.service; do
  # Under disk pressure a worker can exceed its stop timeout, be SIGKILLed and
  # report a failed restart for one unit. Retry once so a transient stall does not
  # abort the whole upgrade and roll the site back.
  if ! systemctl restart "$unit"; then
    sleep 5
    systemctl restart "$unit" || die "failed to restart $unit"
  fi
done
systemctl restart proxy-sentinel-control-plane.service

# Seven projection workers restart at once here, and readiness reports not-ready until
# their beacons resume; on a saturated disk that window has exceeded the previous 100
# seconds and rolled a healthy release back. Allow up to five minutes before failing.
for _ in $(seq 1 60); do
  if curl -fsS --max-time 3 "$health_url" >/dev/null 2>&1; then
    python3 "$release_dir/scripts/verify-service-expectations.py" --root "$root"
    rm -rf "$unit_backup"
    trap - ERR
    log "release $version is healthy and active"
    exit 0
  fi
  sleep 2
done
false
