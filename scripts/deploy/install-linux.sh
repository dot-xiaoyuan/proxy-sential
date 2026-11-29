#!/usr/bin/env bash
# Generic cross-distribution Linux installer entrypoint for Proxy Sentinel.
# Supports openEuler, Ubuntu, Debian, RHEL/Rocky/Alma/CentOS, Anolis, Kylin, UOS.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$script_dir/install-openeuler.sh" "$@"
