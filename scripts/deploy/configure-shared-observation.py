#!/usr/bin/env python3
"""幂等生成并应用 Proxy Sentinel 标准单机 A 链路（shared_observation）配置。

核心职责：
1. 生成/校验 capture-scope/v1（为 device-signal、handshake-signal 与 ingest 提供统一非空 scope）；
2. 从 identity-sources.json（或显式入参）自动提取 4K 认证源，生成 shared-access-sources/v1
   （注册 handshake-sidecar / packet-sidecar 采集源及「镜像探针 ↔ 4K 认证源」身份映射）；
3. 可选写入 runtime.env 并在既有单机节点上幂等补齐采集/入库 systemd 单元参数，实现零手工 SQL 切换。
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any


SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@/-]+$")


def validate_token(name: str, value: str) -> str:
    cleaned = value.strip()
    if not cleaned or not SAFE_TOKEN_RE.match(cleaned):
        raise ValueError(f"invalid {name}: {value!r}")
    return cleaned


def load_json_file(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object in {path}")
    return data


def write_json_atomic(path: Path, payload: dict[str, Any], mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    tmp.write_text(raw, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def parse_identity_source(identity_sources_path: Path | None, args: argparse.Namespace) -> dict[str, str] | None:
    """优先使用显式参数，否则从 identity-sources.json 自动读取唯一或首个活跃 4K 认证源。"""
    if args.identity_source:
        return {
            "source": validate_token("identity_source", args.identity_source),
            "sensor_id": validate_token("identity_sensor_id", args.identity_sensor_id),
            "campus_id": validate_token("identity_campus_id", args.identity_campus_id),
            "access_domain": validate_token("identity_access_domain", args.identity_access_domain),
        }
    if not identity_sources_path or not identity_sources_path.is_file():
        return None
    data = load_json_file(identity_sources_path)
    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        return None
    chosen = sources[0]
    if not isinstance(chosen, dict):
        return None
    required = ("source", "sensor_id", "campus_id", "access_domain")
    if any(not str(chosen.get(k, "")).strip() for k in required):
        return None
    return {k: validate_token(f"identity.{k}", str(chosen[k])) for k in required}


def detect_health_bridge_id(explicit: str, root: Path, identity_source: dict[str, str] | None) -> str:
    """若显式指定则直接采用；否则在存在 ncu-identity-sync 服务或 PG 桥接状态时自动推断。"""
    if explicit.strip():
        return validate_token("health_bridge_id", explicit)
    # 常见标准单机 4K 桥接默认 bridge_id 为 ncu-legacy-4k
    unit_path = Path("/etc/systemd/system/proxy-sentinel-ncu-identity-sync.service")
    if unit_path.is_file():
        text = unit_path.read_text(encoding="utf-8", errors="ignore")
        match = re.search(r"--bridge-id(?:=|\s+)([A-Za-z0-9._-]+)", text)
        if match:
            return match.group(1)
        if identity_source and identity_source.get("source") == "ncu-srun4k":
            return "ncu-legacy-4k"
    return ""


def build_capture_scope(
    *,
    sensor_id: str,
    collector_instance_id: str,
    campus_id: str,
    access_domain: str,
    interface_name: str,
    existing_path: Path | None,
    now: dt.datetime,
) -> dict[str, Any]:
    """生成或刷新 capture-scope/v1；如已有同名有效配置则保留原 valid_from 防止历史窗口漂移。"""
    valid_from = (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    valid_until = (now + dt.timedelta(days=3650)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if existing_path and existing_path.is_file():
        try:
            old = load_json_file(existing_path)
            if (
                old.get("schema_version") == "capture-scope/v1"
                and old.get("sensor_id") == sensor_id
                and old.get("collector_instance_id") == collector_instance_id
                and old.get("campus_id") == campus_id
                and old.get("access_domain") == access_domain
                and old.get("valid_from")
            ):
                valid_from = str(old["valid_from"])
        except Exception:
            pass
    scope: dict[str, Any] = {
        "schema_version": "capture-scope/v1",
        "sensor_id": sensor_id,
        "collector_instance_id": collector_instance_id,
        "campus_id": campus_id,
        "access_domain": access_domain,
        "valid_from": valid_from,
        "valid_until": valid_until,
    }
    if interface_name:
        scope["interface_name"] = interface_name
    return scope


def build_shared_access_config(
    *,
    sensor_id: str,
    campus_id: str,
    access_domain: str,
    identity: dict[str, str],
    health_bridge_id: str,
    valid_from: str,
    valid_until: str,
    freshness_seconds: int = 900,
) -> dict[str, Any]:
    mapping: dict[str, Any] = {
        "sensor_id": sensor_id,
        "campus_id": campus_id,
        "access_domain": access_domain,
        "identity_source": identity["source"],
        "identity_sensor_id": identity["sensor_id"],
        "identity_campus_id": identity["campus_id"],
        "identity_access_domain": identity["access_domain"],
        "valid_from": valid_from,
        "valid_until": valid_until,
    }
    if health_bridge_id:
        mapping["health_bridge_id"] = health_bridge_id
    return {
        "schema_version": "shared-access-sources/v1",
        "version": f"single-node-{sensor_id}-{campus_id}-{access_domain}",
        "freshness_seconds": freshness_seconds,
        "min_device_bound": 2,
        "sources": [
            {
                "sensor_id": sensor_id,
                "source": "handshake-sidecar",
                "campus_id": campus_id,
                "access_domain": access_domain,
            },
            {
                "sensor_id": sensor_id,
                "source": "packet-sidecar",
                "campus_id": campus_id,
                "access_domain": access_domain,
            },
        ],
        "identity_mappings": [mapping],
    }


def upsert_env_file(env_path: Path, updates: dict[str, str]) -> None:
    lines: list[str] = []
    if env_path.is_file():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    remaining = dict(updates)
    out: list[str] = []
    for line in lines:
        matched_key = None
        for key in list(remaining.keys()):
            if line.startswith(f"{key}="):
                matched_key = key
                break
        if matched_key is not None:
            out.append(f"{matched_key}={shlex.quote(remaining.pop(matched_key))}")
        else:
            out.append(line)
    for key, value in remaining.items():
        out.append(f"{key}={shlex.quote(value)}")
    tmp = env_path.with_suffix(env_path.suffix + ".tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, env_path)


def patch_systemd_execstart_flags(
    unit_path: Path,
    flags: dict[str, str],
    bool_flags: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> bool:
    """幂等为 systemd 单元的 ExecStart 补齐或更新指定长参数（支持多行 \\ 续行与布尔标志）。"""
    if not unit_path.is_file():
        return False
    original = unit_path.read_text(encoding="utf-8")
    lines = original.splitlines()
    changed = False

    # 1. 查找 ExecStart 区块（含尾随 \ 续行）
    start_idx = None
    end_idx = None
    for i, line in enumerate(lines):
        if line.startswith("ExecStart="):
            start_idx = i
            end_idx = i
            while end_idx < len(lines) and lines[end_idx].rstrip().endswith("\\"):
                end_idx += 1
            break
    if start_idx is None or end_idx is None:
        return False

    # 将多行 ExecStart 折叠成逻辑单行处理（保留参数顺序，幂等替换或追加）
    exec_lines = lines[start_idx : end_idx + 1]
    raw_cmd = ""
    for idx, seg in enumerate(exec_lines):
        part = seg[len("ExecStart=") :] if idx == 0 else seg
        part = part.rstrip()
        if part.endswith("\\"):
            part = part[:-1].rstrip()
        raw_cmd = (raw_cmd + " " + part.strip()).strip()

    for flag, val in flags.items():
        # 匹配 --flag=old 或 --flag old
        pat = re.compile(rf"(?:^|\s){re.escape(flag)}(?:=|\s+)\S+")
        replacement = f" {flag} {val}"
        if pat.search(raw_cmd):
            new_cmd = pat.sub(replacement, raw_cmd, count=1).strip()
        else:
            new_cmd = f"{raw_cmd} {flag} {val}".strip()
        if new_cmd != raw_cmd:
            raw_cmd = new_cmd
            changed = True

    for bflag in bool_flags or []:
        if not re.search(rf"(?:^|\s){re.escape(bflag)}(?:\s|$)", raw_cmd):
            raw_cmd = f"{raw_cmd} {bflag}".strip()
            changed = True

    new_lines = lines[:start_idx] + [f"ExecStart={raw_cmd}"] + lines[end_idx + 1 :]

    # 2. 若需补齐 Environment= 或 EnvironmentFile=
    if extra_env:
        insert_at = start_idx
        for k, v in extra_env.items():
            target = f"Environment={k}={v}"
            existing_idx = next((i for i, l in enumerate(new_lines) if l.startswith(f"Environment={k}=")), None)
            if existing_idx is not None:
                if new_lines[existing_idx] != target:
                    new_lines[existing_idx] = target
                    changed = True
            else:
                new_lines.insert(insert_at, target)
                insert_at += 1
                changed = True

    if changed:
        tmp = unit_path.with_suffix(unit_path.suffix + ".tmp")
        tmp.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, unit_path)
    return changed


def write_router_prober_unit(
    systemd_dir: Path,
    root: Path,
    runtime_env_path: Path,
    capture_scope_path: Path,
    probe_output_path: Path,
) -> None:
    """生成标准单机 router-prober systemd 单元（低配额只读 HTTP 管理页特征探测）。"""
    probe_output_path.parent.mkdir(parents=True, exist_ok=True)
    probe_output_path.touch(exist_ok=True)
    os.chmod(probe_output_path, 0o640)
    unit = f"""# Managed by proxy-sentinel configure-shared-observation.py
[Unit]
Description=Proxy Sentinel active router HTTP management interface prober
After=network-online.target proxy-sentinel-recognition-materializer.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile={runtime_env_path}
ExecStart={root}/current/bin/proxy-sentinel router-prober run --postgres-dsn ${{PROXY_SENTINEL_POSTGRES_DSN}} --sensor-id ${{PROXY_SENTINEL_SENSOR_ID}} --output {probe_output_path} --capture-scope-config {capture_scope_path} --controlled-interface ${{PROXY_SENTINEL_MIRROR_INTERFACE}}
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
CPUQuota=20%
MemoryMax=128M
LimitNOFILE=4096
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""
    unit_path = systemd_dir / "proxy-sentinel-router-prober.service"
    tmp = unit_path.with_suffix(unit_path.suffix + ".tmp")
    tmp.write_text(unit, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, unit_path)


def main() -> int:
    parser = argparse.ArgumentParser(description="生成并可选应用 Proxy Sentinel 单机 A 链路（shared_observation）配置")
    parser.add_argument("--root", default="/opt/proxy-sentinel")
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--interface", default="")
    parser.add_argument("--campus-id", default="")
    parser.add_argument("--access-domain", default="mirror")
    parser.add_argument("--collector-instance-id", default="")
    parser.add_argument("--capture-scope-path", default="")
    parser.add_argument("--shared-access-config-path", default="")
    parser.add_argument("--identity-sources-path", default="")
    parser.add_argument("--identity-source", default="")
    parser.add_argument("--identity-sensor-id", default="")
    parser.add_argument("--identity-campus-id", default="")
    parser.add_argument("--identity-access-domain", default="")
    parser.add_argument("--health-bridge-id", default="")
    parser.add_argument("--freshness-seconds", type=int, default=900)
    parser.add_argument("--runtime-env", default="")
    parser.add_argument("--apply-systemd", action="store_true", help="同时更新 runtime.env 与采集/入库 systemd 单元")
    parser.add_argument("--enable-router-prober", action="store_true", help="同时启用只读路由器管理页 HTTP 特征探测（router-prober）")
    parser.add_argument("--systemd-dir", default="/etc/systemd/system")
    parser.add_argument("--print-env", action="store_true", help="输出 shell 可 eval 的变量赋值")
    args = parser.parse_args()

    root = Path(args.root)
    sensor_id = validate_token("sensor_id", args.sensor_id)
    collector_instance_id = validate_token(
        "collector_instance_id",
        args.collector_instance_id or f"{sensor_id}-collector",
    )
    identity_sources_path = Path(args.identity_sources_path or str(root / "config" / "identity-sources.json"))
    identity = parse_identity_source(identity_sources_path, args)

    campus_id = validate_token(
        "campus_id",
        args.campus_id or (identity["campus_id"] if identity else "default"),
    )
    access_domain = validate_token("access_domain", args.access_domain or "mirror")

    capture_scope_path = Path(args.capture_scope_path or str(root / "config" / "capture-scope.json"))
    shared_access_path = Path(args.shared_access_config_path or str(root / "config" / "shared-access-sources.json"))

    now = dt.datetime.now(dt.timezone.utc)
    scope_doc = build_capture_scope(
        sensor_id=sensor_id,
        collector_instance_id=collector_instance_id,
        campus_id=campus_id,
        access_domain=access_domain,
        interface_name=args.interface.strip(),
        existing_path=capture_scope_path,
        now=now,
    )
    write_json_atomic(capture_scope_path, scope_doc)

    shared_enabled = False
    shared_config_out = ""
    if identity is not None:
        health_bridge_id = detect_health_bridge_id(args.health_bridge_id, root, identity)
        shared_doc = build_shared_access_config(
            sensor_id=sensor_id,
            campus_id=campus_id,
            access_domain=access_domain,
            identity=identity,
            health_bridge_id=health_bridge_id,
            valid_from=scope_doc["valid_from"],
            valid_until=scope_doc["valid_until"],
            freshness_seconds=args.freshness_seconds,
        )
        write_json_atomic(shared_access_path, shared_doc)
        shared_enabled = True
        shared_config_out = str(shared_access_path)

    env_updates: dict[str, str] = {
        "PROXY_SENTINEL_CAMPUS_ID": campus_id,
        "PROXY_SENTINEL_ACCESS_DOMAIN": access_domain,
        "PROXY_SENTINEL_COLLECTOR_INSTANCE_ID": collector_instance_id,
        "PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG": str(capture_scope_path),
        "PROXY_SENTINEL_DEVICE_SIGNAL_ROUTER_ONLY": "true",
    }
    if shared_enabled:
        env_updates["PROXY_SENTINEL_SHARED_ACCESS_CONFIG"] = shared_config_out
        env_updates["PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED"] = "true"
        if identity_sources_path.is_file():
            env_updates["PROXY_SENTINEL_IDENTITY_SOURCES_CONFIG"] = str(identity_sources_path)
    if args.enable_router_prober:
        env_updates["PROXY_SENTINEL_MANAGE_ROUTER_PROBER"] = "true"

    if args.runtime_env:
        upsert_env_file(Path(args.runtime_env), env_updates)

    if args.apply_systemd:
        systemd_dir = Path(args.systemd_dir)
        scope_flags = {
            "--capture-scope-config": str(capture_scope_path),
            "--collector-instance-id": collector_instance_id,
        }
        # 将 device-signal 切换为 184 同款内核 BPF 隔离路由器协议采集（5s 周期），
        # 避免全量 TTL 抓包打满单核 CPU 丢弃 SSDP/LLDP/CDP/IEEE1905 强证据。
        device_signal_flags = dict(scope_flags)
        device_signal_flags["--bucket"] = "5s"
        patch_systemd_execstart_flags(
            systemd_dir / "proxy-sentinel-device-signal.service",
            device_signal_flags,
            bool_flags=["--router-protocols-only"],
        )
        patch_systemd_execstart_flags(
            systemd_dir / "proxy-sentinel-handshake-signal.service",
            scope_flags,
            extra_env={"PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2": "true"},
        )
        ingest_flags = dict(scope_flags)
        if args.enable_router_prober:
            probe_output = root / "data" / "device-signals" / "router-probe.jsonl"
            ingest_flags["--router-probe-signals"] = str(probe_output)
            write_router_prober_unit(
                systemd_dir=systemd_dir,
                root=root,
                runtime_env_path=Path(args.runtime_env or str(root / "config" / "runtime.env")),
                capture_scope_path=capture_scope_path,
                probe_output_path=probe_output,
            )
        patch_systemd_execstart_flags(systemd_dir / "proxy-sentinel-ingest.service", ingest_flags)

    if args.print_env:
        for k, v in env_updates.items():
            print(f"{k}={shlex.quote(v)}")
    else:
        summary = {
            "capture_scope": str(capture_scope_path),
            "collector_instance_id": collector_instance_id,
            "campus_id": campus_id,
            "access_domain": access_domain,
            "shared_observation_enabled": shared_enabled,
            "shared_access_config": shared_config_out,
        }
        print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"configure-shared-observation error: {exc}", file=sys.stderr)
        raise SystemExit(2)
