#!/usr/bin/env python3
"""
Proxy Sentinel 184 一次性只读快照抓取与账号/姓名一致性脱敏脚本。

仅对认证账号和用户姓名做确定性一致性替换（如 user_001 / 演示用户001），
保留 IP、MAC、设备品牌型号、域名、规则与校区结构，便于同事理解真实业务。
"""

from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# 核心只读列表与摘要端点（覆盖五大业务域）
STATIC_GET_ENDPOINTS: list[str] = [
    "/api/v1/overview",
    "/api/v1/overview?window=1h",
    "/api/v1/overview?window=24h",
    "/api/v1/activity/overview",
    "/api/v1/activity/reports",
    "/api/v1/activity/reports?window=1h",
    "/api/v1/system/status",
    "/api/v1/shared-access/status",
    "/api/v1/shared-access/observations/summary",
    "/api/v1/shared-access/observations?limit=50&view=traffic",
    "/api/v1/shared-access/observations?limit=50&view=history&history_basis=shared",
    "/api/v1/shared-access/observations?limit=50",
    "/api/v1/shared-access/reviews?limit=50",
    "/api/v1/shared-access/reviews/metadata",
    "/api/v1/shared-access/devices?limit=50",
    "/api/v1/policy-decisions?limit=50",
    "/api/v1/policy-decisions/shared-trend?window=1h",
    "/api/v1/policy-decisions/shared-trend?window=15m",
    "/api/v1/cases?limit=50",
    "/api/v1/actions?limit=50",
    "/api/v1/actions/connectors",
    "/api/v1/policy-executions?limit=50",
    "/api/v1/behavior-reports/channels",
    "/api/v1/behavior-reports/outbox?limit=50",
    "/api/v1/ai-relay/indicators",
    "/api/v1/ai-relay/usages?limit=50",
    "/api/v1/ai-relay/usages?window=24h&limit=50",
    "/api/v1/device-inventory?limit=50",
    "/api/v1/device-inventory/metadata",
    "/api/v1/devices?limit=50",
    "/api/v1/device-signals?limit=50",
    "/api/v1/device-fingerprint-conflicts?limit=50",
    "/api/v1/device-recognition/summary",
    "/api/v1/router-observations/summary",
    "/api/v1/router-observations?limit=50",
    "/api/v1/events?limit=50",
    "/api/v1/events/count",
    "/api/v1/risks?limit=50",
    "/api/v1/discovery/devices?limit=50",
    "/api/v1/discovery/devices/metadata",
    "/api/v1/discovery/summary",
    "/api/v1/discovery/sources",
    "/api/v1/discovery/types",
    "/api/v1/discovery/coverage",
    "/api/v1/policies",
    "/api/v1/whitelist?limit=100",
    "/api/v1/blacklist?limit=100",
    "/api/v1/rules/status",
    "/api/v1/device-fingerprint-library",
    "/api/v1/device-fingerprint-library/sources",
    "/api/v1/device-fingerprint-library/rules?limit=50",
    "/api/v1/device-fingerprint-library/coverage",
    "/api/v1/application-library",
    "/api/v1/integrations/identity/bridge",
    "/api/v1/integrations/identity/bridge/runs?limit=20",
    "/api/v1/integrations/srun4k",
    "/api/v1/integrations/4k-directory",
    "/api/v1/ingest/status",
    "/api/v1/ingest/runs?limit=20",
    "/api/v1/ingest/event-types",
    "/api/v1/ingest/diagnostics?limit=50",
    "/api/v1/ingest/errors?limit=50",
    "/api/v1/notifications/templates",
    "/api/v1/notifications/channels",
    "/api/v1/notifications/outbox?limit=50",
    "/api/v1/organization",
    "/api/v1/users",
    "/api/v1/audit-logs?limit=50",
    "/api/v1/risks/stream-current?limit=50",
    "/api/v1/risks/stream-cutover",
]

# 需要按认证账号脱敏的字段名
ACCOUNT_KEYS = {
    "account",
    "account_id",
    "auth_account",
    "auth_username",
    "username",
    "login_name",
    "assignee_id",
    "actor",
    "actor_id",
    "operator",
    "created_by",
    "updated_by",
    "reviewed_by",
    "reviewer",
    "latest_account",
    "latest_account_id",
    "primary_account",
    "primary_account_id",
    "subject_account",
}

# 明确表示人员姓名的字段名
PERSON_NAME_KEYS = {
    "real_name",
    "person_name",
    "user_name",
    "owner_name",
    "assignee_name",
    "reviewer_name",
    "actor_name",
    "operator_name",
    "full_name",
}

# 系统保留/内置账号名不做脱敏，避免破坏语义
SYSTEM_KEEP_VALUES = {
    "",
    "-",
    "system",
    "admin",
    "root",
    "anonymous",
    "policy-engine",
    "scheduler",
    "unknown",
    "null",
}


class ConsistentAnonymizer:
    """对认证账号和人员姓名执行确定性一致性脱敏。"""

    def __init__(self) -> None:
        self.account_map: dict[str, str] = {}
        self.name_map: dict[str, str] = {}

    def map_account(self, raw: str) -> str:
        val = raw.strip()
        if not val or val.lower() in SYSTEM_KEEP_VALUES:
            return raw
        if val not in self.account_map:
            idx = len(self.account_map) + 1
            self.account_map[val] = f"user_{idx:03d}"
        return self.account_map[val]

    def map_person_name(self, raw: str) -> str:
        val = raw.strip()
        if not val or val.lower() in SYSTEM_KEEP_VALUES:
            return raw
        if val not in self.name_map:
            idx = len(self.name_map) + 1
            self.name_map[val] = f"演示用户{idx:03d}"
        return self.name_map[val]

    def anonymize_value(self, obj: Any, parent_key: str = "", in_user_object: bool = False) -> Any:
        if isinstance(obj, dict):
            # 判断当前 dict 是否明显表示“用户/人员对象”或“账号类型黑白名单项”
            is_user_dict = in_user_object or (
                ("username" in obj or "user_id" in obj or "account_id" in obj)
                and "name" in obj
                and "policy_id" not in obj
                and "template_id" not in obj
                and "channel_id" not in obj
                and "campus_id" not in obj
                and "building_id" not in obj
                and "rule_id" not in obj
            )
            is_account_match_item = str(obj.get("match_type") or obj.get("type") or "").lower() in {
                "account",
                "username",
                "username_contains",
                "auth_account",
            }
            is_account_subject = str(obj.get("subject_type") or obj.get("target_type") or "").lower() in {
                "account",
                "user",
            }

            result: dict[str, Any] = {}
            for k, v in obj.items():
                kl = k.lower()
                if isinstance(v, str):
                    if kl in ACCOUNT_KEYS:
                        result[k] = self.map_account(v)
                        continue
                    if kl in PERSON_NAME_KEYS:
                        result[k] = self.map_person_name(v)
                        continue
                    if kl == "name" and is_user_dict:
                        result[k] = self.map_person_name(v)
                        continue
                    if kl in {"match_value", "value"} and is_account_match_item:
                        result[k] = self.map_account(v)
                        continue
                    if kl in {"subject_id", "target", "target_id"} and is_account_subject:
                        result[k] = self.map_account(v)
                        continue
                    if kl == "associated_accounts" or kl == "accounts":
                        result[k] = self.map_account(v)
                        continue
                if isinstance(v, list) and kl in {"accounts", "account_ids", "associated_accounts", "usernames"}:
                    result[k] = [
                        self.map_account(item) if isinstance(item, str) else self.anonymize_value(item, kl, False)
                        for item in v
                    ]
                    continue
                result[k] = self.anonymize_value(v, kl, kl == "user")
            return result

        if isinstance(obj, list):
            return [self.anonymize_value(item, parent_key, in_user_object) for item in obj]

        return obj

    def replace_known_tokens_in_text(self, text: str) -> str:
        """二次扫描：替换路径、说明文案或复合字段中残留的已识别真实账号/姓名。"""
        if not text:
            return text
        out = text
        # 按长度降序替换，防止短串破坏长串
        for raw, masked in sorted(self.account_map.items(), key=lambda x: len(x[0]), reverse=True):
            if len(raw) >= 3 and raw in out:
                out = out.replace(raw, masked)
        for raw, masked in sorted(self.name_map.items(), key=lambda x: len(x[0]), reverse=True):
            if len(raw) >= 2 and raw in out:
                out = out.replace(raw, masked)
        return out

    def second_pass(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: self.second_pass(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.second_pass(item) for item in obj]
        if isinstance(obj, str):
            return self.replace_known_tokens_in_text(obj)
        return obj


class SentinelClient:
    def __init__(self, base_url: str, insecure: bool = True, timeout: int = 45) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.cj = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.cj)]
        if insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def login(self, username: str, password: str) -> None:
        payload = json.dumps({"username": username, "password": password}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/auth/login",
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with self.opener.open(req, timeout=self.timeout) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"登录失败: HTTP {resp.status}")

    def get_json(self, path_and_query: str) -> tuple[int, Any]:
        req = urllib.request.Request(
            f"{self.base_url}{path_and_query}",
            headers={"Accept": "application/json"},
            method="GET",
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except Exception as exc:
            print(f"[warn] 请求失败 {path_and_query}: {exc}", file=sys.stderr)
            return 0, None


def extract_items(body: Any) -> list[dict[str, Any]]:
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    if isinstance(body, dict):
        for key in ("items", "records", "data", "results", "observations", "cases", "devices"):
            val = body.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def collect_detail_endpoints(raw_responses: dict[str, Any], max_details: int) -> list[str]:
    details: list[str] = []
    seen: set[str] = set()

    def add(path: str) -> None:
        if path and path not in seen:
            seen.add(path)
            details.append(path)

    # 共享发现详情
    for key in ("/api/v1/shared-access/observations?limit=50&view=traffic", "/api/v1/shared-access/observations?limit=50&view=history&history_basis=shared", "/api/v1/shared-access/observations?limit=50"):
        for item in extract_items(raw_responses.get(key))[:max_details]:
            oid = item.get("observation_id") or item.get("id")
            if oid:
                add(f"/api/v1/shared-access/observations/{urllib.parse.quote(str(oid), safe='')}")
            cid = item.get("case_id")
            if cid:
                add(f"/api/v1/cases/{urllib.parse.quote(str(cid), safe='')}")
            ip = item.get("ip") or item.get("egress_ip")
            if ip:
                q_ip = urllib.parse.quote(str(ip), safe="")
                add(f"/api/v1/ips/{q_ip}/risk")
                add(f"/api/v1/ips/{q_ip}/devices")
                add(f"/api/v1/ips/{q_ip}/activity")
                add(f"/api/v1/ips/{q_ip}/evidence")

    # 人工核验详情
    for item in extract_items(raw_responses.get("/api/v1/shared-access/reviews?limit=50"))[:max_details]:
        rid = item.get("review_id") or item.get("account_id") or item.get("id")
        if rid:
            q_rid = urllib.parse.quote(str(rid), safe="")
            add(f"/api/v1/shared-access/reviews/{q_rid}")
            add(f"/api/v1/shared-access/reviews/{q_rid}/evidence")
            add(f"/api/v1/shared-access/reviews/{q_rid}/executions")

    # 路由器观察详情
    for item in extract_items(raw_responses.get("/api/v1/router-observations?limit=50"))[:max_details]:
        aid = item.get("assessment_id") or item.get("id")
        if aid:
            add(f"/api/v1/router-observations/{urllib.parse.quote(str(aid), safe='')}")

    # 终端详情
    for key in ("/api/v1/device-inventory?limit=50", "/api/v1/discovery/devices?limit=50", "/api/v1/shared-access/devices?limit=50"):
        for item in extract_items(raw_responses.get(key))[:max_details]:
            eid = item.get("endpoint_id") or item.get("device_id") or item.get("id")
            if eid:
                q_eid = urllib.parse.quote(str(eid), safe="")
                add(f"/api/v1/device-inventory/{q_eid}")
                add(f"/api/v1/endpoints/{q_eid}/identity")
                add(f"/api/v1/endpoints/{q_eid}/observations")
                add(f"/api/v1/endpoints/{q_eid}/name-evidence")

    # 案件详情
    for item in extract_items(raw_responses.get("/api/v1/cases?limit=50"))[:max_details]:
        cid = item.get("case_id") or item.get("id")
        if cid:
            add(f"/api/v1/cases/{urllib.parse.quote(str(cid), safe='')}")

    # 处置动作原生记录
    for item in extract_items(raw_responses.get("/api/v1/actions?limit=50"))[:max_details]:
        aid = item.get("action_id") or item.get("id")
        if aid:
            add(f"/api/v1/actions/{urllib.parse.quote(str(aid), safe='')}/native-observations")

    # 上报明细与通知详情
    for item in extract_items(raw_responses.get("/api/v1/behavior-reports/outbox?limit=50"))[:max_details]:
        rid = item.get("report_id") or item.get("id")
        if rid:
            add(f"/api/v1/behavior-reports/outbox/{urllib.parse.quote(str(rid), safe='')}")
    for item in extract_items(raw_responses.get("/api/v1/notifications/outbox?limit=50"))[:max_details]:
        nid = item.get("notification_id") or item.get("id")
        if nid:
            add(f"/api/v1/notifications/outbox/{urllib.parse.quote(str(nid), safe='')}")

    return details


def build_anonymized_snapshot(raw_responses: dict[str, Any], source_label: str) -> dict[str, Any]:
    anonymizer = ConsistentAnonymizer()
    # 第一轮：按结构化字段识别账号与姓名并建立映射表
    first_pass: dict[str, Any] = {}
    for path, body in raw_responses.items():
        first_pass[path] = anonymizer.anonymize_value(body)

    # 第二轮：把路径、query 和文本描述中出现的已知真实账号/姓名一致替换
    final_endpoints: dict[str, Any] = {}
    for path, body in first_pass.items():
        masked_path = anonymizer.replace_known_tokens_in_text(path)
        final_endpoints[masked_path] = {
            "status": 200,
            "body": anonymizer.second_pass(body),
        }

    return {
        "schema_version": "review-snapshot/v1",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "source": source_label,
        "anonymized_counts": {
            "accounts": len(anonymizer.account_map),
            "person_names": len(anonymizer.name_map),
        },
        "endpoints": final_endpoints,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="从 184 只读抓取并脱敏生成演示快照 snapshot.json")
    parser.add_argument("--base-url", default=os.environ.get("SENTINEL_184_URL", "http://127.0.0.1:18080"), help="184 控制面地址（可通过 SSH 端口转发到本机 18080）")
    parser.add_argument("--username", default=os.environ.get("SENTINEL_184_USER", ""), help="184 登录账号")
    parser.add_argument("--password", default=os.environ.get("SENTINEL_184_PASS", ""), help="184 登录密码（建议留空通过交互输入或环境变量传入）")
    parser.add_argument("--max-details", type=int, default=12, help="每类列表最多下钻抓取的详情条数")
    parser.add_argument("--output", default="tools/review-portal/data/snapshot.json", help="脱敏快照输出路径")
    args = parser.parse_args()

    username = args.username or input("184 登录账号: ").strip()
    password = args.password or getpass.getpass("184 登录密码: ")
    if not username or not password:
        print("错误：必须提供 184 登录账号和密码。", file=sys.stderr)
        return 2

    client = SentinelClient(args.base_url)
    print(f"[1/4] 正在登录 {args.base_url} ...", file=sys.stderr)
    client.login(username, password)

    raw_responses: dict[str, Any] = {}
    print(f"[2/4] 正在抓取 {len(STATIC_GET_ENDPOINTS)} 个核心只读接口 ...", file=sys.stderr)
    for ep in STATIC_GET_ENDPOINTS:
        status, body = client.get_json(ep)
        if status == 200 and body is not None:
            raw_responses[ep] = body

    detail_endpoints = collect_detail_endpoints(raw_responses, args.max_details)
    print(f"[3/4] 正在下钻抓取 {len(detail_endpoints)} 个详情/证据接口 ...", file=sys.stderr)
    for ep in detail_endpoints:
        status, body = client.get_json(ep)
        if status == 200 and body is not None:
            raw_responses[ep] = body

    print("[4/4] 正在执行账号与姓名一致性脱敏 ...", file=sys.stderr)
    snapshot = build_anonymized_snapshot(raw_responses, source_label="184-readonly-capture")

    serialized = json.dumps(snapshot, ensure_ascii=False, indent=2)
    if args.output == "-":
        sys.stdout.write(serialized)
    else:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    print(
        f"完成！共 {len(snapshot['endpoints'])} 个接口，"
        f"脱敏账号 {snapshot['anonymized_counts']['accounts']} 个，"
        f"脱敏姓名 {snapshot['anonymized_counts']['person_names']} 个。",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
