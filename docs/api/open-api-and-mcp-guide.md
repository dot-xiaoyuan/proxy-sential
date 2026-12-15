# 深澜防代理监测系统 — 开放查询 API 与 MCP 服务接入指南

> 本文档面向校内网管平台、工单系统、脚本及 AI 助手（MCP 客户端）对接方，所有接口均为**严格只读查询**，不会触发任何下线、封禁或策略修改动作。

---

## 1. 服务地址与鉴权

- **开放查询 API 前缀**：`{{BASE_URL}}/api/v1/open`
- **MCP Streamable HTTP 入口**：`{{BASE_URL}}/api/v1/mcp`

### 1.1 获取 API Token
由系统管理员登录 Web 控制台，进入 **「系统运维 → 开放接口与 MCP」** 创建 API Token：
- 仅调用开放查询接口：勾选 `open-api:read`
- 仅接入 MCP AI 客户端：勾选 `mcp:read`
- 同时使用：两个作用域同时勾选

> Token 明文仅在创建成功时展示一次，请妥善保存；如需停用可随时在后台一键吊销。

### 1.2 认证请求头（任选其一，无需 Cookie/CSRF）
```http
Authorization: Bearer ps_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```
或：
```http
X-API-Key: ps_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

---

## 2. 核心判定口径说明

为了避免校园网动态 IP 复用或“路由器 vs 手机热点”混淆，所有接口统一遵守以下口径：

| 字段 | 取值 | 含义 |
| --- | --- | --- |
| `using_router` | `true` / `false` | **n8n/脚本快捷布尔值**：仅在 `router_verdict == "confirmed"` 时为 `true` |
| `suspected_router` | `true` / `false` | **含疑似线索快捷布尔值**：`router_verdict` 为 `confirmed` 或 `suspected` 时为 `true` |
| `using_shared_proxy` | `true` / `false` | **共享代理快捷布尔值**：`shared_proxy_verdict == "confirmed"` 时为 `true` |
| `router_verdict` | `confirmed` / `suspected` / `none` | **路由器判定结论**：`confirmed` 表示已确认使用路由器，`suspected` 表示存在疑似线索，`none` 表示未发现 |
| `shared_proxy_verdict` | `confirmed` / `suspected` / `none` | **共享代理判定结论**：表示多终端 NAT / 热点共享等行为，与硬件路由器分开标识，不混为一谈 |
| `verdict_scope` | `current` / `history` / `none` | 顶层结论的来源：`current` 来自当前实时在线会话；`history` 表示当前不在线、回退自近 N 天历史记录 |
| `current` | 对象 | 目标**当前实时认证在线**的状态、绑定账号、MAC、品牌型号与识别度（0–100） |
| `history` | 对象 | 近 `days` 天（默认 7 天，可配 1–30 天）的历史观测记录列表 |
| `matches_current_account` | `true` / `false` | 按 IP 查询且该 IP 当前在线时，标记历史记录所属账号是否与当前在线账号一致，防止动态 IP 复用张冠李戴 |

> **防误判机制**：当按 IP 查询时，若该 IP 当前已被一个正常用户分配使用，即便前任用户两天前在该 IP 上挂过路由器，顶层 `router_verdict` 仍以当前在线会话为准返回 `none`，同时在 `history.records` 中标注 `matches_current_account: false`。

---

## 3. 开放查询 API 清单

### 3.1 按 IP 查询是否使用路由器
- **接口**：`GET /api/v1/open/router-status/by-ip`
- **查询参数**：
  - `ip`（必填）：IPv4 或 IPv6 地址，如 `10.133.3.149`
  - `days`（可选）：历史回溯天数，范围 `1–30`，默认 `7`
  - `include_history`（可选）：是否回溯历史观测记录，默认 `true`；高频实时检查可传 `false`（纯内存毫秒级返回，不查历史库）

**请求示例**：
```bash
curl -sS \
  -H "Authorization: Bearer ${API_TOKEN}" \
  "{{BASE_URL}}/api/v1/open/router-status/by-ip?ip=10.133.3.149&days=7"
```

**响应示例**：
```json
{
  "query": { "ip": "10.133.3.149", "days": 7 },
  "as_of": "2026-12-15T04:00:00Z",
  "router_verdict": "confirmed",
  "shared_proxy_verdict": "none",
  "verdict_scope": "current",
  "summary": "当前在线且已确认使用 TP-Link TL-XDR3010 路由器（当前绑定账号 416100260049）",
  "current": {
    "online": true,
    "ip": "10.133.3.149",
    "ip_family": "ipv4",
    "account_id": "416100260049",
    "endpoint_id": "mac:9c:47:82:fa:15:fa",
    "mac": "9c:47:82:fa:15:fa",
    "vlan": "3391",
    "router_verdict": "confirmed",
    "shared_proxy_verdict": "none",
    "is_router": true,
    "device_type": "router",
    "brand": "TP-Link",
    "model": "TL-XDR3010",
    "confidence": 88,
    "evidence_summary": ["命中路由器协议指纹与 OUI 特征"]
  },
  "history": {
    "window_days": 7,
    "router_verdict": "confirmed",
    "shared_proxy_verdict": "none",
    "record_count": 1,
    "records": []
  }
}
```

### 3.2 按认证账号查询是否使用路由器
- **接口**：`GET /api/v1/open/router-status/by-account`
- **查询参数**：
  - `account_id`（必填）：校园网认证账号
  - `days`（可选）：历史回溯天数，范围 `1–30`，默认 `7`
  - `include_history`（可选）：默认 `true`；高频实时检查可传 `false`（毫秒级零库查）

**请求示例**：
```bash
curl -sS \
  -H "Authorization: Bearer ${API_TOKEN}" \
  "{{BASE_URL}}/api/v1/open/router-status/by-account?account_id=416100260049&days=7"
```

### 3.3 批量查询多个 IP 或账号
- **接口**：`POST /api/v1/open/router-status/batch`
- **限制**：`ips` 与 `account_ids` 合计单次最多 `100` 个目标。

**请求示例**：
```bash
curl -sS -X POST \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"ips":["10.133.3.149","10.186.0.34"],"account_ids":["416100260049"],"days":7}' \
  "{{BASE_URL}}/api/v1/open/router-status/batch"
```

### 3.4 分页拉取路由器与共享名单
- **接口**：`GET /api/v1/open/routers`
- **查询参数**：
  - `verdict`（可选）：`all`（默认） / `confirmed` / `suspected`
  - `category`（可选）：`all`（默认） / `router` / `shared_proxy`
  - `online_only`（可选）：`true`（默认，仅当前在线）/ `false`（包含近 `days` 天离线历史）
  - `days`（可选）：`1–30`，默认 `7`
  - `q`（可选）：按 IP、账号、MAC、品牌或型号关键词过滤
  - `page`（可选）：页码，默认 `1`
  - `limit`（可选）：每页数量 `1–100`，默认 `20`

**请求示例**：
```bash
curl -sS \
  -H "Authorization: Bearer ${API_TOKEN}" \
  "{{BASE_URL}}/api/v1/open/routers?category=router&verdict=confirmed&online_only=true&limit=50"
```

### 3.5 Python 调用示例
```python
import requests

BASE_URL = "{{BASE_URL}}"
TOKEN = "ps_live_替换为你的Token"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}

resp = requests.get(
    f"{BASE_URL}/api/v1/open/router-status/by-ip",
    params={"ip": "10.133.3.149", "days": 7},
    headers=HEADERS,
    timeout=10,
)
resp.raise_for_status()
data = resp.json()
print(data["router_verdict"], data["summary"])
```

---

## 4. MCP 服务接入指南（Streamable HTTP）

系统内置标准 **MCP 2025-03-26 Streamable HTTP** 只读服务端，可直接接入 Cursor、Claude Code、Dify、Cherry Studio、Codex 及校内自研 AI Agent。

- **Endpoint**：`{{BASE_URL}}/api/v1/mcp`
- **鉴权**：`Authorization: Bearer <包含 mcp:read 作用域的 Token>`

### 4.1 标准客户端配置示例
```json
{
  "mcpServers": {
    "proxy-sentinel": {
      "type": "http",
      "url": "{{BASE_URL}}/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer ps_live_替换为你的Token"
      }
    }
  }
}
```

### 4.2 已开放只读工具清单
| 工具名 | 用途说明 | 核心参数 |
| --- | --- | --- |
| `check_ip_router_status` | 查询指定 IP 当前及近 N 天是否使用路由器或共享代理 | `ip`（必填）, `days` |
| `check_account_router_status` | 查询指定认证账号名下全部设备是否使用路由器或共享代理 | `account_id`（必填）, `days` |
| `batch_check_router_status` | 批量核查最多 100 个 IP 或认证账号 | `ips`, `account_ids`, `days` |
| `list_router_devices` | 按判定级别、类型、在线状态分页拉取路由器/共享名单 | `verdict`, `category`, `online_only`, `q`, `limit` |
| `get_device_profile` | 查询终端识别档案、历史账号/IP、接入位置与协议指纹 | `endpoint_id` / `ip` / `mac` |
| `get_ip_shared_evidence` | 查询指定 IP 的共享风险摘要与底层证据时间线 | `ip`（必填）, `limit` |
| `get_overview_summary` | 查询当前防代理实时全局态势指标 | 无 |
| `list_behavior_anomalies` | 检索近期异常上网行为告警 | `q`, `category`, `severity`, `status`, `limit` |
| `list_violation_cases` / `get_violation_case` / `get_violation_timeline` / `list_violation_observations` | 查询违规观察案件与观察记录 | `account_id` / `case_id` |

---

## 5. 常见错误码

| HTTP 状态码 | `code` | 说明与处理建议 |
| --- | --- | --- |
| `400` | `invalid_ip` / `invalid_account_id` / `invalid_days` / `batch_limit_exceeded` | 请求参数格式或范围无效，请按参数约束修正 |
| `401` | `authentication_required` | 未携带 Token，或 Token 无效、已过期、已被吊销 |
| `403` | `permission_denied` | Token 缺少对应作用域（`open-api:read` 或 `mcp:read`），或尝试访问非开放接口 |
| `405` | `method_not_allowed` | HTTP 方法不支持（MCP 请使用 `POST`） |
| `429` | `rate_limited` | 单 Token 请求超过限流阈值（默认 120 次/分钟），请按 `Retry-After` 响应头退避重试 |
