# Proxy Sentinel 控制面 API 参考文档（v1）

> **契约基准**：本文档严格对齐 [control-plane-v1.openapi.yaml](../../schemas/control-plane-v1.openapi.yaml) 与 [internal/controlplane/](../../internal/controlplane/) 真实服务端实现。  
> **自动校验命令**：`node scripts/export-api-reference.mjs --check`（契约变更后执行 `--write` 同步全量清单）。  
> **配套错误码文档**：[控制面统一错误码中文映射表（v1）](error-codes-v1.md)。

---

## 1. 版本与基础约定

- **API 版本前缀**：`/api/v1`（所有业务接口均挂载在该前缀下；探针与监控入口位于根路径 `/healthz`、`/readyz`、`/metrics`）。
- **数据格式**：请求与响应均采用 `application/json; charset=utf-8`（导出下载与 Prometheus 指标除外）。
- **时间格式**：统一使用 UTC `RFC3339` / `RFC3339Nano` 字符串（例如 `2026-12-08T10:15:30.123Z`）。
- **观察态与安全红线**：
  - 当策略或连接器处于观察运行模式（`mode=shadow` 或 `observation_only=true`）时，任何入口不得向外部网关/通知渠道发送真实下线、封禁、解封或告警通知；共享处置记录状态明确为“仅记录、未执行”。
  - 主动试算、预览类接口（如 `/violation-cases/{case_id}/release-preview`、`/shared-access/reviews/{id}/disconnect-preview`）仅作本地记录或预检计算，不触发外部动作。

---

## 2. 探针与可观测入口（免业务鉴权）

| 路径 | 方法 | 用途 | 关键语义 |
| --- | --- | --- | --- |
| `/healthz` | `GET` | 进程存活探针 | 返回 `{"status":"alive","checked_at":...}`，仅代表 HTTP 进程存活，不代表存储就绪。 |
| `/readyz` | `GET` | 就绪探针（800ms 整体预算） | 并行检查 `operations`、`storage`（PG/CH）、`authentication`、`identity_ingest`、`collector` 等必需组件；任一必需组件 `unavailable` 返回 `503 not_ready`。可选组件（`statistics_read_model`、`signals`、`discovery_pipeline`、`identity_pipeline`、`inventory_projection`）超时标为 `delayed`/`stale`，不阻塞发布切换。 |
| `/metrics` | `GET` | Prometheus 指标导出 | 导出信号新鲜度（`proxy_sentinel_signal_age_seconds`、`proxy_sentinel_signal_stale`）、根盘容量（`proxy_sentinel_root_filesystem_*`）及运行态统计指标。 |

---

## 3. 认证、授权与请求头规范

### 3.1 认证方式（`securitySchemes`）

| 机制名称 | 适用接口范围 | 传递方式 | 说明 |
| --- | --- | --- | --- |
| `SessionCookie` + CSRF | 绝大多数管理端与查询接口 | Cookie: `proxy_sentinel_session` + Header: `X-CSRF-Token` | 通过 `POST /api/v1/auth/login` 或 OIDC 登录获取；Cookie 设置 `HttpOnly`、`SameSite=Strict`，有效期 12 小时；所有非 `GET/HEAD` 写请求必须携带与当前会话一致的 `X-CSRF-Token`。 |
| `IdentityBearer` | `/api/v1/integrations/identity/*` | `Authorization: Bearer <token>` + `Idempotency-Key` | 专用身份接入与桥接同步凭据（由 `PROXY_SENTINEL_IDENTITY_INGEST_KEY` 配置），禁止混用浏览器用户会话。 |
| `ProductPolicyBearer` | `/api/v1/integrations/product-policy/snapshots` | `Authorization: Bearer <token>` + `Idempotency-Key` | 专用只读产品/控制策略目录快照同步凭据。 |
| `HMAC-SHA256` 签名 | `/api/v1/actions/callback` 及北向连接器出站请求 | `X-Proxy-Sentinel-Timestamp`、`X-Proxy-Sentinel-Signature`、`Idempotency-Key` | 签名原文为 `timestamp + "." + raw_body`，使用共享 `secret` 计算 HMAC-SHA256 十六进制摘要；接收端拒绝超过 5 分钟的时间戳偏移。 |

### 3.2 RBAC 角色与权限边界

服务端中间件（`internal/controlplane/server.go` `requiredPermission`）是唯一权限边界，越权统一返回 `403 permission_denied`。

| 角色 | 典型能力范围 | 禁止操作示例 |
| --- | --- | --- |
| `viewer` | 风险、证据、事件、终端、态势、案件、审计日志、授权状态只读 | 案件复核、写标注、动作预览/执行、系统配置 |
| `reviewer` | 包含 `viewer`，增加案件分派、评论、状态流转与共享/异常行为复核 | 终端登记、影子/真实动作执行、规则/连接器配置 |
| `operator` | 包含 `reviewer`，增加终端实名登记、影子动作执行与人工撤销 | 校区/组织架构维护、4K 接入配置、指纹库更新、用户与授权管理 |
| `admin` | 全部管理权限（`users:manage`、`integrations:write`、`policies:manage`、`policies:authorize` 等） | 受全局 `--read-only` 应急开关与真实模式 7 天影子准入门槛约束 |

### 3.3 幂等键、请求体限制与全局门禁

1. **幂等键（`Idempotency-Key`）**：所有身份批次投递、产品目录快照、北向处置下发、异步导出/任务创建及释放观察预览必须携带稳定 `Idempotency-Key`。同一幂等键重复提交不同载荷会返回 `409 idempotency_conflict` 或 `409 identity_batch_conflict`。
2. **请求体大小上限**（`server.go:740-752`）：
   - 默认写接口上限：`4 MiB`；
   - 身份事件与耐久批次（`/integrations/identity/events`、`/integrations/identity/event-batches`）：`8 MiB`；
   - 设备指纹库/应用特征库导入与校验（`/device-fingerprint-library/import`、`/device-fingerprint-library/validate`、`/application-library/import`）：`32 MiB`；
   - 大文件快照上传：走分片上传通道 `/integrations/identity/snapshot-uploads`。
3. **全局只读熔断（`--read-only`）**：优先级高于任何角色权限，拦截普通业务写操作并返回 `403 read_only`（仅放行本地观察记录 `/violation-cases/{case_id}/release-preview`、只读 MCP `/mcp` 及显式配置的 4K/组织/授权管理受控入口）。
4. **License 门禁**：启用强制授权检查且系统未授权/已过期时，除登录、会话、授权状态/激活/同步、健康检查外，其余接口统一返回 `402 license_required`。

---

## 4. 统一错误响应与分页约定

### 4.1 标准错误体结构

所有失败响应（`4xx` / `5xx`）均返回 `ErrorResponse` JSON 对象：

```json
{
  "code": "permission_denied",
  "message": "required permission: policies:manage"
}
```

- 客户端**必须以 `code` 字段作为程序化分支依据**，`message` 仅用于日志记录或人工提示（服务端对 `5xx` 及含 SQL/驱动/文件路径的内部错误会自动脱敏为 `"internal storage or service error"`）。
- 完整错误码中文解释与重试建议见：[控制面统一错误码中文映射表（v1）](error-codes-v1.md)。

### 4.2 游标分页与定位约定

- 高基数列表接口（如 `/events`、`/device-inventory`、`/discovery/devices`、`/policy-decisions`、`/shared-access/reviews`、`/audit-logs`）采用绑定筛选条件与排序的不透明游标 `cursor` + `limit`，禁止使用深 `OFFSET` 全表扫描。
- 配套端点规范：
  - `.../metadata`：返回分类统计摘要、数据覆盖时间与可用筛选项；
  - `.../position`：根据目标 ID 或跳转页码返回对应的游标位置，用于无深翻页瓶颈的页码跳转。

---

## 5. 客户接入示例

### 5.1 管理员登录并携带 CSRF Token 创建/更新策略

```bash
# 1. 登录并保存 Cookie，同时从响应 JSON 提取 csrf_token
CSRF_TOKEN=$(curl -fsS -c /tmp/ps-cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"YourStrongPassword12!"}' \
  https://control-plane.example.edu.cn/api/v1/auth/login | jq -r '.csrf_token')

# 2. 携带 Cookie 与 X-CSRF-Token 查询并提交写操作
curl -fsS -b /tmp/ps-cookies.txt \
  -H "X-CSRF-Token: ${CSRF_TOKEN}" \
  https://control-plane.example.edu.cn/api/v1/policies
```

### 5.2 外部认证系统投递身份批次（Bearer + Idempotency-Key）

```bash
BATCH_KEY="ncu-4k-batch-20261208-0001"
curl -fsS -X POST \
  -H "Authorization: Bearer ${PROXY_SENTINEL_IDENTITY_INGEST_KEY}" \
  -H "Idempotency-Key: ${BATCH_KEY}" \
  -H 'Content-Type: application/json' \
  -d '{"source":"ncu-srun4k","sensor_id":"ncu-184","records":[...]}' \
  https://control-plane.example.edu.cn/api/v1/integrations/identity/event-batches

# 查询异步入库与投影进度（HTTP 202 仅代表耐久接收，完成态以本接口为准）
curl -fsS \
  -H "Authorization: Bearer ${PROXY_SENTINEL_IDENTITY_INGEST_KEY}" \
  "https://control-plane.example.edu.cn/api/v1/integrations/identity/event-batches/${BATCH_KEY}"
```

### 5.3 北向回调签名校验示例（Python）

```python
import hmac, hashlib, time

def verify_callback(secret: str, timestamp: str, raw_body: bytes, signature: str) -> bool:
    if abs(time.time() - int(timestamp)) > 300:
        return False
    payload = timestamp.encode("utf-8") + b"." + raw_body
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
```

---

## 6. 全量接口契约与数据模型（自动生成校验区）

<!-- BEGIN GENERATED: OPENAPI_REFERENCE -->
- **OpenAPI 契约版本**：`1.0.0`（OpenAPI `3.1.0`）
- **服务基础路径**：`/api/v1`
- **对外接口总数**：`310` 个 HTTP 操作
- **公共 Schema / 响应组件数**：`295` 个模型定义，`5` 个公共错误响应

### 业务域接口规模汇总

| 业务域 | 接口数量 | 说明 |
| --- | ---: | --- |
| 共享上网检测与复核 | 40 | 共享上网观察记录、人工复核队列、共享终端画像与下线预览/执行 |
| 网络发现与设备资产 | 34 | 主动/被动设备发现源、扫描任务、位置游标与候选关联 |
| 北向处置连接器与深澜 4K 集成 | 49 | 北向动作提交、回调、紧急停止与连接器配置 |
| 防代理策略、执行与黑白名单 | 22 | 防代理策略配置、延迟复验与错峰执行窗口、模拟试算 |
| 终端档案与设备指纹 | 30 | 终端库存快照列表、元数据与定位游标 |
| DPI 协议流与 AI 中转识别 | 20 | DPI 深度包检测概览、协议流与指纹冲突 |
| 认证与会话管理 | 5 | 本地登录、登出及 OIDC 单点登录鉴权入口 |
| 授权与许可管理 | 3 | 离线/在线 License 状态查询、RSA 激活与同步 |
| 异常上网行为分析与外发 | 25 | 异常上网行为体检、规则配置与人工复核 |
| 系统运维、审计、导出与权限 | 31 | 系统运行状态、导出任务、异步任务、审计日志与用户/组织/通知配置 |
| 风险评分与 IP 取证 | 19 | 风险快照、流式当前态及取证明细查询 |
| 运营总览与活动态势 | 3 | 运营总览工作台、在线指标与统计口径汇总 |
| 其他接口 | 16 | 控制面扩展接口 |
| 标准事件与采集诊断 | 13 | ClickHouse 标准事件明细、计数与索引/正文分离检索 |

### 全量接口契约清单（与 `schemas/control-plane-v1.openapi.yaml` 同步）

#### 共享上网检测与复核（40）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/violation-cases` | `listViolationCases` | account_id(query), cursor(query), limit(query) | 无 | 200; 503 | Read-only paginated violation observations; requires cases:read. Simulated notices never represent delivery. |
| `GET` | `/violation-cases/{case_id}` | `getViolationCase` | case_id(path,必填) | 无 | 200; 404 | Read one observation case; requires cases:read. |
| `GET` | `/violation-cases/{case_id}/timeline` | `getViolationCaseTimeline` | case_id(path,必填), limit(query) | 无 | 200 | Bounded case-linked observation timeline; requires cases:read. |
| `POST` | `/violation-cases/{case_id}/release-preview` | `previewViolationRelease` | case_id(path,必填) | 无 | 200 | Record a proposed manual release with reason and Idempotency-Key; no external request. Requires cases:write. |
| `GET` | `/violation-observations` | `listViolationObservations` | account_id(query), cursor(query), limit(query) | 无 | 200 | Read-only observation records; requires cases:read. |
| `GET` | `/violation-dashboard` | `getViolationDashboard` | 无 | 无 | 200 | Seven-day observation counts; requires cases:read. |
| `POST` | `/mcp` | `violationReadOnlyMCP` | 无 | 无 | 200 | Authenticated read-only MCP JSON-RPC tools; requires cases:read. No action tools exist. |
| `GET` | `/shared-access/reviews` | `listSharedAccessReviews` | limit(query), cursor(query), snapshot(query) | 无 | 200:`object` | Requires cases:read. Stable database keyset pagination by created_at and review_id. Empty does not prove no shared behavior. |
| `GET` | `/shared-access/reviews/{id}` | `getSharedAccessReview` | id(path,必填) | 无 | 200:`SharedAccessReview`; 404 | Requires cases:read. Latest evidence summary and latest human conclusion; full histories are loaded separately. |
| `GET` | `/shared-access/reviews/{id}/evidence` | `listSharedReviewEvidence` | id(path,必填), limit(query), cursor(query), snapshot(query) | 无 | 200:`SharedReviewHistoryPage` | Requires cases:read. Append-only versions descending. Bounded original references are a summary and not a full packet history. |
| `GET` | `/shared-access/reviews/{id}/executions` | `listSharedReviewExecutions` | id(path,必填), limit(query), cursor(query), snapshot(query) | 无 | 200:`SharedReviewHistoryPage` | Requires cases:read. Only explicitly linked actions; does not attach unrelated account actions. |
| `POST` | `/shared-access/reviews/{id}/conclusion` | `concludeSharedAccessReview` | id(path,必填) | application/json (`object`) | 200; 409 | Requires cases:write. Version-bound human conclusion and audit saved atomically. Never grants punishment authority. |
| `POST` | `/shared-access/reviews/{id}/disconnect-preview` | `previewSharedReviewDisconnect` | id(path,必填) | 无 | 202:`OperationTask`; 403; 404 | Requires actions:execute and cases:read. Durable task queries complete authoritative identity and current evidence; completed task result is SharedDisconnectPreview. Does not send controls. |
| `POST` | `/shared-access/reviews/{id}/disconnect` | `confirmSharedReviewDisconnect` | id(path,必填), Idempotency-Key(header,必填) | application/json (`object`) | 202:`OperationTask`; 400; 403; 404 | Requires integrations:write, actions:execute and cases:write. Explicit yuantong test only, shadow connector, immutable 15-minute grant and five-minute account/scope cooldown. Task result contains grant_id and action_ids. Accepted does not prove offline. Every send revalidates current authority, evidence, exceptions and emergency stop. User logout is a separate unsupported capability. |
| `GET` | `/shared-access/status` | `getSharedAccessStatus` | 无 | 无 | 200:`object` | Requires identity:read. Explicit unknown or blocked states are returned until independently verified. Configured does not mean healthy. |
| `GET` | `/shared-access/devices` | `listSharedDeviceProfiles` | keyword(query), role(query), identity_state(query), router_status(query), current_shared(query), account_conflict(query), has_account(query), limit(query), cursor(query) | 无 | 200:`SharedDeviceProfilePage`; 503 | Materialized shared/network device profiles; requires cases:read. The request reads only the durable PostgreSQL projection and never performs identity joins or traffic aggregation. |
| `GET` | `/shared-access/devices/{profile_id}` | `getSharedDeviceProfile` | profile_id(path,必填) | 无 | 200:`SharedDeviceProfileDetail`; 404; 503 | Materialized current profile and its retained account, address, identity and sharing transitions; requires cases:read. |
| `GET` | `/shared-access/observations` | `listSharedBehaviorObservations` | from(query), to(query), outcome(query), view(query), history_basis(query), keyword(query), ip(query), status(query), router_only(query), coverage_state(query), confidence_min(query), confidence_max(query), sort(query), limit(query), page(query), cursor(query) | 无 | 200:`SharedBehaviorPage`; 400 | Passive shared-gateway behavior observations; requires cases:read. Results are shadow-only and never authorize enforcement. |
| `GET` | `/shared-access/observations/summary` | `getSharedBehaviorReport` | window(query) | 无 | 200:`SharedBehaviorReport`; 503 | Current mirror observations within the existing unexpired traffic view. Requires cases:read. |
| `GET` | `/shared-access/observations/{observation_id}` | `getSharedBehaviorObservation` | observation_id(path,必填) | 无 | 200:`SharedBehaviorDetail`; 404 | Shared-gateway score, evidence references, router correlation and immutable decision history; requires cases:read. |
| `GET` | `/shared-access/scoring-config` | `getSharedScoringConfig` | 无 | 无 | 200:`SharedScoringConfig`; 503 | Read active shared-access scoring weights and signal switches. Requires risks:read or policies:read. |
| `PUT` | `/shared-access/scoring-config` | `updateSharedScoringConfig` | 无 | application/json (`UpdateSharedScoringConfigRequest`) | 200:`SharedScoringConfig`; 400; 503 | Update shared-access scoring weights or signal switches (partial or full). Requires policies:manage. Allowed in read-only observation mode. |
| `POST` | `/shared-access/scoring-config/reset` | `resetSharedScoringConfig` | 无 | 无 | 200:`SharedScoringConfig`; 503 | Reset shared-access scoring weights and signal switches to default values. Requires policies:manage. Allowed in read-only observation mode. |
| `GET` | `/cases` | `listCases` | limit(query), cursor(query), q(query), status(query), assignee_id(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), include_router_observations(query), window(query) | 无 | 200:`RiskCaseListResponse` | - |
| `GET` | `/cases/{case_id}` | `getCase` | case_id(path,必填) | 无 | 200:`RiskCase`; 404:NotFound | - |
| `GET` | `/cases/{case_id}/history/{kind}` | `getCaseHistory` | case_id(path,必填), kind(path,必填), limit(query), cursor(query) | 无 | 200:`CaseHistoryResponse`; 404:NotFound | - |
| `POST` | `/cases/{case_id}/assign` | `assignCase` | case_id(path,必填) | application/json (`object`) | 200:`RiskCase` | - |
| `POST` | `/cases/{case_id}/status` | `updateCaseStatus` | case_id(path,必填) | application/json (`object`) | 200:`RiskCase` | - |
| `POST` | `/cases/{case_id}/priority` | `updateCasePriority` | case_id(path,必填) | application/json (`object`) | 200:`RiskCase` | - |
| `POST` | `/cases/{case_id}/disposition` | `resolveCaseDisposition` | case_id(path,必填) | application/json (`object`) | 200:`RiskCase` | - |
| `POST` | `/cases/{case_id}/comments` | `commentCase` | case_id(path,必填) | application/json (`object`) | 200:`RiskCase` | - |
| `POST` | `/cases/batch` | `mutateCasesBatch` | 无 | application/json (`object`) | 200; 409 | - |
| `GET` | `/proxy-reviews` | `listProxyReviews` | sensor_id(query), window(query), limit(query), cursor(query), q(query), ecosystem(query), view(query) | 无 | 200:`ProxyReviewResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/proxy-reviews/{case_id}` | `getProxyReview` | case_id(path,必填), window(query) | 无 | 200:`ProxyReviewCase`; 404:NotFound | - |
| `GET` | `/shared-access/reviews/position` | `-` | snapshot(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/shared-access/reviews/metadata` | `-` | snapshot(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |
| `GET` | `/shared-access/reviews/{id}/evidence/position` | `-` | id(path,必填), snapshot(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews/{id}/evidence. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/shared-access/reviews/{id}/evidence/metadata` | `-` | id(path,必填), snapshot(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews/{id}/evidence. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |
| `GET` | `/shared-access/reviews/{id}/executions/position` | `-` | id(path,必填), snapshot(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews/{id}/executions. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/shared-access/reviews/{id}/executions/metadata` | `-` | id(path,必填), snapshot(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /shared-access/reviews/{id}/executions. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |

#### 网络发现与设备资产（34）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/discovery/types` | `getDiscoveryTypes` | 无 | 无 | 200:`DiscoveryTypeCatalogue`; 500 | Scoped device discovery data; requires identity:read. |
| `GET` | `/discovery/snmp-candidates` | `listDiscoverySNMPCandidates` | 无 | 无 | 200:`object`; 403:Forbidden | Candidate SNMP discovery targets requiring operator review; requires identity:read. |
| `GET` | `/discovery/chassis-candidates` | `getDiscoveryChassisCandidates` | window(query) | 无 | 200:`DiscoveryChassisCandidateList`; 400; 500 | Candidate same-chassis links between an LLDP/CDP neighbor without a management address and a discovered network endpoint sharing its vendor prefix; requires identity:read. A candidate never merges identities without operator confirmation. |
| `GET` | `/discovery/coverage` | `getDiscoveryCoverage` | 无 | 无 | 200:`DiscoveryCoverage`; 500 | Scoped device discovery data; requires identity:read. |
| `GET` | `/discovery/trends` | `getDiscoveryTrends` | days(query) | 无 | 200:`DiscoveryTrends`; 400; 500 | Newly seen endpoint profiles per UTC day; requires identity:read. |
| `GET` | `/discovery/passive-signals` | `getDiscoveryPassiveSignals` | ips(query), macs(query) | 无 | 200:`DiscoveryPassiveSignals` | Mirror-only identification clues for at most 100 page IPs and MACs; requires identity:read. |
| `GET` | `/discovery/handshake-clues` | `getDiscoveryHandshakeClues` | sensor_id(query,必填), campus_id(query,必填), access_domain(query,必填), ip(query,必填) | 无 | 200:`DiscoveryHandshakeClues`; 400; 500 | Bounded mirror handshake clues for one current sensor/IP in device detail; requires identity:read and an explicit CIDR-limited discovery-to-handshake scope mapping. IP reuse or sharing can make attribution uncertain. |
| `GET` | `/discovery/observed-ports` | `getDiscoveryObservedPorts` | targets(query) | 无 | 200:`DiscoveryObservedPorts`; 500 | Mirror-observed access destinations for at most 50 current sensor/IP pairs; requires identity:read. Does not prove an open port on the device. |
| `GET` | `/discovery/service-clues` | `getDiscoveryServiceClues` | targets(query) | 无 | 200:`DiscoveryServiceClues`; 500 | Mirror-observed service announcements for at most 50 sensor/MAC pairs; requires identity:read. |
| `GET` | `/discovery/statistics` | `getDiscoveryStatistics` | 无 | 无 | 200:`DiscoveryStatistics`; 500 | Independent incremental discovery statistics; requires identity:read. |
| `GET` | `/discovery/history` | `getDiscoveryHistory` | device_id(query,必填), limit(query), cursor(query), snapshot(query) | 无 | 200:`DiscoveryHistoryPage`; 400; 500 | Scoped device discovery change history; requires identity:read. A supplied snapshot fixes the ingestion-time upper bound. Cursor remains bound to device and stream generation. Evidence receipts are verified on the requested page. |
| `GET` | `/discovery/history/metadata` | `getDiscoveryHistoryMetadata` | device_id(query,必填), snapshot(query) | 无 | 200:`IndexedPageMetadata`; 400; 500 | Independent count of the selected device change index at the ingestion-time snapshot; requires identity:read. Counts records in the active stream generation when present, otherwise the legacy change index. No evidence bodies are loaded or verified by this count. |
| `GET` | `/discovery/history/position` | `getDiscoveryHistoryPosition` | device_id(query,必填), page(query), limit(query), snapshot(query) | 无 | 200:`NumberedPagePosition`; 400; 500 | Locate the preceding and first target change keys without loading earlier evidence bodies; requires identity:read. Use the returned cursor and same snapshot with the history list. Page one returns an empty cursor, including for an empty index. |
| `GET` | `/discovery/receipt` | `getStreamDiscoveryReceipt` | epoch(query,必填), scope_id(query,必填), event_key(query,必填) | 无 | 200:`StreamDiscoveryReceipt`; 400; 404; 500 | Per-event fresh-stream projection receipt; requires identity:read. A repeated observation has its own receipt even when the device state update is coalesced. read_observed_at proves the receipt was query-visible by that API read; projected_at is a transaction timestamp and can precede commit. |
| `GET` | `/discovery/receipts` | `getStreamDiscoveryReceipts` | epoch(query,必填), scope_id(query,必填), event_key(query,必填) | 无 | 200:`object`; 400; 500 | Bounded exact-key receipt lookup for fresh-stream visibility checks; requires identity:read. Missing keys remain explicit gaps at checked_at. The caller must retain each missing key's durable journal acceptance time to measure its unfinished delay. |
| `GET` | `/discovery/nodes` | `-` | 无 | 无 | 200:`object` | Discovery worker heartbeat; requires identity:read. |
| `GET` | `/discovery/sources` | `getDiscoverySources` | 无 | 无 | 200:`object` | Scoped discovery data; requires identity:read. Does not change terminal last_seen or risk identity. |
| `POST` | `/discovery/sources` | `-` | 无 | application/json (`object`) | 200; 409 | Requires integrations:write. Credentials are write-only and encrypted; versions use optimistic concurrency. Scan changes disable scheduling and invalidate prior trial. |
| `GET` | `/discovery/devices` | `getDiscoveryDevices` | type(query), protocol(query), state(query), domain(query), vlan(query), view(query), mode(query), window(query), search(query), type(query), category(query), capability(query), random_mac(query), os(query), limit(query), cursor(query) | 无 | 200:`DiscoveryDevicePage`; 400 | Versioned device state with optional last-observation window; requires identity:read. Does not claim online state or create terminal identities. |
| `GET` | `/discovery/devices/metadata` | `getDiscoveryDeviceMetadata` | type(query), protocol(query), state(query), domain(query), vlan(query), view(query), mode(query), window(query), search(query), category(query), capability(query), random_mac(query), os(query) | 无 | 200:`DiscoveryDeviceMetadata`; 400; 409; 500 | Exact filtered count of discovered devices grouped by source scope and trusted endpoint or MAC identity, falling back to the discovery key. Uses the same current-index grouping and filters as the indexed discovery list. Does not claim a physical terminal census. Cursor, offset and limit are ignored. Requires identity:read. |
| `GET` | `/router-observations` | `listRouterObservations` | keyword(query), ip(query), mac(query), vlan(query), brand(query), model(query), role(query), status(query), include_candidates(query), source(query), confidence_min(query), confidence_max(query), first_seen_from(query), first_seen_to(query), last_seen_from(query), last_seen_to(query), infrastructure(query), has_auth_binding(query), limit(query), cursor(query) | 无 | 200:`RouterAssessmentPage` | Passive Huawei/H3C router observations in shadow mode; requires identity:read and never triggers enforcement. |
| `GET` | `/router-observations/summary` | `getRouterObservationReport` | 无 | 无 | 200:`RouterObservationReport`; 503 | Counts current addressed router observations once per device using the router list winner order. Requires identity:read. |
| `GET` | `/router-observations/{assessment_id}` | `getRouterObservation` | assessment_id(path,必填) | 无 | 200:`RouterObservationDetail`; 404 | Passive router observation details, evidence timeline and status history; requires identity:read. |
| `GET` | `/discovery/tasks` | `getDiscoveryTasks` | 无 | 无 | 200:`object` | Scoped discovery data; requires identity:read. Does not change terminal last_seen or risk identity. |
| `GET` | `/discovery/summary` | `getDiscoverySummary` | 无 | 无 | 200:`object` | Scoped discovery data; requires identity:read. Does not change terminal last_seen or risk identity. |
| `GET` | `/discovery/scan-profiles` | `getDiscoveryScanProfiles` | 无 | 无 | 200:`object` | Scoped discovery data; requires identity:read. Does not change terminal last_seen or risk identity. |
| `POST` | `/discovery/scan-profiles` | `-` | 无 | application/json (`object`) | 200; 409 | Requires integrations:write. Credentials are write-only and encrypted; versions use optimistic concurrency. Scan changes disable scheduling and invalidate prior trial. |
| `GET` | `/discovery/endpoint-evidence` | `getDiscoveryEndpointEvidence` | 无 | 无 | 200:`object` | Scoped discovery data; requires identity:read. Does not change terminal last_seen or risk identity. |
| `POST` | `/discovery/sources/{id}/poll` | `-` | id(path,必填) | application/json (`object`) | 200; 202; 400; 409 | Queue immutable SNMP snapshot; requires integrations:write. |
| `POST` | `/discovery/tasks/{id}/stop` | `-` | id(path,必填) | application/json (`object`) | 200; 202; 400; 409 | Cancel a pending or running task; requires integrations:write. |
| `POST` | `/discovery/scan-profiles/{id}/trial` | `-` | id(path,必填) | application/json (`object`) | 200; 202; 400; 409 | Queue a bounded manual scan; requires integrations:write. |
| `POST` | `/discovery/scan-profiles/{id}/schedule` | `-` | id(path,必填) | application/json (`object`) | 200; 202; 400; 409 | Enable or disable scheduling; current version trial required; requires integrations:write. |
| `POST` | `/discovery/preview` | `-` | 无 | application/json (`object`) | 200; 202; 400; 409 | Preview explicit allowed targets without network probes; requires integrations:write. |
| `GET` | `/discovery/devices/position` | `-` | type(query), protocol(query), state(query), domain(query), vlan(query), view(query), mode(query), window(query), search(query), type(query), category(query), capability(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /discovery/devices. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |

#### 北向处置连接器与深澜 4K 集成（49）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/actions/connectors/{id}/identity-source` | `getManagedIdentitySource` | id(path,必填) | 无 | 200:`ManagedIdentitySource` | Requires integrations:write. Returns public configuration and current sync status; never returns credentials. |
| `PUT` | `/actions/connectors/{id}/identity-source` | `saveManagedIdentitySource` | id(path,必填) | application/json (`object`) | 200:`ManagedIdentitySource`; 409 | Synchronous version-checked save, resets authority until successful complete reconciliation. Requires integrations:write. Blank token preserves only the same inventory URL. |
| `POST` | `/integrations/identity/bridge/catalog-snapshots` | `postIdentityBridgeCatalogSnapshot` | 无 | 无 | 200 | Upload read-only 4K bridge product/control catalog snapshot. |
| `POST` | `/integrations/identity/bridge/heartbeat` | `postIdentityBridgeHeartbeat` | 无 | 无 | 200 | Report 4K identity bridge liveness and queue telemetry. |
| `GET` | `/integrations/identity/bridge/runtime-config` | `getIdentityBridgeRuntimeConfig` | 无 | 无 | 200 | Fetch active read-only runtime configuration for 4K identity bridge. |
| `GET` | `/actions/connectors` | `listActionConnectors` | 无 | 无 | 200:`object` | - |
| `POST` | `/actions/connectors` | `saveActionConnector` | 无 | application/json (`object`) | 200:`ActionConnector` | - |
| `GET` | `/actions/connectors/{connector_id}/account-preview` | `previewNativeAccountDisconnect` | connector_id(path,必填), account_id(query,必填) | 无 | 200:`object`; 400; 404; 409; 503 | Read-only account targets for one configured source. Requires actions:read; never authorizes execution or proves global account coverage. |
| `POST` | `/actions/connectors/{connector_id}/account-preview` | `startNativeAccountDisconnectPreview` | connector_id(path,必填), account_id(query,必填) | 无 | 200:`object`; 202:`OperationTask`; 400; 404; 409; 503 | Start an asynchronous read-only account preview operation task for one configured source. Requires actions:read. |
| `GET` | `/actions/connectors/{connector_id}/4k-database` | `getFourKDatabase` | connector_id(path,必填) | 无 | 200:`FourKDatabaseResponse` | Requires integrations:write. Returns database configuration without passwords or appSecret. |
| `POST` | `/actions/connectors/{connector_id}/4k-database` | `checkFourKDatabase` | connector_id(path,必填) | 无 | 202:`OperationTask`; 502 | Returns a persisted operation task (202); query /tasks/{task_id} for the authorization check result. Requires integrations:write. SELECT only in a read-only MySQL transaction. Selects enabled unexpired authorization, requiring an explicit ID if multiple are available. Does not verify management API or issue a disconnect. |
| `PUT` | `/actions/connectors/{connector_id}/4k-database` | `saveFourKDatabase` | connector_id(path,必填) | application/json (`FourKDatabaseConfig`) | 200:`FourKDatabaseResponse` | Requires integrations:write. Encrypts database password; an omitted or empty password preserves the existing password. Performs no remote database I/O. |
| `POST` | `/actions/connectors/{connector_id}/test` | `testActionConnector` | connector_id(path,必填) | 无 | 200:`object`; 202:`OperationTask` | - |
| `POST` | `/actions/connectors/{connector_id}/4k-sync` | `syncFourKInformation` | connector_id(path,必填) | application/json (`object`) | 200:`FourKSyncResult`; 202:`OperationTask`; 409 | Verifies saved 4K authorization and management API, requires fresh complete identity and product snapshots, and registers the connector's verified execution capabilities. It never creates a policy, policy stage or enforcement action. |
| `POST` | `/actions/emergency-stop` | `updateActionEmergencyStop` | 无 | application/json (`object`) | 200 | - |
| `GET` | `/actions` | `listActions` | limit(query), cursor(query), seek(query) | 无 | 200:object | - |
| `POST` | `/actions/execute` | `executeAction` | Idempotency-Key(header,必填) | application/json (`object`) | 202:`EnforcementAction` | - |
| `GET` | `/actions/{action_id}` | `getAction` | action_id(path,必填) | 无 | 200:`EnforcementAction`; 404:NotFound | - |
| `GET` | `/actions/{action_id}/native-observations` | `listNativeActionObservations` | action_id(path,必填), before(query), limit(query) | 无 | 200:`NativeObservationPage`; 400; 404:NotFound; 503 | Requires actions:read. Append-only observations in insertion order; not proof of completed account enforcement. |
| `POST` | `/actions/{action_id}/revoke` | `revokeAction` | action_id(path,必填) | 无 | 200:`EnforcementAction`; 202:`EnforcementAction`; 409; 503 | Stops pending native disconnect dispatch or requests release for a reversible action. An explicit operator request may requeue the same blocked recovery or a recovery that exhausted its three transport failures, preserving its key, lease and cumulative failures; a subsequent transport failure remains terminal. Native cancellation cannot recall an already sent request or restore a disconnected session. |
| `POST` | `/actions/callback` | `acceptActionCallback` | X-Proxy-Sentinel-Timestamp(header,必填), X-Proxy-Sentinel-Signature(header,必填) | application/json (`object`) | 200; 401 | - |
| `POST` | `/integrations/identity/event-batches` | `acceptDurableIdentityBatch` | Idempotency-Key(header,必填) | application/json (`object`) | 202:`IdentityDurableReceipt`; 409; 429; 503 | Version 2 durable inbox. A receipt acknowledges PostgreSQL commit only; identity processing and raw export are independent. Retry an identical request with the same key. Ordinary 2xx responses are not acknowledgements. |
| `GET` | `/integrations/identity/event-batches/{batch_id}` | `getDurableIdentityBatchStatus` | batch_id(path,必填) | 无 | 200:`object`; 401; 404; 503 | Returns archive and projection progress independently. HTTP 202 from submission confirms durable acceptance only. |
| `GET` | `/integrations/identity/snapshot-publication` | `identitySnapshotPublication` | source(query,必填), sensor_id(query,必填), campus_id(query,必填), access_domain(query,必填), snapshot_id(query,必填) | 无 | 200:`object` | - |
| `POST` | `/integrations/identity/events` | `ingestIdentityEvents` | Idempotency-Key(header,必填) | application/json (`object`) | 202 | - |
| `POST` | `/integrations/identity/snapshots` | `commitIdentitySnapshot` | Idempotency-Key(header,必填) | application/json (`IdentitySnapshotRequest`) | 200:`IdentitySnapshotReceipt`; 202:`IdentitySnapshotReceipt`; 400; 401; 403; 409; 503 | Atomically submit one complete online inventory for a source, sensor, campus and access domain. Requires the identity integration token and respects the global read-only switch. Incomplete inventories never close sessions. Maximum 10000 sessions per scope; do not split an inventory into independently complete requests. |
| `POST` | `/integrations/identity/snapshot-uploads` | `createIdentitySnapshotUpload` | 无 | application/json (`IdentitySnapshotUploadCreate`) | 200; 202 | Creates a bounded staged upload for a complete identity snapshot of up to 200000 address records. |
| `PUT` | `/integrations/identity/snapshot-uploads/{upload_id}/chunks/{chunk_index}` | `putIdentitySnapshotUploadChunk` | upload_id(path,必填), chunk_index(path,必填) | application/json (array\<`object`\>) | 200; 202; 409 | - |
| `POST` | `/integrations/identity/snapshot-uploads/{upload_id}/commit` | `commitIdentitySnapshotUpload` | upload_id(path,必填) | 无 | 200; 202; 409 | - |
| `GET` | `/integrations/identity/status` | `getIdentityIngestStatus` | 无 | 无 | 200:`object` | - |
| `GET` | `/integrations/identity/bridge` | `getIdentityBridge` | 无 | 无 | 200:`IdentityBridge` | Returns the public NCU legacy 4K bridge configuration and current runtime status; requires actions:read. |
| `PUT` | `/integrations/identity/bridge` | `updateIdentityBridge` | 无 | application/json (`object`) | 202 | Updates only the authoritative 4K host and starts a safe background switch; requires integrations:write. |
| `POST` | `/integrations/identity/bridge/quarantine/clear` | `clearIdentityBridgeQuarantine` | 无 | 无 | 200:`object` | Clears accumulated malformed/unusable messages from the local 4K identity bridge quarantine queue; requires integrations:write. |
| `GET` | `/integrations/identity/bridge/runs` | `listIdentityBridgeRuns` | kind(query), status(query), limit(query), cursor(query), seek(query) | 无 | 200:object | Lists realtime event batches, complete snapshots and configuration switches; requires actions:read. |
| `POST` | `/integrations/identity/bridge/runs` | `recordIdentityBridgeRun` | 无 | 无 | 204; 400; 503 | Record a 4K identity bridge synchronization run receipt. |
| `GET` | `/integrations/identity/batches` | `listIdentityBatches` | limit(query), cursor(query), seek(query) | 无 | 200:object | - |
| `POST` | `/integrations/identity/batches/{batch_id}/replay` | `replayIdentityBatch` | batch_id(path,必填) | 无 | 200; 404:NotFound; 409 | - |
| `POST` | `/integrations/product-policy/snapshots` | `commitProductPolicySnapshot` | Idempotency-Key(header,必填) | application/json (`ProductPolicySnapshot`) | 200; 202; 409 | Atomically stores one immutable complete product/control catalog and updates current catalogs. Requires the dedicated product-policy integration token. |
| `GET` | `/integrations/product-policy/status` | `getProductPolicyStatus` | 无 | 无 | 200 | - |
| `GET` | `/integrations/product-policy/catalog` | `listProductCatalog` | 无 | 无 | 200 | - |
| `GET` | `/integrations/4k-directory` | `getFourKDirectory` | 无 | 无 | 200:`FourKDirectory` | Returns the product, group and current account directory used by policy scope selectors. No policy or action is imported from this directory. |
| `GET` | `/integrations/srun4k` | `listSRun4KIntegrations` | 无 | 无 | 200:`object` | - |
| `POST` | `/integrations/srun4k` | `createSRun4KIntegration` | 无 | application/json (`SRun4KIntegrationRequest`) | 200:`SRun4KIntegration` | - |
| `GET` | `/integrations/srun4k/{id}` | `getSRun4KIntegration` | id(path,必填) | 无 | 200:`SRun4KIntegration` | - |
| `PUT` | `/integrations/srun4k/{id}` | `updateSRun4KIntegration` | id(path,必填) | application/json (`SRun4KIntegrationRequest`) | 200:`SRun4KIntegration` | - |
| `POST` | `/integrations/srun4k/{id}/test` | `testSRun4KIntegration` | id(path,必填) | 无 | 200; 408:`ErrorResponse`; 422:`ErrorResponse`; 503:`ErrorResponse` | - |
| `POST` | `/integrations/srun4k/{id}/sync` | `syncSRun4KIntegration` | id(path,必填) | 无 | 200:`SRun4KSyncResult`; 408:`ErrorResponse`; 409:`ErrorResponse`; 422:`ErrorResponse`; 503:`ErrorResponse` | - |
| `POST` | `/integrations/srun4k/{id}/authorization` | `refreshSRun4KAuthorization` | id(path,必填) | 无 | 200:`SRun4KIntegration`; 503 | - |
| `GET` | `/integrations/srun4k/{id}/status` | `getSRun4KIntegrationStatus` | id(path,必填) | 无 | 200:`SRun4KIntegration` | - |

#### 防代理策略、执行与黑白名单（22）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/policies` | `listAccountPolicies` | 无 | 无 | 200:`object` | - |
| `POST` | `/policies` | `createAccountPolicy` | 无 | application/json (`AccountPolicy`) | 200:`AccountPolicy` | Always creates a disabled policy in observe mode. Requires policies:manage. |
| `PUT` | `/policies/{id}` | `updateAccountPolicy` | id(path,必填) | application/json (`AccountPolicy`) | 200:`AccountPolicy` | - |
| `POST` | `/policies/{id}/simulate` | `simulateAccountPolicy` | id(path,必填) | application/json (`object`) | 200:`object` | Read-only evaluation against stored event-time identity; requires policies:read. |
| `GET` | `/policy-executions` | `listPolicyExecutions` | account_id(query) | 无 | 200:`object` | - |
| `GET` | `/policy-executions/{id}/approval-preview` | `previewPolicyApproval` | id(path,必填) | 无 | 200:`object`; 409 | Read-only current account sessions, stage parameters, evidence IDs and fingerprint. Requires policies:read. Preview does not authorize execution. |
| `POST` | `/policy-executions/{id}/{operation}` | `mutatePolicyExecution` | id(path,必填), operation(path,必填) | application/json (`object`) | 200 | approve requires policies:authorize; revoke requires actions:revoke and cancels pending stages. Shared-access evidence supports manual disconnect only, requires a matching confirmation fingerprint and fresh evidence plus current account identity; automatic enforcement remains forbidden. |
| `GET` | `/whitelist` | `listWhitelist` | keyword(query), type(query), state(query), limit(query), cursor(query) | 无 | 200:`WhitelistPage`; 503 | Action exemptions only; requires policies:read. Detection evidence remains available. |
| `POST` | `/whitelist` | `createWhitelist` | 无 | application/json (`WhitelistMutation`) | 201:`WhitelistEntry`; 400; 409; 503 | Requires policies:manage. Configuration and audit commit atomically. |
| `POST` | `/whitelist/{entry_id}` | `updateWhitelist` | entry_id(path,必填) | application/json (`WhitelistMutation`) | 200:`WhitelistEntry`; 400; 404; 409; 503 | Requires policies:manage and the current revision. |
| `POST` | `/whitelist/{entry_id}/{operation}` | `switchWhitelist` | entry_id(path,必填), operation(path,必填) | application/json (`object`) | 200:`WhitelistEntry`; 404; 409; 503 | Requires policies:manage. Disabling retains the record and audit history. |
| `GET` | `/blacklist` | `listBlacklist` | keyword(query), type(query), state(query), limit(query), cursor(query) | 无 | 200:`WhitelistPage`; 503 | Admission list; requires policies:read. An active match makes the account eligible for a blacklist_hit policy. |
| `POST` | `/blacklist` | `createBlacklist` | 无 | application/json (`BlacklistMutation`) | 201:`WhitelistEntry`; 400; 409; 503 | Requires policies:manage. Configuration and audit commit atomically. |
| `POST` | `/blacklist/{entry_id}` | `updateBlacklist` | entry_id(path,必填) | application/json (`BlacklistMutation`) | 200:`WhitelistEntry`; 400; 404; 409; 503 | Requires policies:manage and the current revision. |
| `POST` | `/blacklist/{entry_id}/{operation}` | `operateBlacklist` | entry_id(path,必填), operation(path,必填) | application/json (`BlacklistMutation`) | 200:`WhitelistEntry`; 404; 409 | Requires policies:manage. operation is enable or disable. |
| `POST` | `/policy-imports/preview` | `previewProductPolicyImport` | 无 | application/json (`object`) | 201 | - |
| `GET` | `/policy-imports/{batch_id}` | `getPolicyImport` | batch_id(path,必填) | 无 | 200 | - |
| `POST` | `/policy-imports/{batch_id}/publish` | `publishProductPolicyImport` | batch_id(path,必填) | 无 | 200; 409 | Atomically publishes direct conversions as enabled observe-mode policies only. |
| `GET` | `/policy-decisions` | `listPolicyDecisionRecords` | account_id(query), policy_id(query), observation_id(query), trigger(query), ip(query), result(query), from(query), to(query), cursor(query), include_processing(query), limit(query), snapshot(query) | 无 | 200:`object`; 400; 503 | Stable cursor pagination over recorded decisions; shared observe records never dispatch actions. |
| `GET` | `/policy-decisions/shared-trend` | `getSharedDecisionTrend` | window(query) | 无 | 200:`SharedDecisionTrend`; 400; 503 | Counts shared-access policy records by evaluated time and result in recent complete buckets. Requires policies:read. |
| `GET` | `/policy-decisions/position` | `-` | account_id(query), policy_id(query), observation_id(query), trigger(query), ip(query), result(query), from(query), to(query), include_processing(query), snapshot(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /policy-decisions. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/policy-decisions/metadata` | `-` | account_id(query), policy_id(query), observation_id(query), trigger(query), ip(query), result(query), from(query), to(query), include_processing(query), snapshot(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /policy-decisions. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |

#### 终端档案与设备指纹（30）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/accounts/{id}/quota` | `getAccountQuota` | id(path,必填) | 无 | 200:`object` | - |
| `GET` | `/accounts/{account_id}/identity` | `getAccountIdentity` | account_id(path,必填), sensor_id(query), window(query), from(query), to(query), limit(query) | 无 | 200:`AccountIdentityProfile`; 400:BadRequest; 404:NotFound; 500:InternalError | - |
| `POST` | `/endpoints/{endpoint_id}/name-note` | `updateDeviceNameNote` | endpoint_id(path,必填) | application/json (`object`) | 200; 400; 403 | - |
| `GET` | `/endpoints/{endpoint_id}/name-evidence` | `listDeviceNameEvidence` | endpoint_id(path,必填), limit(query), offset(query) | 无 | 200:`object`; 400 | - |
| `GET` | `/endpoints/registrations` | `listEndpointRegistrations` | mac(query), search(query), status(query), type(query), ownership_class(query), limit(query), cursor(query) | 无 | 200:`EndpointRegistrationPage`; 400:BadRequest; 500:InternalError; 503 | Local registration ledger of operator-maintained current facts. Passive-only candidates are excluded. Registered IP is never an observed online address. Requires identity:read. |
| `GET` | `/endpoints/registrations/metadata` | `getEndpointRegistrationMetadata` | mac(query), search(query), status(query), type(query), ownership_class(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError; 503 | Exact current registration count, independent from list pagination. Requires identity:read. |
| `GET` | `/endpoints/{endpoint_id}/identity` | `getEndpointIdentity` | endpoint_id(path,必填), sensor_id(query), window(query), from(query), to(query), limit(query) | 无 | 200:`EndpointIdentityProfile`; 400:BadRequest; 404:NotFound; 500:InternalError | - |
| `POST` | `/endpoints/{endpoint_id}/registration` | `updateEndpointRegistration` | endpoint_id(path,必填) | application/json (`UpdateEndpointRegistrationRequest`) | 200:`EndpointEntity`; 400:BadRequest; 403:Forbidden; 500:InternalError | - |
| `GET` | `/device-inventory` | `listDeviceInventory` | search_type(query), include_metadata(query), refresh(query), view(query), sensor_id(query), window(query), ip(query), q(query), brand(query), os_family(query), ecosystem(query), device_type(query), confidence_level(query), auth_online(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), limit(query), cursor(query) | 无 | 200:`DeviceInventoryListResponse`; 400:BadRequest; 500:InternalError | Lightweight terminal list backed by the incrementally maintained recognition read model. |
| `GET` | `/device-inventory/metadata` | `getDeviceInventoryMetadata` | search_type(query), include_metadata(query), refresh(query), view(query), sensor_id(query), window(query), ip(query), q(query), brand(query), os_family(query), ecosystem(query), device_type(query), confidence_level(query), auth_online(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), limit(query), cursor(query) | 无 | 200:`DeviceInventoryMetadataResponse`; 400:BadRequest; 500:InternalError | Exact filtered count and scope facets, independent of list pagination. Pagination and include_metadata parameters are ignored. |
| `GET` | `/device-inventory/{endpoint_id}` | `getDeviceInventoryDetail` | endpoint_id(path,必填) | 无 | 200:`InventoryDetail`; 404:NotFound; 503 | Prepared initial summary and up to 20 relation overviews; no raw histories. Incomplete coverage is explicitly reported. |
| `GET` | `/endpoints/{endpoint_id}/observations` | `listEndpointObservations` | endpoint_id(path,必填), kind(query,必填), value(query), source(query), start(query), end(query), limit(query), cursor(query), as_of(query) | 无 | 200:`EndpointObservationPage`; 400:BadRequest; 503 | Endpoint-scoped trace, exact relation filters and stable opaque cursors. Observation timestamps do not establish continuous validity. |
| `GET` | `/endpoints/{endpoint_id}/observations/{record_id}/evidence` | `getInventorySnapshotEvidence` | endpoint_id(path,必填), record_id(path,必填) | 无 | 200:object; 404:NotFound | Requires events:read, exactly like the existing raw-event entry. Returns only the referenced event in a retained immutable snapshot or the endpoint-scoped original authentication session; never the entire snapshot. |
| `GET` | `/devices` | `listDevices` | view(query), sensor_id(query), window(query), ip(query), q(query), brand(query), os_family(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), limit(query), cursor(query) | 无 | 200:`DeviceListResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/device-recognition/summary` | `getDeviceRecognitionSummary` | window(query) | 无 | 200:`DeviceRecognitionSummary`; 500:InternalError | - |
| `GET` | `/devices/{device_id}` | `getDevice` | device_id(path,必填), sensor_id(query), window(query) | 无 | 200:`ObservedDevice`; 404:NotFound; 500:InternalError | - |
| `GET` | `/device-signals` | `listDeviceSignals` | sensor_id(query), window(query), ip(query), q(query) | 无 | 200:`object`; 500:InternalError | - |
| `GET` | `/device-fingerprint-conflicts` | `listDeviceFingerprintConflicts` | sensor_id(query), window(query), ip(query), q(query) | 无 | 200:`object`; 500:InternalError | - |
| `GET` | `/device-fingerprint-library` | `getDeviceFingerprintLibrary` | 无 | 无 | 200:`DeviceFingerprintLibraryStatus` | - |
| `GET` | `/device-fingerprint-library/sources` | `listFingerprintSources` | page(query), page_size(query), status(query), protocol(query), role(query) | 无 | 200:`FingerprintSourcePage` | - |
| `GET` | `/device-fingerprint-library/sources/{id}` | `getFingerprintSource` | id(path,必填) | 无 | 200:`FingerprintSource`; 404 | - |
| `GET` | `/device-fingerprint-library/rules` | `listFingerprintRules` | source(query), q(query), protocol(query), role(query), status(query), page(query), page_size(query) | 无 | 200:`FingerprintRulePage`; 403 | Raw rule conditions require device-fingerprint-library:update; ordinary identity readers use sources and coverage. |
| `GET` | `/device-fingerprint-library/coverage` | `getFingerprintCoverage` | 无 | 无 | 200:`FingerprintCoverage` | - |
| `POST` | `/device-fingerprint-library/update` | `updateDeviceFingerprintLibrary` | 无 | 无 | 200:`DeviceFingerprintLibraryStatus`; 202:`OperationTask`; 403:Forbidden; 409 | - |
| `POST` | `/device-fingerprint-library/validate` | `validateDeviceFingerprintBundle` | 无 | multipart/form-data (`object`) | 200:`DeviceFingerprintBundleManifest`; 202:`OperationTask`; 403:Forbidden; 422 | - |
| `POST` | `/device-fingerprint-library/import` | `importDeviceFingerprintBundle` | 无 | multipart/form-data (`object`) | 200:`DeviceFingerprintLibraryStatus`; 202:`OperationTask`; 403:Forbidden; 422 | - |
| `GET` | `/device-inventory/position` | `-` | search_type(query), view(query), sensor_id(query), window(query), ip(query), q(query), brand(query), os_family(query), ecosystem(query), device_type(query), confidence_level(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /device-inventory. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/endpoints/registrations/position` | `-` | mac(query), search(query), status(query), type(query), ownership_class(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /endpoints/registrations. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/endpoints/{endpoint_id}/observations/position` | `-` | endpoint_id(path,必填), kind(query,必填), value(query), source(query), start(query), end(query), as_of(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /endpoints/{endpoint_id}/observations. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/endpoints/{endpoint_id}/observations/metadata` | `-` | endpoint_id(path,必填), kind(query,必填), value(query), source(query), start(query), end(query), as_of(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /endpoints/{endpoint_id}/observations. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |

#### DPI 协议流与 AI 中转识别（20）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `POST` | `/application-library/jobs/{operation}` | `controlApplicationHistoryJob` | operation(path,必填) | 无 | 200 | Operation takes effect between committed batches; results and cursor are retained. |
| `GET` | `/dpi/overview` | `getDpiOverview` | sensor_id(query), window(query) | 无 | 200:`DpiOverview`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/dpi/trends` | `listDpiTrends` | sensor_id(query), window(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/dpi/protocol-flows` | `listDpiProtocolFlows` | sensor_id(query), window(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/dpi/fingerprint-conflicts` | `listDpiFingerprintConflicts` | sensor_id(query), window(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/dpi/flows` | `listDpiFlows` | q(query), type(query), sensor_id(query), from(query), to(query), window(query), src_ip(query), dst_ip(query), domain(query), user_agent(query), fingerprint(query), port(query), proto(query), app_protocol(query), limit(query), cursor(query) | 无 | 200:`DpiFlowListResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/dpi/flows/count` | `countDpiFlows` | q(query), type(query), sensor_id(query), from(query), to(query), window(query), src_ip(query), dst_ip(query), domain(query), user_agent(query), fingerprint(query), port(query), proto(query), app_protocol(query) | 无 | 200:`ListExactCount`; 400:BadRequest; 500:InternalError | Exact count requested separately from the bounded flow list. |
| `GET` | `/dpi/flows/{flow_id}` | `getDpiFlow` | flow_id(path,必填) | 无 | 200:`DpiFlowDetail`; 404:NotFound; 500:InternalError | - |
| `GET` | `/dpi/ips/{ip}/flows` | `listIpDpiFlows` | ip(path,必填), q(query), type(query), sensor_id(query), from(query), to(query), window(query), dst_ip(query), domain(query), user_agent(query), fingerprint(query), port(query), proto(query), app_protocol(query), limit(query), cursor(query) | 无 | 200:`DpiFlowListResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ai-relay/indicators` | `getAIRelayIndicators` | 无 | 无 | 200:`AIRelayIndicatorLibrary` | - |
| `POST` | `/ai-relay/indicators` | `saveAIRelayIndicator` | 无 | application/json (`AIRelayIndicatorInput`) | 200:`AIRelayIndicatorLibrary`; 400:BadRequest | - |
| `DELETE` | `/ai-relay/indicators/{domain}` | `deleteAIRelayIndicator` | domain(path,必填) | 无 | 200:`AIRelayIndicatorLibrary`; 400:BadRequest; 404:NotFound | - |
| `GET` | `/ai-relay/usages` | `listAIRelayUsages` | from(query), to(query), ip(query), domain(query), campus_id(query), sensor_id(query), limit(query), cursor(query) | 无 | 200:`AIRelayUsagePage` | - |
| `GET` | `/application-library` | `-` | 无 | 无 | 200:`ApplicationLibraryStatus`; 503 | 应用观测独立接口 |
| `POST` | `/application-library/config` | `-` | 无 | application/json (`object`) | 200:`ApplicationLibraryStatus`; 400; 403 | 保存运行配置 |
| `POST` | `/application-library/pull` | `-` | 无 | application/json (`object`) | 200:`ApplicationLibraryStatus`; 202:`OperationTask`; 400; 403 | 下载校验并导入应用规则包 |
| `POST` | `/application-library/import` | `-` | 无 | application/gzip (`string`) | 200:`ApplicationLibraryStatus`; 202:`OperationTask`; 400; 403 | 校验并原子导入离线包 |
| `POST` | `/application-library/rollback` | `-` | 无 | application/json (`object`) | 200:`ApplicationLibraryStatus`; 400; 403 | 切换到保留版本 |
| `POST` | `/application-library/reclassify` | `-` | 无 | 无 | 200:`ApplicationLibraryStatus`; 400; 403 | 提交或继续最近七天重分类任务 |
| `GET` | `/ai-relay/usages/position` | `-` | from(query), to(query), ip(query), domain(query), campus_id(query), sensor_id(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /ai-relay/usages. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |

#### 认证与会话管理（5）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `POST` | `/auth/login` | `login` | 无 | application/json (`LoginRequest`) | 200:`Session`; 401 | - |
| `POST` | `/auth/logout` | `logout` | 无 | 无 | 204 | - |
| `GET` | `/auth/oidc/start` | `startOIDCLogin` | 无 | 无 | 302; 404 | - |
| `GET` | `/auth/oidc/callback` | `completeOIDCLogin` | code(query,必填), state(query,必填) | 无 | 302; 401 | - |
| `GET` | `/session` | `getSession` | 无 | 无 | 200:`Session`; 500:InternalError | - |

#### 授权与许可管理（3）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/license` | `getLicenseStatus` | 无 | 无 | 200:`LicenseStatus` | - |
| `POST` | `/license/activate` | `activateLicense` | 无 | application/json (`object`) | 200:`LicenseStatus` | - |
| `POST` | `/license/sync` | `syncLicenseOnline` | 无 | 无 | 200:`LicenseStatus` | - |

#### 异常上网行为分析与外发（25）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/behavior-anomalies/overview` | `getBehaviorAnomaliesOverview` | 无 | 无 | 200:`BehaviorAnomalyOverview` | - |
| `GET` | `/behavior-anomalies` | `listBehaviorAnomalies` | category(query), severity(query), status(query), rule_key(query), keyword(query), page(query), page_size(query) | 无 | 200:`BehaviorAnomalyListResponse` | - |
| `POST` | `/behavior-anomalies/scan` | `triggerBehaviorAnomalyScan` | 无 | 无 | 200:`BehaviorAnomalyRun` | - |
| `POST` | `/behavior-anomalies/{findingId}/review` | `reviewBehaviorAnomalyFinding` | findingId(path,必填) | application/json (`object`) | 200:`BehaviorAnomalyFinding` | - |
| `GET` | `/behavior-anomalies/rules` | `getBehaviorAnomalyRules` | 无 | 无 | 200:`BehaviorAnomalyRulesResponse` | - |
| `PUT` | `/behavior-anomalies/config` | `updateBehaviorAnomalyConfig` | 无 | application/json (`BehaviorAnomalyConfig`) | 200:`BehaviorAnomalyConfig` | - |
| `POST` | `/behavior-anomalies/rules/import` | `importBehaviorAnomalyRules` | 无 | application/json (`object`) | 200:`object` | - |
| `DELETE` | `/behavior-anomalies/rules/{ruleId}` | `deleteBehaviorAnomalyRule` | ruleId(path,必填) | 无 | 204 | - |
| `GET` | `/destination-targets/rules` | `listDestinationTargetRules` | 无 | 无 | 200:`DestinationTargetRulePage`; 503 | Requires destination-targets:read. Rules ship disabled; enabling one is an explicit site decision. |
| `POST` | `/destination-targets/rules` | `createDestinationTargetRule` | 无 | application/json (`DestinationTargetRuleMutation`) | 200:`DestinationTargetRule`; 400; 409 | Requires destination-targets:manage. |
| `GET` | `/destination-targets/rules/{rule_id}` | `getDestinationTargetRule` | rule_id(path,必填) | 无 | 200:`DestinationTargetRule`; 404 | - |
| `PUT` | `/destination-targets/rules/{rule_id}` | `updateDestinationTargetRule` | rule_id(path,必填) | application/json (`DestinationTargetRuleMutation`) | 200:`DestinationTargetRule`; 400; 404 | Requires destination-targets:manage. |
| `DELETE` | `/destination-targets/rules/{rule_id}` | `deleteDestinationTargetRule` | rule_id(path,必填) | 无 | 200; 404 | - |
| `POST` | `/destination-targets/rules/{rule_id}/preview` | `previewDestinationTargetRule` | rule_id(path,必填) | 无 | 200:`DestinationTargetPreview`; 404; 503 | Requires destination-targets:write. Evaluates the rule over the trailing window without persisting findings. |
| `GET` | `/destination-targets/findings` | `listDestinationTargetFindings` | rule_id(query), subject_ip(query), limit(query), cursor(query) | 无 | 200:`DestinationTargetFindingPage`; 503 | Requires destination-targets:read. |
| `GET` | `/behavior-reports/channels` | `listBehaviorReportChannels` | 无 | 无 | 200:`BehaviorReportChannelPage`; 503 | Requires behavior-reports:read. Channels ship disabled; the external platform contract is a site fact. |
| `POST` | `/behavior-reports/channels` | `createBehaviorReportChannel` | 无 | application/json (`BehaviorReportChannelMutation`) | 200:`BehaviorReportChannel`; 400; 409 | Requires behavior-reports:manage. |
| `GET` | `/behavior-reports/channels/{channel_id}` | `getBehaviorReportChannel` | channel_id(path,必填) | 无 | 200:`BehaviorReportChannel`; 404 | - |
| `PUT` | `/behavior-reports/channels/{channel_id}` | `updateBehaviorReportChannel` | channel_id(path,必填) | application/json (`BehaviorReportChannelMutation`) | 200:`BehaviorReportChannel`; 400; 404 | Requires behavior-reports:manage. An omitted secret keeps the stored one; "-" clears it. |
| `DELETE` | `/behavior-reports/channels/{channel_id}` | `deleteBehaviorReportChannel` | channel_id(path,必填) | 无 | 200; 404 | - |
| `POST` | `/behavior-reports/channels/{channel_id}/test` | `testBehaviorReportChannel` | channel_id(path,必填) | 无 | 200:`BehaviorReportTestResult`; 400 | Requires behavior-reports:manage. Sends one synthetic event and returns the real result. |
| `POST` | `/behavior-reports/channels/{channel_id}/preview` | `previewBehaviorReportChannel` | channel_id(path,必填) | 无 | 200:`BehaviorReportPreview`; 400 | Requires behavior-reports:manage. Renders the payload without sending it. |
| `GET` | `/behavior-reports/outbox` | `listBehaviorReportOutbox` | status(query), limit(query), cursor(query), seek(query) | 无 | 200:object; 503 | Requires behavior-reports:read. seek=1 uses a stable keyset cursor and omits the full count. |
| `GET` | `/behavior-reports/outbox/{report_id}` | `getBehaviorReportOutbox` | report_id(path,必填) | 无 | 200:`BehaviorReportOutboxDetail`; 404 | - |
| `POST` | `/behavior-reports/outbox/{report_id}/{operation}` | `operateBehaviorReportOutbox` | report_id(path,必填), operation(path,必填) | 无 | 200:`BehaviorReportOperationResult`; 409 | Requires behavior-reports:manage. |

#### 系统运维、审计、导出与权限（31）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/system/status` | `getSystemStatus` | 无 | 无 | 200:`object` | - |
| `POST` | `/exports` | `createExport` | 无 | application/json (`CreateExportRequest`) | 202:`ExportJob`; 400; 403 | - |
| `GET` | `/exports/{export_id}` | `getExport` | export_id(path,必填) | 无 | 200:`ExportJob`; 404 | - |
| `POST` | `/exports/{export_id}/cancel` | `cancelExport` | export_id(path,必填) | 无 | 200:`ExportJob`; 409; 503 | - |
| `GET` | `/exports/{export_id}/download` | `downloadExport` | export_id(path,必填) | 无 | 200:`string`; 409 | - |
| `GET` | `/users` | `listUsers` | limit(query), cursor(query) | 无 | 200:`object`; 403 | - |
| `POST` | `/users` | `createUser` | 无 | application/json (`UserMutation`) | 201:`LocalUser`; 403 | - |
| `POST` | `/users/{user_id}/{operation}` | `updateUser` | user_id(path,必填), operation(path,必填) | application/json (`UserMutation`) | 200:`LocalUser` | - |
| `GET` | `/organization` | `getOrganization` | kind(query), limit(query), cursor(query) | 无 | 200:`Organization` | - |
| `POST` | `/organization/{kind}` | `saveOrganizationItem` | kind(path,必填) | application/json (`object`) | 201; 403:Forbidden | - |
| `GET` | `/audit-logs` | `listAuditLogs` | limit(query), cursor(query), q(query), seek(query) | 无 | 200:object; 400:BadRequest; 500:InternalError | - |
| `GET` | `/audit-logs/{audit_id}` | `getAuditLog` | audit_id(path,必填) | 无 | 200:`AuditLog`; 404:NotFound | - |
| `GET` | `/rules/status` | `getRulesStatus` | 无 | 无 | 200:`RulesStatus`; 403:Forbidden | - |
| `POST` | `/rules/reload` | `reloadRules` | 无 | 无 | 202:`RuleReloadResult`; 403:Forbidden | Legacy shadow rule reload endpoint; kept for backward compatibility. |
| `GET` | `/tasks/{task_id}` | `getOperationTask` | task_id(path,必填) | 无 | 200:`OperationTask` | - |
| `POST` | `/tasks/{task_id}/cancel` | `cancelOperationTask` | task_id(path,必填) | 无 | 200:`OperationTask`; 409 | - |
| `GET` | `/notifications/templates` | `listNotificationTemplates` | 无 | 无 | 200:`NotificationTemplatePage`; 503 | Requires notifications:read. |
| `POST` | `/notifications/templates` | `createNotificationTemplate` | 无 | application/json (`NotificationTemplateMutation`) | 200:`NotificationTemplate`; 400; 403 | Requires notifications:manage. Template bodies may only reference whitelisted variables. |
| `GET` | `/notifications/templates/{template_id}` | `getNotificationTemplate` | template_id(path,必填) | 无 | 200:`NotificationTemplate`; 404 | - |
| `PUT` | `/notifications/templates/{template_id}` | `updateNotificationTemplate` | template_id(path,必填) | application/json (`NotificationTemplateMutation`) | 200:`NotificationTemplate`; 400; 404 | Requires notifications:manage. Omitted fields keep their stored values. |
| `DELETE` | `/notifications/templates/{template_id}` | `deleteNotificationTemplate` | template_id(path,必填) | 无 | 200; 403; 404 | - |
| `GET` | `/notifications/channels` | `listNotificationChannels` | 无 | 无 | 200:`NotificationChannelPage`; 503 | Requires notifications:read. Sealed secrets are never returned; only has_secret is exposed. |
| `POST` | `/notifications/channels` | `createNotificationChannel` | 无 | application/json (`NotificationChannelMutation`) | 200:`NotificationChannel`; 400; 409 | Requires notifications:manage. |
| `GET` | `/notifications/channels/{channel_id}` | `getNotificationChannel` | channel_id(path,必填) | 无 | 200:`NotificationChannel`; 404 | - |
| `PUT` | `/notifications/channels/{channel_id}` | `updateNotificationChannel` | channel_id(path,必填) | application/json (`NotificationChannelMutation`) | 200:`NotificationChannel`; 400; 404 | Requires notifications:manage. An omitted secret keeps the stored one; "-" clears it. |
| `DELETE` | `/notifications/channels/{channel_id}` | `deleteNotificationChannel` | channel_id(path,必填) | 无 | 200; 404 | - |
| `POST` | `/notifications/channels/{channel_id}/test` | `testNotificationChannel` | channel_id(path,必填) | application/json (`NotificationTestRequest`) | 200:`NotificationTestResult`; 400 | Requires notifications:manage. Sends one message synchronously and returns the real delivery result. |
| `POST` | `/notifications/test` | `testNotificationDelivery` | 无 | application/json (`NotificationTestRequest`) | 200:`NotificationTestResult`; 400 | Requires notifications:manage. |
| `GET` | `/notifications/outbox` | `listNotificationOutbox` | status(query), limit(query), cursor(query) | 无 | 200:`NotificationOutboxPage`; 503 | Requires notifications:read. Delivery state only; an enforcement action succeeding means queued, not delivered. |
| `GET` | `/notifications/outbox/{notification_id}` | `getNotificationOutbox` | notification_id(path,必填) | 无 | 200:`NotificationOutboxDetail`; 404 | - |
| `POST` | `/notifications/outbox/{notification_id}/{operation}` | `operateNotificationOutbox` | notification_id(path,必填), operation(path,必填) | 无 | 200:`NotificationOperationResult`; 409 | Requires notifications:manage. retry requeues a failed or cancelled notification; cancel stops a pending one. |

#### 风险评分与 IP 取证（19）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/campus-exceptions` | `listCampusExceptions` | limit(query), cursor(query) | 无 | 200:`object` | - |
| `POST` | `/campus-exceptions` | `createCampusException` | 无 | application/json (`CampusException`) | 201:`CampusException` | - |
| `POST` | `/campus-exceptions/{exception_id}/disable` | `disableCampusException` | exception_id(path,必填) | 无 | 200:`CampusException` | - |
| `GET` | `/risks` | `listRisks` | level(query), q(query), sensor_id(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), from(query), to(query), limit(query), cursor(query), include_weak(query) | 无 | 200:`RiskListResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/risks/stream-cutover` | `getStreamRiskCutover` | 无 | 无 | 200:`StreamRiskCutoverResponse`; 500:InternalError | Read the immutable cancellation gap and the separate live pending-subject state for this sensor. |
| `GET` | `/risks/stream-current` | `listStreamRiskCurrent` | subject_type(query), level(query), cursor(query), limit(query) | 无 | 200:`StreamRiskCurrentPage`; 400:BadRequest; 500:InternalError | Bounded cursor page of fresh scoped risk results. This does not change the legacy risk list read source. |
| `GET` | `/risks/stream-subject` | `getStreamRiskSubjectState` | subject_type(query), subject_id(query,必填) | 无 | 200:`StreamRiskSubjectState`; 400:BadRequest; 500:InternalError | Distinguish pending, current, expired and absent risk interpretation for one sensor-owned subject. |
| `GET` | `/risks/stream-evidence` | `getStreamRiskEvidence` | subject_type(query), subject_id(query,必填), evidence_id(query,必填) | 无 | 200:`Evidence`; 400:BadRequest; 404:NotFound; 500:InternalError | Read one evidence item referenced by a current, unexpired scoped risk snapshot. Pending and stale results are unavailable. |
| `GET` | `/ips/{ip}/risk` | `getIpRisk` | ip(path,必填) | 无 | 200:`RiskSnapshot`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ips/{ip}/evidence` | `getIpEvidence` | ip(path,必填), limit(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ips/{ip}/activity` | `getIpActivity` | ip(path,必填), limit(query) | 无 | 200:`IpActivityProfile`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ips/{ip}/devices` | `getIpDevices` | ip(path,必填), sensor_id(query), window(query) | 无 | 200:`IpDeviceInventory`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ips/{ip}/traffic-observations` | `getIpTrafficObservations` | ip(path,必填), from(query,必填), to(query,必填), source_owner(query), protocol(query), sensor_id(query), limit(query), cursor(query) | 无 | 200:`IpTrafficObservationPage`; 400:BadRequest; 503 | Requires events:read. Reads the site's currently registered source generation, exact subject IP and at most 15 minutes. These observations do not establish device identity. No historical generation fallback. |
| `GET` | `/ips/{ip}/events` | `getIpEvents` | ip(path,必填), limit(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `POST` | `/labels` | `createLabel` | 无 | application/json (`CreateLabelRequest`) | 201:`Label`; 400:BadRequest; 403:Forbidden | - |
| `GET` | `/risks/stream-current/position` | `-` | subject_type(query), level(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /risks/stream-current. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/risks/stream-current/metadata` | `-` | subject_type(query), level(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /risks/stream-current. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |
| `GET` | `/ips/{ip}/traffic-observations/position` | `-` | ip(path,必填), from(query,必填), to(query,必填), source_owner(query), protocol(query), sensor_id(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /ips/{ip}/traffic-observations. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/ips/{ip}/traffic-observations/metadata` | `-` | ip(path,必填), from(query,必填), to(query,必填), source_owner(query), protocol(query), sensor_id(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /ips/{ip}/traffic-observations. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |

#### 运营总览与活动态势（3）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/overview` | `getOverview` | sensor_id(query), campus_id(query), window(query), as_of(query) | 无 | 200:`Overview`; 500:InternalError | - |
| `GET` | `/activity/overview` | `getActivityOverview` | sensor_id(query), window(query), campus_id(query), as_of(query) | 无 | 200:`ActivityOverview`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/activity/reports` | `getActivityReport` | dimension(query,必填), window(query), sensor_id(query), campus_id(query), as_of(query), limit(query) | 无 | 200:`ActivityReport`; 400:BadRequest | - |

#### 其他接口（16）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/online-ips` | `listOnlineIPs` | risk_scope(query), ip_family(query), q(query), device_type(query), brand(query), page(query), limit(query), refresh(query) | 无 | 200:`OnlineIPListResponse`; 400:BadRequest; 503:ServiceUnavailable | Authenticated online IP list (one row per online IP, preserving IPv4 and IPv6 independently) with device recognition and sharing risk status. |
| `GET` | `/online-accounts` | `listOnlineAccounts` | risk_scope(query), q(query), device_type(query), brand(query), page(query), limit(query), refresh(query) | 无 | 200:`OnlineAccountListResponse`; 400:BadRequest; 503:ServiceUnavailable | Authenticated online accounts list with merged dual-stack online devices and sharing risk status. |
| `GET` | `/application-activity` | `-` | window(query), from(query), to(query), sensor_id(query), campus_id(query), ip(query), application_id(query) | 无 | 200:`ApplicationReport`; 503 | 应用观测独立接口 |
| `GET` | `/application-activity/observations` | `-` | window(query), from(query), to(query), sensor_id(query), campus_id(query), ip(query), application_id(query), offset(query), limit(query), cursor(query) | 无 | 200:`ApplicationObservationPage`; 503 | 应用观测独立接口 |
| `POST` | `/application-activity/unknown-domains` | `-` | window(query), from(query), to(query), sensor_id(query), campus_id(query), ip(query), application_id(query) | 无 | 202:`ExportJob` | 提交未知域名异步导出任务，完成后通过 exports 下载 JSONL |
| `GET` | `/api-tokens` | `listApiTokens` | 无 | 无 | 200:`APITokenListResponse` | 列出已签发的外部 API Token（脱敏） |
| `POST` | `/api-tokens` | `createApiToken` | 无 | application/json (`APITokenCreateRequest`) | 201:`APITokenCreateResponse`; 400 | 创建只读 API Token（明文仅返回一次） |
| `GET` | `/api-tokens/logs` | `listApiTokenCallLogs` | token_id(query), limit(query) | 无 | 200:`APITokenCallLogListResponse` | 查询近期通过 API Token 发起的开放接口与 MCP 调用流水 |
| `POST` | `/api-tokens/{token_id}/revoke` | `revokeApiToken` | token_id(path,必填) | 无 | 200:`APITokenRecord`; 404 | 立即吊销指定 API Token |
| `DELETE` | `/api-tokens/{token_id}` | `deleteApiToken` | token_id(path,必填) | 无 | 200; 404 | 删除指定 API Token 记录 |
| `GET` | `/open/router-status/by-ip` | `openRouterStatusByIP` | ip(query,必填), days(query), include_history(query) | 无 | 200:`OpenIPRouterStatusResponse`; 400 | 外部只读查询：按 IP 查询是否使用路由器或共享代理 |
| `GET` | `/open/router-status/by-account` | `openRouterStatusByAccount` | account_id(query,必填), days(query), include_history(query) | 无 | 200:`OpenAccountRouterStatusResponse`; 400 | 外部只读查询：按认证账号查询是否使用路由器或共享代理 |
| `POST` | `/open/router-status/batch` | `openRouterStatusBatch` | 无 | application/json (`OpenBatchRouterStatusRequest`) | 200:`OpenBatchRouterStatusResponse`; 400 | 外部只读查询：批量查询多个 IP 或认证账号 |
| `GET` | `/open/routers` | `openListRouters` | verdict(query), category(query), online_only(query), days(query), q(query), page(query), limit(query) | 无 | 200:`OpenRouterListResponse` | 外部只读查询：分页拉取路由器与共享代理名单 |
| `GET` | `/open/docs/guide.md` | `openDocsGuideMarkdown` | 无 | 无 | 200 | 下载开放查询 API 与 MCP 接入指南（Markdown） |
| `GET` | `/open/docs/openapi.yaml` | `openDocsOpenAPIYAML` | 无 | 无 | 200 | 下载开放查询 API 精简 OpenAPI 契约（YAML） |

#### 标准事件与采集诊断（13）

| 方法 | 路径（基于 `/api/v1`） | `operationId` | 参数 | 请求体 | 响应状态与模型 | 接口说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET` | `/events` | `listEvents` | q(query), type(query), sensor_id(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), from(query), to(query), window(query), src_ip(query), dst_ip(query), domain(query), user_agent(query), fingerprint(query), port(query), proto(query), limit(query), cursor(query) | 无 | 200:`EventListResponse`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/events/count` | `countEvents` | q(query), type(query), sensor_id(query), campus_id(query), department(query), person_type(query), ssid(query), vlan(query), ap(query), nas_ip(query), from(query), to(query), window(query), src_ip(query), dst_ip(query), domain(query), user_agent(query), fingerprint(query), port(query), proto(query) | 无 | 200:`ListExactCount`; 400:BadRequest; 500:InternalError | Exact count requested separately from the bounded event list. |
| `GET` | `/events/stream-index` | `listStreamEventIndex` | scope_id(query,必填), from(query,必填), to(query,必填), protocol(query), limit(query), cursor(query) | 无 | 200:`StreamEventIndexPage`; 400:BadRequest; 503:ServiceUnavailable | Read one capture scope and at most fifteen minutes from the narrow stream index. |
| `GET` | `/events/stream-body` | `getStreamEventBody` | ref(query,必填) | 无 | 200:`NormalizedEventSummary`; 400:BadRequest; 404:NotFound; 500:InternalError | - |
| `GET` | `/events/{event_id}` | `getEvent` | event_id(path,必填) | 无 | 200:`NormalizedEventSummary`; 404:NotFound; 500:InternalError | - |
| `GET` | `/ingest/status` | `getIngestStatus` | 无 | 无 | 200:`IngestStatus`; 500:InternalError | - |
| `GET` | `/ingest/runs` | `listIngestRuns` | limit(query), cursor(query), q(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ingest/diagnostics` | `listIngestDiagnostics` | limit(query), cursor(query), q(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/ingest/diagnostics/{diagnostic_id}` | `getIngestDiagnostic` | diagnostic_id(path,必填) | 无 | 200:`IngestDiagnostic`; 404:NotFound | - |
| `GET` | `/ingest/event-types` | `listIngestEventTypes` | 无 | 无 | 200:`object`; 500:InternalError | - |
| `GET` | `/ingest/errors` | `listIngestErrors` | limit(query), cursor(query), q(query) | 无 | 200:`object`; 400:BadRequest; 500:InternalError | - |
| `GET` | `/events/stream-index/position` | `-` | scope_id(query,必填), from(query,必填), to(query,必填), protocol(query), page(query), limit(query) | 无 | 200:`NumberedPagePosition`; 400; 503 | Uses the same authorization, scope, filters and ordering as /events/stream-index. Reads existing indexed keys only; does not load preceding record payloads. An out-of-range page returns 400; it never silently falls back to the first page. |
| `GET` | `/events/stream-index/metadata` | `-` | scope_id(query,必填), from(query,必填), to(query,必填), protocol(query) | 无 | 200:`IndexedPageMetadata`; 400; 503 | Uses the same authorization, scope, filters and ordering as /events/stream-index. Reads existing indexed keys only; does not load preceding record payloads. Count errors are not represented as an empty result. |

### OpenAPI 核心数据模型索引（共 295 个）

| 模型名称（`#/components/schemas/`） | 类型 | 必填字段 | 主要属性摘要 |
| --- | --- | --- | --- |
| `AIRelayEvent` | `object` | `event_id`, `timestamp`, `domain`, `source`, `sensor_id` | `event_id`, `timestamp`, `domain`, `source`, `sensor_id` |
| `AIRelayIndicator` | `object` | `domain`, `match_type`, `category`, `confidence`, `status`, `source` | `domain`, `match_type`, `category`, `name`, `name_zh`, `confidence`, `status`, `source` 等 10 项 |
| `AIRelayIndicatorInput` | `object` | `domain` | `domain`, `match_type`, `category`, `name`, `name_zh`, `confidence`, `note` |
| `AIRelayIndicatorLibrary` | `object` | `version`, `updated_at`, `indicators`, `official_domains`, `sources` | `version`, `updated_at`, `indicators`, `official_domains`, `sources`, `custom_count` |
| `AIRelayIndicatorSource` | `object` | `id`, `name`, `url` | `id`, `name`, `url`, `version` |
| `AIRelayPageInfo` | `object` | `limit`, `next_cursor`, `total` | `limit`, `next_cursor`, `total` |
| `AIRelayUsage` | `object` | `ip`, `first_seen`, `last_seen`, `event_count`, `domains`, `domain_names`, `events` | `ip`, `account_id`, `first_seen`, `last_seen`, `event_count`, `domains`, `domain_names`, `events` |
| `AIRelayUsagePage` | `object` | `items`, `page`, `indicator_version` | `items`, `page`, `indicator_version` |
| `APITokenCallLog` | `object` | `id`, `token_id`, `token_name`, `method`, `endpoint`, `status_code`, `duration_ms`, `created_at` | `id`, `token_id`, `token_name`, `method`, `endpoint`, `tool_name`, `target`, `status_code` 等 11 项 |
| `APITokenCallLogListResponse` | `object` | `items` | `items` |
| `APITokenCreateRequest` | `object` | `name`, `scopes` | `name`, `description`, `scopes`, `expires_in_days` |
| `APITokenCreateResponse` | `object` | `token`, `plain_token` | `token`, `plain_token` |
| `APITokenListResponse` | `object` | `items` | `items` |
| `APITokenRecord` | `object` | `token_id`, `name`, `token_prefix`, `scopes`, `status`, `created_by`, `created_at`, `total_requests`, `error_requests` | `token_id`, `name`, `description`, `token_prefix`, `scopes`, `status`, `created_by`, `created_at` 等 15 项 |
| `AccountIdentityProfile` | `object` | `account_id`, `summary`, `endpoints`, `sessions`, `ip_history`, `access_history` | `account_id`, `summary`, `endpoints`, `sessions`, `ip_history`, `access_history`, `first_seen`, `last_seen` |
| `AccountPolicy` | `object` | `name`, `trigger` | `policy_id`, `name`, `enabled`, `mode`, `trigger`, `action_model`, `priority`, `revision` 等 19 项 |
| `AccountPolicyScope` | `object` | - | `accounts`, `sources`, `groups`, `products`, `campuses`, `vlans`, `cidrs`, `weekdays` 等 10 项 |
| `AccountSession` | `object` | `session_id`, `account_id`, `endpoint_id`, `entity_role`, `started_at`, `ended_at`, `identity_confidence`, `source` | `session_id`, `account_id`, `endpoint_id`, `entity_role`, `started_at`, `ended_at`, `identity_confidence`, `source` |
| `ActionConnector` | `object` | `connector_id`, `name`, `endpoint_url`, `action_mapping`, `mode`, `enabled`, `shadow_ready`, `updated_at` | `certificate_pem`, `connector_type`, `connector_id`, `name`, `endpoint_url`, `action_mapping`, `mode`, `enabled` 等 17 项 |
| `ActionSeekPage` | `object` | `items`, `next_cursor` | `items`, `next_cursor` |
| `ActivityAccess` | `object` | `timestamp`, `event_id`, `type`, `target_kind`, `target` | `timestamp`, `event_id`, `type`, `target_kind`, `target`, `method`, `user_agent`, `dst_ip` 等 10 项 |
| `ActivityCount` | `object` | `value`, `count` | `value`, `count`, `last_seen` |
| `ActivityIpSummary` | `object` | `ip`, `event_count`, `risk_level`, `score`, `top_domains` | `ip`, `event_count`, `risk_level`, `score`, `top_domains`, `last_seen` |
| `ActivityOverview` | `object` | `sensor_id`, `window`, `event_count`, `active_ip_count`, `access_object_count`, `active_risk_ip_count`, `event_type_counts`, `protocol_counts`, `top_domains`, `top_http_hosts`, `top_tls_sni`, `top_user_agents`, `top_tls_fingerprints`, `top_dst_ports`, `top_dst_ips`, `top_source_ips`, `top_active_risk_ips` | `statistics_as_of`, `data_freshness`, `sensor_id`, `window`, `event_count`, `active_ip_count`, `access_object_count`, `active_risk_ip_count` 等 21 项 |
| `ActivityReport` | `object` | `dimension`, `total`, `classified_count`, `unknown_count`, `items` | `dimension`, `total`, `classified_count`, `unknown_count`, `items` |
| `ActivityReportItem` | `object` | `key`, `label`, `count`, `share` | `key`, `label`, `count`, `share`, `last_seen` |
| `ApplicationActivityItem` | `object` | - | `application_id`, `name`, `category`, `last_seen`, `terminal_count`, `connection_count`, `observation_count`, `missing_meter_connections` 等 10 项 |
| `ApplicationBucket` | `object` | - | `connection_count`, `upload_bytes`, `download_bytes`, `missing_meter_connections` |
| `ApplicationLibraryStatus` | `object` | - | `enabled`, `library`, `job`, `last_scan`, `error`, `retained_observations`, `config`, `retained_observations_known` 等 9 项 |
| `ApplicationMatch` | `object` | - | `rule_id`, `target_id`, `target_type`, `name`, `category`, `source`, `source_version`, `confidence` |
| `ApplicationObservation` | `object` | - | `event_id`, `timestamp`, `sensor_id`, `campus_id`, `ip`, `connection_id`, `event_type`, `domain` 等 13 项 |
| `ApplicationObservationPage` | `object` | - | `items`, `total`, `total_as_of`, `limit`, `offset`, `next_cursor` |
| `ApplicationProcessingJob` | `object` | - | `id`, `revision`, `status`, `version`, `from`, `to`, `processed`, `error` 等 19 项 |
| `ApplicationReport` | `object` | - | `items`, `versions`, `dns_observations`, `unknown_observations`, `missing_connection_observations`, `observation_count`, `unknown`, `multi_application` 等 11 项 |
| `AuditLog` | `object` | `audit_id`, `actor`, `action`, `target`, `outcome`, `created_at` | `audit_id`, `actor`, `action`, `target`, `outcome`, `created_at` |
| `BehaviorAnomalyConfig` | `object` | `enabled`, `scan_interval_minutes`, `lookback_hours`, `beacon_min_count`, `beacon_min_span_hours`, `beacon_max_cv`, `dns_tunnel_min_subdomains`, `dns_tunnel_min_entropy`, `dns_tunnel_min_label_len`, `baseline_min_active_hours`, `baseline_min_peak_hits`, `baseline_burst_ratio`, `late_night_min_hits`, `late_night_min_ratio`, `port_fanout_threshold`, `mining_port_min_buckets`, `mining_port_max_dst_ips`, `enable_overseas_media`, `notify_high_risk`, `report_high_risk_northbound` | `enabled`, `scan_interval_minutes`, `lookback_hours`, `beacon_min_count`, `beacon_min_span_hours`, `beacon_max_cv`, `dns_tunnel_min_subdomains`, `dns_tunnel_min_entropy` 等 20 项 |
| `BehaviorAnomalyCustomRule` | `object` | `rule_id`, `rule_type`, `value`, `label`, `source`, `enabled` | `rule_id`, `rule_type`, `category`, `severity`, `value`, `label`, `source`, `enabled` 等 10 项 |
| `BehaviorAnomalyFinding` | `object` | `finding_id`, `bucket_date`, `subject_ip`, `category`, `rule_key`, `rule_name`, `severity`, `score`, `status`, `title`, `summary`, `evidence`, `metrics`, `first_seen`, `last_seen`, `updated_at` | `finding_id`, `bucket_date`, `subject_ip`, `account_id`, `campus_id`, `sensor_id`, `category`, `rule_key` 等 22 项 |
| `BehaviorAnomalyListResponse` | `object` | `items`, `total`, `page`, `limit` | `items`, `total`, `page`, `limit` |
| `BehaviorAnomalyOverview` | `object` | `enabled`, `builtin_pack_version`, `total_open`, `critical_count`, `high_count`, `medium_count`, `low_count`, `affected_ips`, `affected_accounts`, `category_counts`, `status_counts` | `enabled`, `builtin_pack_version`, `total_open`, `critical_count`, `high_count`, `medium_count`, `low_count`, `affected_ips` 等 12 项 |
| `BehaviorAnomalyRulesResponse` | `object` | `config`, `builtin_pack_version`, `builtin_domains`, `builtin_ports`, `builtin_whitelist`, `custom_rules`, `recent_runs` | `config`, `builtin_pack_version`, `builtin_domains`, `builtin_ports`, `builtin_whitelist`, `custom_rules`, `recent_runs` |
| `BehaviorAnomalyRun` | `object` | `run_id`, `trigger`, `status`, `lookback_hours`, `findings_count`, `high_risk_count`, `duration_ms`, `started_at`, `finished_at` | `run_id`, `trigger`, `status`, `lookback_hours`, `findings_count`, `high_risk_count`, `duration_ms`, `error_message` 等 10 项 |
| `BehaviorReportAttempt` | `object` | `attempt_id`, `report_id`, `attempt`, `status`, `http_status`, `started_at`, `finished_at` | `attempt_id`, `report_id`, `attempt`, `status`, `http_status`, `remote_id`, `error`, `started_at` 等 9 项 |
| `BehaviorReportChannel` | `object` | - | - |
| `BehaviorReportChannelMutation` | `object` | `name`, `endpoint_url`, `auth_type`, `enabled` | `channel_id`, `name`, `endpoint_url`, `token_endpoint`, `token_method`, `token_scope`, `auth_type`, `secret` 等 17 项 |
| `BehaviorReportChannelPage` | `object` | `items` | `items`, `event_types` |
| `BehaviorReportOperationResult` | `object` | `report_id`, `status` | `report_id`, `status` |
| `BehaviorReportOutboxDetail` | `object` | `report`, `attempts` | `report`, `attempts` |
| `BehaviorReportOutboxPage` | `object` | `items`, `total`, `page` | `items`, `total`, `page` |
| `BehaviorReportOutboxRow` | `object` | `report_id`, `channel_id`, `event_type`, `status`, `attempts`, `occurred_at`, `created_at`, `updated_at` | `report_id`, `idempotency_key`, `channel_id`, `event_type`, `subject_type`, `subject_id`, `account_id`, `ip` 等 23 项 |
| `BehaviorReportOutboxSeekPage` | `object` | `items`, `next_cursor` | `items`, `next_cursor` |
| `BehaviorReportPreview` | `object` | `channel_id`, `payload` | `channel_id`, `payload` |
| `BehaviorReportTestResult` | `object` | `channel_id`, `status` | `channel_id`, `status`, `http_status`, `remote_id`, `error` |
| `BlacklistMutation` | `object` | - | - |
| `BrandInference` | `object` | `status`, `confidence`, `explanation`, `rule_version`, `window`, `as_of`, `candidates` | `status`, `brand`, `confidence`, `explanation`, `rule_version`, `window`, `as_of`, `candidates` |
| `BrandReference` | `object` | `brand`, `vendor`, `source`, `confidence`, `explanation` | `brand`, `vendor`, `source`, `confidence`, `explanation` |
| `CampusException` | `object` | `scope_type`, `scope_value`, `reason` | `exception_id`, `scope_type`, `scope_value`, `campus_id`, `reason`, `ruleset_version`, `valid_from`, `expires_at` 等 11 项 |
| `CaseHistoryResponse` | `object` | `items`, `page` | `items`, `page` |
| `Collector` | `object` | `kind` | `kind`, `version`, `interface` |
| `CreateExportRequest` | `object` | `kind` | `kind`, `from`, `to` |
| `CreateLabelRequest` | `object` | `target_type`, `target_id`, `label`, `reason`, `evidence_ids` | `target_type`, `target_id`, `label`, `reason`, `evidence_ids` |
| `DataFreshness` | `object` | `status`, `lag_seconds`, `partial` | `status`, `as_of`, `lag_seconds`, `available_from`, `partial` |
| `DestinationTargetFinding` | `object` | `finding_id`, `rule_id`, `subject_ip`, `behavior_type`, `matched_targets`, `unique_destinations`, `hit_count`, `window_start`, `window_end`, `first_seen`, `last_seen`, `pushed`, `created_at` | `finding_id`, `rule_id`, `rule_name`, `subject_ip`, `account_id`, `behavior_type`, `matched_targets`, `unique_destinations` 等 17 项 |
| `DestinationTargetFindingPage` | `object` | `items`, `total`, `page` | `items`, `total`, `page` |
| `DestinationTargetPreview` | `object` | `rule_id`, `rule_enabled`, `observations`, `window_seconds`, `items` | `rule_id`, `rule_enabled`, `observations`, `window_seconds`, `items` |
| `DestinationTargetPreviewItem` | `object` | `subject_ip`, `matched_targets`, `unique_destinations`, `hit_count` | `subject_ip`, `matched_targets`, `unique_destinations`, `hit_count`, `direction`, `first_seen`, `last_seen` |
| `DestinationTargetRule` | `object` | - | - |
| `DestinationTargetRuleMutation` | `object` | `name`, `behavior_type`, `target_type`, `window_seconds`, `threshold`, `direction` | `rule_id`, `name`, `enabled`, `behavior_type`, `target_type`, `targets`, `window_seconds`, `threshold` 等 11 项 |
| `DestinationTargetRulePage` | `object` | `items` | `items`, `behavior_types` |
| `DeviceBrandInferenceSummary` | `object` | `status`, `confidence` | `status`, `brand`, `confidence` |
| `DeviceConflict` | `object` | `conflict_id`, `ip`, `type`, `strength`, `confidence`, `summary`, `samples`, `related_device_ids` | `conflict_id`, `ip`, `type`, `strength`, `confidence`, `summary`, `samples`, `last_seen` 等 9 项 |
| `DeviceFilterFacets` | `object` | `brands`, `os_families` | `brands`, `os_families` |
| `DeviceFingerprintBundleManifest` | `object` | `schema_version`, `version`, `created_at`, `sources`, `files` | `schema_version`, `version`, `created_at`, `sources`, `files` |
| `DeviceFingerprintBundleSource` | `object` | `name`, `version`, `url`, `license` | `name`, `version`, `url`, `license` |
| `DeviceFingerprintLibraryStatus` | `object` | `version`, `status`, `source`, `checksum` | `source_catalog`, `domain_available`, `brand_eligible_rule_count`, `domain_processing_error`, `active_domain_version`, `pending_domain_version`, `domain_sources`, `version` 等 29 项 |
| `DeviceIPMatch` | `object` | `ip`, `source`, `matched_at`, `is_recent_ip` | `ip`, `source`, `matched_at`, `is_recent_ip` |
| `DeviceInventoryListItem` | `object` | `endpoint_id`, `vendor_confidence`, `brand_confidence`, `model_confidence`, `device_type_confidence`, `os_family_confidence`, `randomized_mac`, `recognition_conflict` | `router_observation`, `discovery`, `ip_match`, `device_name`, `brand_reference`, `brand_inference`, `endpoint_id`, `primary_mac` 等 34 项 |
| `DeviceInventoryListResponse` | `object` | `items`, `page`, `facets`, `read_model_updating` | `read_model_state`, `device_names_disabled`, `read_model_updating`, `as_of`, `facets`, `items`, `page` |
| `DeviceInventoryMetadataResponse` | `object` | `total`, `facets` | `read_model_state`, `total`, `facets`, `as_of` |
| `DeviceListResponse` | `object` | `items`, `page` | `device_names_disabled`, `facets_as_of`, `facets`, `items`, `page` |
| `DeviceName` | `object` | `value`, `source`, `manual`, `status`, `multiple_names` | `value`, `source`, `manual`, `status`, `multiple_names` |
| `DeviceRecognitionSummary` | `object` | `total_endpoints`, `coverage`, `event_count`, `attributed_event_count`, `event_attribution_rate`, `ecosystem_matched`, `ecosystem_attributed`, `ecosystem_unattributed`, `ecosystem_conflicts`, `backfill_processed`, `as_of`, `window` | `brand_inference_conflicts`, `brand_inference_enabled`, `domain_window`, `domain_processing_error`, `total_endpoints`, `auth_online_ips`, `auth_online_endpoints`, `auth_online_accounts` 等 30 项 |
| `DeviceSignal` | `object` | `signal_id`, `ip`, `source`, `kind`, `value`, `normalized_value`, `strength`, `confidence`, `weight`, `event_ids` | `signal_id`, `ip`, `source`, `kind`, `value`, `normalized_value`, `strength`, `confidence` 等 18 项 |
| `DiscoveryChassisCandidate` | `object` | `neighbor_mac`, `partner_mac`, `partner_ip`, `confidence`, `evidence` | `neighbor_mac`, `neighbor_name`, `partner_mac`, `partner_ip`, `partner_name`, `confidence`, `evidence` |
| `DiscoveryChassisCandidateList` | `object` | `items` | `items` |
| `DiscoveryCoverage` | `object` | `enabled`, `items` | `enabled`, `scope`, `freshness`, `capture_scope`, `quarantine`, `items` |
| `DiscoveryDevice` | `object` | `id`, `observations`, `category`, `identity_kind`, `capabilities`, `protocols`, `first_seen`, `last_seen`, `current`, `evidence_count` | `last_device_type`, `last_category`, `network_device_type`, `last_network_device_type`, `network_type_status`, `network_type_reason`, `network_type_evidence_ids`, `network_type_first_seen` 等 38 项 |
| `DiscoveryDeviceMetadata` | `object` | `total`, `identified`, `candidate`, `conflict`, `expired`, `types`, `as_of`, `count_unit`, `window` | `total`, `identified`, `candidate`, `conflict`, `expired`, `types`, `as_of`, `count_unit` 等 9 项 |
| `DiscoveryDevicePage` | `object` | `items`, `next_cursor`, `has_more`, `limit`, `window` | `freshness`, `network_type_coverage`, `items`, `next_cursor`, `has_more`, `total`, `count_unit`, `facets` 等 12 项 |
| `DiscoveryFreshness` | `object` | `status`, `lag_seconds`, `result_version` | `status`, `lag_seconds`, `processing_lag_seconds`, `last_projected_input_at`, `result_version`, `source`, `source_progress_status`, `archive_status` 等 14 项 |
| `DiscoveryHandshakeClue` | `object` | `kind`, `value`, `observed_at`, `evidence_id` | `kind`, `value`, `observed_at`, `evidence_id`, `dst_port` |
| `DiscoveryHandshakeClues` | `object` | `items` | `items` |
| `DiscoveryHistoryPage` | `object` | `items`, `has_more`, `next_cursor` | `snapshot`, `has_more`, `next_cursor`, `items` |
| `DiscoveryObservation` | `object` | `id`, `origin`, `observed_at`, `valid_until`, `explanation` | `id`, `event_id`, `source_id`, `node`, `site`, `domain`, `ip`, `mac` 等 26 项 |
| `DiscoveryObservedPort` | `object` | `sensor_id`, `src_ip`, `proto`, `dst_port`, `connection_outcome`, `last_seen`, `evidence_id` | `sensor_id`, `src_ip`, `proto`, `dst_port`, `connection_outcome`, `last_seen`, `evidence_id` |
| `DiscoveryObservedPorts` | `object` | `items` | `items` |
| `DiscoveryPassiveClientClue` | `object` | `kind`, `value`, `observed_at` | `kind`, `value`, `observed_at`, `evidence_id` |
| `DiscoveryPassiveEvidenceRef` | `object` | `observed_at` | `event_id`, `raw_sha256`, `observed_at`, `historical` |
| `DiscoveryPassiveSignal` | `object` | - | `sensor_id`, `ip`, `mac`, `ttl`, `os_hint`, `device_hint`, `dhcp_hostname`, `dhcp_vendor_class` 等 24 项 |
| `DiscoveryPassiveSignals` | `object` | `items`, `durable_status`, `client_status` | `durable_status`, `client_status`, `items` |
| `DiscoveryRecognitionSummary` | `object` | - | `capabilities`, `types`, `positions`, `conflict`, `evidence_count` |
| `DiscoveryServiceClue` | `object` | `sensor_id`, `mac`, `service_type`, `port`, `last_seen`, `evidence_id` | `sensor_id`, `mac`, `source_ip`, `service_type`, `service_name`, `service_target`, `port`, `last_seen` 等 9 项 |
| `DiscoveryServiceClues` | `object` | `items` | `items` |
| `DiscoveryStatistics` | `object` | `items`, `pending_updates` | `pending_updates`, `oldest_pending_at`, `items` |
| `DiscoveryTrends` | `object` | `days`, `as_of`, `window_days` | `days`, `top_types`, `as_of`, `window_days` |
| `DiscoveryTypeCatalogue` | `object` | `version`, `items` | `version`, `items` |
| `DpiFingerprintConflict` | `object` | `id`, `ip`, `conflict_type`, `type_label`, `risk_level`, `confidence`, `sample_count`, `scope`, `supporting_signal_types`, `assessment`, `detected_samples`, `reason`, `last_seen` | `id`, `ip`, `conflict_type`, `type_label`, `risk_level`, `confidence`, `device_count`, `sample_count` 等 14 项 |
| `DpiFlowDetail` | `object` | `flow`, `event`, `risk`, `evidence` | `flow`, `event`, `risk`, `evidence` |
| `DpiFlowListResponse` | `object` | `items`, `page` | `items`, `page` |
| `DpiFlowSample` | `object` | `flow_id`, `event_id`, `timestamp`, `app_protocol`, `payload_summary` | `flow_id`, `event_id`, `timestamp`, `sensor_id`, `interface_name`, `src_ip`, `src_port`, `dst_ip` 等 19 项 |
| `DpiOverview` | `object` | `sensor_id`, `window`, `event_count`, `active_ip_count`, `protocol_flow_count`, `fingerprint_conflict_count`, `flow_sample_count` | `statistics_as_of`, `sensor_id`, `window`, `event_count`, `active_ip_count`, `protocol_flow_count`, `fingerprint_conflict_count`, `flow_sample_count` 等 10 项 |
| `DpiProtocolFlow` | `object` | `protocol`, `app_protocol`, `category`, `share_percent`, `event_count`, `top_apps`, `top_targets` | `protocol`, `app_protocol`, `category`, `share_percent`, `event_count`, `bps_mbps`, `top_apps`, `top_targets` |
| `DpiTrendPoint` | `object` | `time`, `active_devices`, `risk_ips`, `event_count`, `pps`, `bps_mbps`, `cps`, `estimated` | `time`, `active_devices`, `risk_ips`, `event_count`, `pps`, `bps_mbps`, `cps`, `estimated` |
| `EndpointDeviceInventory` | `object` | `endpoint_id`, `entity_role`, `registration_status`, `merge_status`, `accounts`, `ips`, `access_ids`, `identity_confidence`, `recognition_confidence`, `randomized_mac`, `summary` | `current_account_candidates`, `current_account_conflict`, `current_account_observed_at`, `current_access_conflict`, `source_matches`, `evidence_refs`, `recognition_diagnostics`, `product_family` 等 60 项 |
| `EndpointDomainEvidence` | `object` | `endpoint_id`, `domain`, `ecosystem`, `event_source`, `attribution_method`, `rule_source`, `rule_version`, `category`, `confidence`, `first_seen`, `last_seen`, `count` | `rule_domain`, `source_url`, `source_version`, `service`, `purpose`, `brand_eligible`, `endpoint_id`, `ip` 等 21 项 |
| `EndpointEntity` | `object` | `endpoint_id`, `entity_role`, `first_seen`, `last_seen`, `identity_confidence` | `endpoint_id`, `primary_mac`, `entity_role`, `first_seen`, `last_seen`, `identity_confidence`, `attributes`, `registration_status` 等 21 项 |
| `EndpointIdentityProfile` | `object` | `endpoint_id`, `summary`, `endpoint`, `accounts`, `sessions`, `ip_history`, `access_history` | `discovery`, `device_names_disabled`, `device_name`, `recognition`, `brand_inference`, `endpoint_id`, `summary`, `endpoint` 等 15 项 |
| `EndpointObservation` | `object` | `record_id`, `kind`, `value`, `source`, `observed_at`, `confidence`, `evidence_state` | `record_id`, `kind`, `value`, `source`, `observed_at`, `confidence`, `event_id`, `evidence_state` 等 12 项 |
| `EndpointObservationPage` | `object` | `items`, `state` | `items`, `next_cursor`, `state` |
| `EndpointOnlineStatus` | `object` | `online`, `risk_status`, `is_router` | `online`, `account_id`, `ips`, `vlan`, `nas_ip`, `risk_status`, `risk_reason`, `is_router` 等 14 项 |
| `EndpointRegistrationDetails` | `object` | - | `name`, `device_type`, `manufacturer`, `model`, `serial_number`, `registered_ip`, `location` |
| `EndpointRegistrationPage` | `object` | `items`, `next_cursor`, `has_more`, `limit`, `as_of` | `items`, `next_cursor`, `has_more`, `limit`, `as_of` |
| `EndpointRegistrationRecord` | `object` | `endpoint_id`, `primary_mac`, `registration_status`, `owner_account`, `owner_name`, `owner_department`, `asset_tag`, `ownership_class`, `registration_note`, `registration_updated_at`, `registration_updated_by`, `registered_at`, `last_seen`, `merge_status`, `merged_into_endpoint_id`, `split_from_endpoint_id`, `source`, `registration_details` | `endpoint_id`, `primary_mac`, `registration_status`, `owner_account`, `owner_name`, `owner_department`, `asset_tag`, `ownership_class` 等 18 项 |
| `EnforcementAction` | `object` | `action_id`, `idempotency_key`, `connector_id`, `action_type`, `subject_id`, `status`, `mode`, `created_at`, `updated_at` | `action_id`, `idempotency_key`, `case_id`, `connector_id`, `action_type`, `subject_id`, `ip`, `account_id` 等 29 项 |
| `ErrorResponse` | `object` | `code`, `message` | `code`, `message` |
| `EventListResponse` | `object` | `events`, `page` | `events`, `page` |
| `EventTypeCount` | `object` | `type`, `count` | `type`, `count` |
| `Evidence` | `object` | `evidence_id`, `ip`, `type`, `window`, `score`, `confidence`, `severity`, `reason`, `samples`, `created_at` | `shared_access`, `proxy_protocol`, `evidence_id`, `ip`, `subject_type`, `subject_id`, `account_id`, `endpoint_id` 等 16 项 |
| `EvidenceSeverity` | `string` | - | 枚举: `info`, `low`, `medium`, `high` |
| `ExportJob` | `object` | `export_id`, `kind`, `status`, `created_by`, `created_at`, `row_count` | `export_id`, `kind`, `status`, `created_by`, `created_at`, `completed_at`, `row_count`, `error` 等 10 项 |
| `FingerprintCoverage` | `object` | `status`, `window`, `items` | `fresh`, `rebuild`, `status`, `window`, `as_of`, `count_semantics`, `evaluation_count_semantics`, `evaluation_flush_interval_seconds` 等 12 项 |
| `FingerprintRulePage` | `object` | `items`, `total`, `page`, `page_size` | `items`, `total`, `page`, `page_size` |
| `FingerprintSource` | `object` | `id`, `name`, `url`, `version`, `license`, `status`, `raw_count`, `condition_count`, `executable_count`, `model_count`, `dispositions`, `protocols`, `categories` | `kind`, `upstream_count`, `snapshot_url`, `license_files`, `id`, `name`, `url`, `version` 等 20 项 |
| `FingerprintSourceMatch` | `object` | `source_id`, `rule_id`, `version`, `name`, `protocol`, `direction`, `fields`, `strength` | `observed`, `source_id`, `rule_id`, `version`, `name`, `protocol`, `direction`, `fields` 等 13 项 |
| `FingerprintSourcePage` | `object` | `items`, `version` | `total`, `page`, `page_size`, `items`, `version` |
| `FingerprintSourceRule` | `object` | `id`, `source_id`, `original_id`, `version`, `name`, `protocol`, `direction`, `conditions`, `status`, `strength`, `examples` | `original_type`, `hardware_version`, `id`, `source_id`, `original_id`, `version`, `name`, `protocol` 等 19 项 |
| `FourKDatabaseConfig` | `object` | `host`, `port`, `database`, `username`, `tls` | `host`, `port`, `database`, `username`, `password`, `tls`, `authorization_id` |
| `FourKDatabaseResponse` | `object` | `configuration`, `password_configured`, `credential_source` | `configuration`, `password_configured`, `credential_source` |
| `FourKDirectory` | `object` | `source`, `products`, `groups`, `accounts`, `vlans`, `identity_sessions`, `controls` | `source`, `products`, `groups`, `accounts`, `vlans`, `product_observed_at`, `identity_observed_at`, `identity_sessions` 等 10 项 |
| `FourKDirectoryItem` | `object` | `id` | `id`, `name`, `parent_id`, `path` |
| `FourKIdentityAddress` | `object` | `host`, `config_version`, `source`, `sensor_id`, `configuration_path` | `host`, `config_version`, `source`, `sensor_id`, `configuration_path` |
| `FourKSyncResult` | `object` | `connector_id`, `source`, `online_total`, `identity_accounts`, `identity_sessions`, `products`, `groups`, `controls`, `capabilities`, `directory_ready` | `connector_id`, `source`, `online_total`, `identity_accounts`, `identity_sessions`, `products`, `groups`, `controls` 等 10 项 |
| `FreshRecognitionCoverage` | `object` | `status`, `since`, `as_of`, `window`, `input_semantics`, `completion_semantics`, `http_visibility`, `history_policy`, `items` | `status`, `since`, `as_of`, `window`, `input_semantics`, `completion_semantics`, `http_visibility`, `history_policy` 等 9 项 |
| `FreshRecognitionProtocol` | `object` | `protocol`, `purpose`, `status`, `inputs`, `parsed`, `attributed`, `features`, `candidates`, `conclusions`, `conflict`, `processing`, `unattributed`, `insufficient`, `errors`, `overdue` | `protocol`, `purpose`, `status`, `inputs`, `parsed`, `attributed`, `features`, `candidates` 等 21 项 |
| `IdentityAccessHistory` | `object` | `event_id`, `endpoint_id`, `account_id`, `access_id`, `seen_at`, `source` | `event_id`, `endpoint_id`, `account_id`, `access_id`, `vlan_id`, `switch_id`, `port_id`, `ap_id` 等 11 项 |
| `IdentityBridge` | `object` | `config`, `runtime`, `checked_at`, `read_only` | `config`, `runtime`, `checked_at`, `read_only`, `four_k_address` |
| `IdentityBridgeConfig` | `object` | `bridge_id`, `host`, `config_version`, `online_redis_addr`, `event_redis_addr`, `online_list`, `event_list`, `processing_list`, `source`, `sensor_id`, `campus_id`, `access_domain`, `batch_size`, `reconcile_interval_seconds` | `bridge_id`, `host`, `config_version`, `online_redis_addr`, `event_redis_addr`, `event_source_mode`, `event_source_mode_locked`, `radius_listen_addr` 等 19 项 |
| `IdentityBridgeRun` | `object` | `run_id`, `kind`, `status`, `records_read`, `records_emitted`, `records_skipped`, `records_malformed`, `retry_count`, `duration_ms`, `started_at` | `run_id`, `kind`, `status`, `records_read`, `records_emitted`, `records_skipped`, `records_malformed`, `retry_count` 等 12 项 |
| `IdentityBridgeRunPage` | `object` | `items`, `page` | `items`, `page` |
| `IdentityBridgeRunSeekPage` | `object` | `items`, `next_cursor`, `has_more` | `items`, `next_cursor`, `has_more` |
| `IdentityBridgeRuntime` | `object` | `state`, `active_host`, `active_config_version`, `online_channel_state`, `event_channel_state`, `snapshot_state`, `source_queue`, `processing_queue`, `online_members`, `online_sessions`, `committed_messages`, `bad_messages`, `event_consecutive_failures`, `snapshot_consecutive_failures`, `accounts`, `sessions` | `state`, `active_host`, `active_config_version`, `active_online_redis_addr`, `online_channel_state`, `event_channel_state`, `snapshot_state`, `source_queue` 等 27 项 |
| `IdentityDurableReceipt` | `object` | `protocol_version`, `batch_id`, `content_sha256`, `record_count`, `durably_accepted`, `accepted_at` | `protocol_version`, `batch_id`, `content_sha256`, `record_count`, `durably_accepted`, `accepted_at` |
| `IdentityIPMACHistory` | `object` | `event_id`, `endpoint_id`, `account_id`, `entity_role`, `seen_at`, `source` | `event_id`, `endpoint_id`, `account_id`, `ip`, `mac`, `entity_role`, `seen_at`, `source` |
| `IdentityPipelineSummary` | `object` | `accepted_sequence`, `processed_sequence`, `pending_records`, `export_pending_records`, `calibration_state`, `last_error` | `export_error`, `export_heartbeat_at`, `derived_cursor_at`, `derived_last_success_at`, `derived_error`, `accounts`, `sessions`, `statistics_at` 等 17 项 |
| `IdentitySnapshotReceipt` | `object` | `snapshot_id`, `status`, `observed_at`, `session_count`, `replayed` | `snapshot_id`, `status`, `observed_at`, `session_count`, `replayed` |
| `IdentitySnapshotRequest` | `object` | `source`, `sensor_id`, `campus_id`, `access_domain`, `observed_at`, `reconcile_interval_seconds`, `complete`, `expected_count`, `records` | `source`, `sensor_id`, `campus_id`, `access_domain`, `observed_at`, `reconcile_interval_seconds`, `complete`, `expected_count` 等 9 项 |
| `IdentitySnapshotUploadCreate` | `object` | `upload_id`, `source`, `sensor_id`, `observed_at`, `expected_count`, `expected_chunks`, `expected_sha256` | `upload_id`, `source`, `sensor_id`, `campus_id`, `access_domain`, `observed_at`, `reconcile_interval_hours`, `reconcile_interval_seconds` 等 11 项 |
| `IdentitySourceStatus` | `object` | `source`, `sensor_id`, `campus_id`, `access_domain`, `snapshot_id`, `observed_at`, `received_at`, `reconcile_interval_seconds`, `session_count`, `state`, `age_seconds` | `source`, `sensor_id`, `campus_id`, `access_domain`, `snapshot_id`, `observed_at`, `received_at`, `reconcile_interval_seconds` 等 11 项 |
| `IndexedPageMetadata` | `object` | `total`, `as_of` | `total`, `as_of`, `snapshot` |
| `IngestDiagnostic` | `object` | `schema_version`, `diagnostic_id`, `timestamp`, `sensor_id`, `collector`, `stage`, `type`, `severity`, `summary` | `schema_version`, `diagnostic_id`, `timestamp`, `sensor_id`, `collector`, `stage`, `type`, `severity` 等 13 项 |
| `IngestStatus` | `object` | `sensor_id`, `collector`, `storage_mode`, `healthy`, `severity`, `summary`, `last_counters`, `last_event_type_dist` | `sensor_id`, `collector`, `storage_mode`, `latest_run_id`, `latest_run_at`, `healthy`, `severity`, `summary` 等 10 项 |
| `InventoryAssociation` | `object` | `kind`, `value`, `source`, `first_seen`, `last_seen`, `observation_count`, `session_count`, `confidence` | `kind`, `value`, `source`, `first_seen`, `last_seen`, `observation_count`, `session_count`, `confidence` 等 9 项 |
| `InventoryDetail` | `object` | `profile`, `associations`, `state` | `profile`, `associations`, `association_counts`, `online_status`, `state` |
| `InventoryProjectionState` | `object` | `complete`, `updating`, `as_of` | `available`, `complete`, `updating`, `as_of`, `error`, `status`, `accepted_watermark`, `processed_watermark` 等 11 项 |
| `IpActivityProfile` | `object` | `ip`, `window`, `event_count`, `event_type_counts`, `protocol_counts`, `top_domains`, `top_http_hosts`, `top_tls_sni`, `top_user_agents`, `top_tls_fingerprints`, `top_dst_ports`, `top_dst_ips`, `recent_accesses` | `ip`, `window`, `event_count`, `first_seen`, `last_seen`, `event_type_counts`, `protocol_counts`, `top_domains` 等 15 项 |
| `IpDeviceInventory` | `object` | `ip`, `window`, `suspected_device_count`, `confidence`, `status`, `summary`, `devices`, `signals`, `conflicts` | `ip`, `window`, `suspected_device_count`, `confidence`, `status`, `summary`, `devices`, `signals` 等 11 项 |
| `IpTrafficObservationPage` | `object` | - | - |
| `Label` | `object` | - | - |
| `LabelKind` | `string` | - | 枚举: `confirmed_proxy`, `false_positive`, `benign`, `needs_more_data` |
| `LicenseStatus` | `object` | `enforced`, `valid`, `blocked`, `state`, `project`, `machine_id`, `machine_id_source`, `permanent`, `warning`, `warning_days`, `qr_url`, `online_check_enabled`, `online_status`, `clock_status`, `checked_at` | `enforced`, `valid`, `blocked`, `state`, `reason`, `project`, `machine_id`, `machine_id_source` 等 26 项 |
| `ListExactCount` | `object` | `total`, `queried_at` | `total`, `queried_at` |
| `LocalUser` | `object` | `user_id`, `username`, `display_name`, `role`, `disabled` | `user_id`, `username`, `display_name`, `role`, `disabled` |
| `LoginRequest` | `object` | `username`, `password` | `username`, `password` |
| `ManagedIdentityConfiguration` | `object` | `kind`, `source`, `sensor_id`, `campus_id`, `access_domain`, `user_cidrs`, `max_records`, `enabled` | `kind`, `source`, `sensor_id`, `campus_id`, `access_domain`, `user_cidrs`, `inventory_url`, `token` 等 10 项 |
| `ManagedIdentitySource` | `object` | `configuration`, `config_version`, `token_configured`, `state`, `blocker` | `configuration`, `config_version`, `token_configured`, `state`, `blocker` |
| `NativeObservationPage` | `object` | `items` | `next_before`, `items` |
| `NegativeEvidence` | `object` | `type`, `source`, `reason`, `score_delta` | `type`, `source`, `reason`, `score_delta`, `max_score`, `level_cap` |
| `NormalizedEventSummary` | `object` | `event_id`, `type`, `timestamp`, `subject`, `flow`, `confidence` | `proxy_protocol`, `event_id`, `source`, `source_event_type`, `type`, `timestamp`, `observer`, `subject` 等 12 项 |
| `NotificationAttempt` | `object` | `attempt_id`, `notification_id`, `attempt`, `status`, `http_status`, `started_at`, `finished_at` | `attempt_id`, `notification_id`, `attempt`, `status`, `http_status`, `remote_id`, `error`, `started_at` 等 9 项 |
| `NotificationChannel` | `object` | - | - |
| `NotificationChannelConfig` | `object` | - | `headers`, `client_id`, `message_type_code`, `send_types`, `tls_skip_verify`, `timeout_seconds` |
| `NotificationChannelMutation` | `object` | `name`, `channel_type`, `endpoint_url`, `auth_type`, `enabled` | `channel_id`, `name`, `channel_type`, `endpoint_url`, `token_endpoint`, `token_scope`, `auth_type`, `secret` 等 11 项 |
| `NotificationChannelPage` | `object` | `items` | `items` |
| `NotificationOperationResult` | `object` | `notification_id`, `status` | `notification_id`, `status`, `deleted` |
| `NotificationOutboxDetail` | `object` | `notification`, `attempts` | `notification`, `attempts` |
| `NotificationOutboxPage` | `object` | `items`, `total`, `page` | `items`, `total`, `page` |
| `NotificationOutboxRow` | `object` | `notification_id`, `account_id`, `template`, `status`, `attempts`, `created_at`, `updated_at` | `notification_id`, `idempotency_key`, `account_id`, `template`, `parameters`, `status`, `channel_id`, `attempts` 等 14 项 |
| `NotificationTemplate` | `object` | - | - |
| `NotificationTemplateMutation` | `object` | `name`, `body` | `template_id`, `name`, `channel_type`, `subject`, `body`, `enabled` |
| `NotificationTemplatePage` | `object` | `items`, `allowed_variables` | `items`, `allowed_variables` |
| `NotificationTestRequest` | `object` | - | `channel_id`, `template_id`, `variables` |
| `NotificationTestResult` | `object` | `channel_id`, `status` | `channel_id`, `template_id`, `status`, `http_status`, `remote_id`, `error` |
| `NumberedPagePosition` | `object` | `page`, `limit`, `cursor`, `as_of` | `page`, `limit`, `cursor`, `as_of`, `snapshot` |
| `ObservedDevice` | `object` | `device_id`, `ip`, `label`, `brand`, `vendor`, `os_family`, `device_type`, `model`, `confidence`, `signal_count`, `strong_signal_count`, `medium_signal_count`, `weak_signal_count`, `signals`, `fingerprints`, `summary` | `device_id`, `ip`, `label`, `brand`, `vendor`, `os_family`, `os_version`, `device_type` 等 23 项 |
| `OnlineAccountCounts` | `object` | `total_accounts`, `total_devices`, `confirmed`, `suspected`, `multi_device`, `normal`, `exempt` | `total_accounts`, `total_devices`, `confirmed`, `suspected`, `multi_device`, `normal`, `exempt` |
| `OnlineAccountDevice` | `object` | `device_key`, `ips`, `is_router` | `device_key`, `endpoint_id`, `mac`, `ipv4`, `ipv6`, `ips`, `vlan`, `nas_ip` 等 23 项 |
| `OnlineAccountFacets` | `object` | `brands`, `device_types` | `brands`, `device_types` |
| `OnlineAccountItem` | `object` | `account_id`, `device_count`, `session_count`, `risk_status`, `has_router`, `ips`, `devices` | `account_id`, `campus_id`, `device_count`, `session_count`, `risk_status`, `risk_reason`, `has_router`, `ips` 等 15 项 |
| `OnlineAccountListResponse` | `object` | `as_of`, `identity_connected`, `counts`, `facets`, `items`, `page` | `as_of`, `identity_connected`, `counts`, `facets`, `items`, `page` |
| `OnlineAccountPage` | `object` | `page`, `limit`, `total`, `has_more` | `page`, `limit`, `total`, `has_more` |
| `OnlineAccountTypeCount` | `object` | `device_type`, `count` | `device_type`, `count` |
| `OnlineIPCounts` | `object` | `total_ips`, `ipv4_ips`, `ipv6_ips`, `total_accounts`, `total_devices`, `confirmed`, `suspected`, `normal`, `exempt` | `total_ips`, `ipv4_ips`, `ipv6_ips`, `total_accounts`, `total_devices`, `confirmed`, `suspected`, `normal` 等 9 项 |
| `OnlineIPItem` | `object` | `ip`, `ip_family`, `account_id`, `is_router`, `risk_status` | `ip`, `ip_family`, `account_id`, `campus_id`, `endpoint_id`, `mac`, `vlan`, `nas_ip` 等 26 项 |
| `OnlineIPListResponse` | `object` | `as_of`, `identity_connected`, `counts`, `facets`, `items`, `page` | `as_of`, `identity_connected`, `counts`, `facets`, `items`, `page` |
| `OpenAccountRouterStatusResponse` | `object` | `query`, `as_of`, `using_router`, `suspected_router`, `using_shared_proxy`, `router_verdict`, `shared_proxy_verdict`, `verdict_scope`, `summary`, `online`, `online_device_count`, `online_devices`, `history` | `query`, `as_of`, `using_router`, `suspected_router`, `using_shared_proxy`, `router_verdict`, `shared_proxy_verdict`, `verdict_scope` 等 14 项 |
| `OpenBatchRouterStatusRequest` | `object` | - | `ips`, `account_ids`, `days`, `include_history` |
| `OpenBatchRouterStatusResponse` | `object` | `as_of`, `days`, `ips`, `accounts` | `as_of`, `days`, `ips`, `accounts` |
| `OpenCurrentIPStatus` | `object` | `online`, `ip`, `router_verdict`, `shared_proxy_verdict`, `is_router`, `confidence`, `evidence_summary` | `online`, `ip`, `ip_family`, `account_id`, `campus_id`, `endpoint_id`, `mac`, `vlan` 等 20 项 |
| `OpenHistoricalRecord` | `object` | `source`, `record_id`, `router_verdict`, `shared_proxy_verdict`, `confidence`, `evidence_summary` | `source`, `record_id`, `ip`, `account_id`, `mac`, `vlan`, `router_verdict`, `shared_proxy_verdict` 等 15 项 |
| `OpenHistorySummary` | `object` | `window_days`, `router_verdict`, `shared_proxy_verdict`, `record_count`, `records` | `window_days`, `router_verdict`, `shared_proxy_verdict`, `record_count`, `records` |
| `OpenIPRouterStatusResponse` | `object` | `query`, `as_of`, `using_router`, `suspected_router`, `using_shared_proxy`, `router_verdict`, `shared_proxy_verdict`, `verdict_scope`, `summary`, `current`, `history` | `query`, `as_of`, `using_router`, `suspected_router`, `using_shared_proxy`, `router_verdict`, `shared_proxy_verdict`, `verdict_scope` 等 11 项 |
| `OpenRouterListItem` | `object` | `online`, `ip`, `router_verdict`, `shared_proxy_verdict`, `confidence`, `evidence_summary` | `online`, `ip`, `ip_family`, `account_id`, `campus_id`, `endpoint_id`, `mac`, `vlan` 等 16 项 |
| `OpenRouterListResponse` | `object` | `as_of`, `counts`, `items`, `page` | `as_of`, `counts`, `items`, `page` |
| `OperationTask` | `object` | `task_id`, `kind`, `status`, `created_at` | `task_id`, `kind`, `status`, `created_at`, `completed_at`, `result`, `error`, `response_status` |
| `Organization` | `object` | `campuses`, `buildings`, `network_zones`, `access_points` | `campuses`, `buildings`, `network_zones`, `access_points` |
| `Overview` | `object` | `level_counts`, `pending_reviews`, `latest_shadow_run`, `throughput`, `top_evidence` | `statistics_as_of`, `data_freshness`, `level_counts`, `pending_reviews`, `open_case_count`, `overdue_case_count`, `latest_shadow_run`, `throughput` 等 9 项 |
| `Page` | `object` | `limit`, `next_cursor`, `total` | `limit`, `next_cursor`, `total` |
| `Permission` | `string` | - | 枚举: `policies:read`, `policies:manage`, `policies:authorize`, `risks:read`, `evidence:read`, `events:read`, `labels:create`, `endpoints:write`, `shadow:read`, `audit:read`, `rules:reload`, `ingest:read`, `dpi:read`, `device-fingerprint-library:update`, `exports:read`, `exports:create`, `cases:read`, `cases:write`, `identity:read`, `organization:read`, `organization:write`, `actions:read`, `actions:execute`, `actions:revoke`, `integrations:write`, `users:manage`, `notifications:read`, `notifications:manage`, `destination-targets:read`, `destination-targets:manage`, `behavior-reports:read`, `behavior-reports:manage` |
| `PolicyExecutionWindow` | `object` | - | `start_minute`, `end_minute` |
| `PolicyIdentitySession` | `object` | `session_id`, `account_id`, `ip`, `source`, `last_confirmed_at`, `group_id`, `product_id` | `session_id`, `account_id`, `ip`, `source`, `sensor_id`, `campus_id`, `access_domain`, `last_confirmed_at` 等 14 项 |
| `PolicyOrigin` | `object` | `source`, `snapshot_id`, `conversion_version`, `import_batch_id` | `source`, `snapshot_id`, `external_product_id`, `external_policy_ids`, `conversion_version`, `import_batch_id`, `reference_fields` |
| `ProductPolicySnapshot` | `object` | `schema_version`, `source`, `instance_id`, `observed_at`, `complete`, `products`, `controls`, `content_hash` | `schema_version`, `source`, `instance_id`, `observed_at`, `complete`, `content_hash`, `products`, `controls` |
| `ProxyProtocolEvidence` | `object` | `evidence_id`, `protocol`, `outcome`, `trusted`, `reason`, `source`, `parser_id`, `parser_version`, `rule_version`, `config_version`, `request_at`, `response_at`, `connection_id`, `transaction_id`, `event_ids`, `attribution` | `evidence_id`, `protocol`, `outcome`, `trusted`, `reason`, `confidence`, `source`, `sensor_id` 等 24 项 |
| `ProxyReviewCase` | `object` | `case_id`, `ip`, `access_ids`, `destinations`, `destination_ips`, `destination_domains`, `tls_fingerprints`, `protocols`, `rule_matches`, `event_count`, `tls_count`, `quic_count`, `alert_count`, `confidence_level`, `first_seen`, `last_seen`, `duration_seconds`, `evidence_ids`, `risk_score`, `risk_level`, `review_status` | `case_id`, `ip`, `account_id`, `endpoint_id`, `access_ids`, `destinations`, `destination_ips`, `destination_domains` 等 27 项 |
| `ProxyReviewResponse` | `object` | `sensor_id`, `window`, `event_count`, `case_count`, `account_count`, `endpoint_count`, `destination_count`, `high_confidence_count`, `items`, `page` | `sensor_id`, `window`, `event_count`, `case_count`, `account_count`, `endpoint_count`, `destination_count`, `high_confidence_count` 等 10 项 |
| `ProxyRuleMatch` | `object` | `event_id`, `signature`, `timestamp` | `event_id`, `signature`, `category`, `action`, `severity`, `timestamp` |
| `RecognitionCoverage` | `object` | `known`, `rate` | `known`, `rate` |
| `RecognitionDiagnostics` | `object` | `stage`, `accepted_signals`, `candidate_rules` | `stage`, `reason`, `protocols`, `accepted_signals`, `candidate_rules` |
| `RecognitionDimensionEvidence` | `object` | `dimension`, `value`, `layer`, `confidence` | `dimension`, `value`, `layer`, `field`, `rule_id`, `confidence`, `refs` |
| `RecognitionEvidenceRef` | `object` | `event_id`, `protocol`, `field`, `source_family` | `event_id`, `protocol`, `field`, `source_family`, `observed_at` |
| `RecognitionProductCandidate` | `object` | `source`, `confidence` | `family`, `vendor`, `brand`, `model`, `device_type`, `source`, `field`, `confidence` |
| `RecommendedAction` | `string` | - | 枚举: `record`, `shadow_watch`, `shadow_manual_review`, `shadow_confirm_review` |
| `RiskCase` | `object` | `case_id`, `subject_type`, `subject_id`, `status`, `priority`, `risk_score`, `risk_confidence`, `assessment_level`, `due_at`, `first_seen`, `last_seen`, `created_at`, `updated_at` | `case_id`, `subject_type`, `subject_id`, `ip`, `account_id`, `endpoint_id`, `campus_id`, `department` 等 40 项 |
| `RiskCaseListResponse` | `object` | `items`, `page` | `items`, `page` |
| `RiskLevel` | `string` | - | 枚举: `normal`, `suspicious`, `high`, `confirmed` |
| `RiskListResponse` | `object` | `items`, `page` | `items`, `page` |
| `RiskSnapshot` | `object` | `ip`, `score`, `level`, `confidence`, `window`, `evidence_ids`, `summary`, `recommended_action`, `updated_at`, `suspected_device_count`, `device_confidence` | `ip`, `subject_type`, `subject_id`, `account_id`, `endpoint_id`, `score`, `raw_score`, `level` 等 30 项 |
| `Role` | `string` | - | 枚举: `viewer`, `reviewer`, `operator`, `admin` |
| `RootFilesystemStatus` | `object` | `path`, `total_bytes`, `used_bytes`, `available_bytes`, `used_percent` | `path`, `total_bytes`, `used_bytes`, `available_bytes`, `used_percent`, `inodes_total`, `inodes_free`, `inodes_used_percent` |
| `RouterAssessment` | `object` | `assessment_id`, `role`, `status`, `confidence`, `independent_sources`, `sources`, `infrastructure`, `brand_reference_only`, `association_quality`, `ambiguous`, `confirmed_router`, `rule_version`, `first_seen`, `last_seen`, `expires_at`, `conflicts`, `score_components` | `assessment_id`, `endpoint_id`, `ip`, `mac`, `vlans`, `brand`, `series`, `model` 等 29 项 |
| `RouterAssessmentHistory` | `object` | `status`, `confidence`, `rule_version`, `changed_at`, `conflicts` | `status`, `confidence`, `rule_version`, `changed_at`, `conflicts` |
| `RouterAssessmentPage` | `object` | `items`, `page` | `items`, `page` |
| `RouterAuthBinding` | `object` | `session_id`, `account_id`, `assigned_ips`, `source`, `match_basis`, `ambiguous` | `session_id`, `account_id`, `assigned_ips`, `mac`, `vlan`, `nas_ip`, `access_id`, `source` 等 12 项 |
| `RouterBrandCount` | `object` | `brand`, `count` | `brand`, `count` |
| `RouterEvidence` | `object` | `evidence_id`, `assessment_id`, `kind`, `source`, `source_family`, `strength`, `score`, `rule_id`, `rule_version`, `explanation`, `association_quality`, `first_seen`, `last_seen`, `expires_at`, `expired`, `event_ids` | `evidence_id`, `assessment_id`, `kind`, `library`, `label_only`, `endpoint_id`, `ip`, `mac` 等 36 项 |
| `RouterObservationDetail` | `object` | - | - |
| `RouterObservationReport` | `object` | `as_of`, `candidate`, `likely`, `confirmed` | `as_of`, `candidate`, `likely`, `confirmed`, `top_brands` |
| `RouterScoreComponent` | `object` | `source_family`, `evidence_id`, `score`, `explanation` | `source_family`, `evidence_id`, `score`, `explanation`, `library` |
| `RouterSharedDevice` | `object` | - | `device_type`, `brand`, `model`, `os_family`, `first_seen`, `last_seen` |
| `RouterSharedSummary` | `object` | - | `observation_id`, `status`, `confidence`, `confirmation_basis`, `current`, `device_lower_bound`, `known_device_count`, `device_type_counts` 等 15 项 |
| `RuleReloadResult` | `object` | `status`, `mode`, `requested_at` | `status`, `mode`, `requested_at` |
| `RulesStatus` | `object` | `reload_supported`, `reload_status` | `reload_supported`, `reload_status` |
| `SRun4KIntegration` | `object` | `connector_id`, `host`, `source`, `sensor_id`, `reconcile_interval_hours`, `event_channel_state`, `connection_state`, `channels`, `identity_accounts`, `identity_sessions`, `products`, `groups`, `controls` | `connector_id`, `host`, `authorization_database_host`, `online_redis_host`, `catalog_redis_host`, `event_redis_host`, `northbound_api_host`, `credentials` 等 26 项 |
| `SRun4KIntegrationRequest` | `object` | `authorization_database_host`, `online_redis_host`, `catalog_redis_host`, `northbound_api_host` | `host`, `authorization_database_host`, `online_redis_host`, `catalog_redis_host`, `event_redis_host`, `northbound_api_host`, `reconcile_interval_hours`, `credentials` |
| `SRun4KSyncResult` | `object` | `connector_id`, `source`, `synced_at`, `identity_accounts`, `identity_sessions`, `address_records`, `products`, `groups`, `controls`, `event_channel_state`, `connection_state`, `enforcement_ready` | `connector_id`, `source`, `synced_at`, `identity_accounts`, `identity_sessions`, `address_records`, `products`, `groups` 等 12 项 |
| `Session` | `object` | `user`, `role`, `permissions` | `user`, `role`, `permissions`, `csrf_token`, `device_discovery_menu_hidden` |
| `ShadowRun` | `object` | `run_id`, `started_at`, `finished_at`, `sensor_id`, `previous_offset`, `new_offset`, `truncated`, `normalized`, `evidence_count`, `risk_count`, `risk_list_count` | `run_id`, `started_at`, `finished_at`, `sensor_id`, `previous_offset`, `new_offset`, `truncated`, `normalized` 等 17 项 |
| `SharedAccessCaseEvidence` | `object` | `observation_id`, `generation_id`, `status`, `confidence`, `strong_anchor`, `device_lower_bound`, `coverage_state`, `window_start`, `window_end`, `signal_groups`, `reasons`, `source_event_ids`, `anchor_identities` | `role_evidence_id`, `role_rule`, `role_event_id`, `role_value_excerpt`, `role_rule_version`, `role_source`, `role_input`, `decision_id` 等 27 项 |
| `SharedAccessEvaluation` | `object` | `state`, `ip`, `sensor_id`, `reasons` | `id`, `state`, `account_id`, `ip`, `sensor_id`, `campus_id`, `access_domain`, `rule_version` 等 20 项 |
| `SharedAccessReview` | `object` | `review_id`, `account_id`, `campus_id`, `access_domain`, `session_generation`, `episode`, `state`, `latest_version`, `latest_result`, `coverage_state`, `created_at`, `updated_at` | `review_id`, `account_id`, `campus_id`, `access_domain`, `session_generation`, `episode`, `state`, `latest_version` 等 13 项 |
| `SharedBehaviorAssessment` | `object` | `observation_id`, `sensor_id`, `ip`, `status`, `confidence`, `signal_groups`, `reasons`, `conflicts`, `coverage_state`, `rule_version`, `first_seen`, `last_seen`, `window_start`, `window_end`, `expires_at`, `router`, `score_components`, `feature_samples`, `event_ids`, `known_device_count`, `known_devices` | `confirmation_basis`, `decision_id`, `case_id`, `action_id`, `review_reason`, `session_generation`, `whitelist_match`, `current` 等 45 项 |
| `SharedBehaviorDetail` | `object` | - | - |
| `SharedBehaviorHistory` | `object` | `status`, `confidence`, `signal_groups`, `coverage_state`, `rule_version`, `observed_at`, `created_at` | `status`, `confidence`, `signal_groups`, `coverage_state`, `rule_version`, `observed_at`, `created_at` |
| `SharedBehaviorKnownDevice` | `object` | `identity_id`, `model`, `observations`, `first_seen`, `last_seen` | `identity_id`, `brand`, `model`, `os_family`, `device_type`, `observations`, `first_seen`, `last_seen` |
| `SharedBehaviorPage` | `object` | `items`, `page` | `items`, `page` |
| `SharedBehaviorReport` | `object` | `as_of`, `pending_review`, `confirmed` | `as_of`, `from`, `outlets`, `accounts`, `unattributed`, `coverage_gap_outlets`, `missing_binding_outlets`, `mirror_mismatch_outlets` 等 16 项 |
| `SharedBehaviorRouterContext` | `object` | - | `role_evidence_id`, `role_rule`, `role_event_id`, `role_value_excerpt`, `role_rule_version`, `role_source`, `role_input`, `assessment_id` 等 14 项 |
| `SharedBehaviorScoreComponent` | `object` | `signal`, `score`, `explanation` | `signal`, `score`, `explanation` |
| `SharedDecisionTrend` | `object` | `from`, `to`, `bucket_minutes`, `buckets` | `from`, `to`, `bucket_minutes`, `buckets` |
| `SharedDeviceProfile` | `object` | `profile_id`, `brand_reference_only`, `identity_state`, `identity_current`, `identity_at`, `identity_expires_at`, `identity_evidence_id`, `identity_assessment_id`, `identity_basis`, `address_state`, `current_shared`, `address_only`, `confidence`, `identity_conflict`, `shared_confidence`, `latest_account_active`, `account_conflict`, `first_seen`, `last_observed_at`, `materialized_at` | `profile_id`, `sensor_id`, `campus_id`, `endpoint_id`, `mac`, `ip`, `vlan`, `addresses` 等 41 项 |
| `SharedDeviceProfileDetail` | `object` | `profile`, `history` | `profile`, `history` |
| `SharedDeviceProfileHistory` | `object` | `kind`, `observed_at`, `snapshot` | `kind`, `observed_at`, `source_id`, `snapshot` |
| `SharedDeviceProfilePage` | `object` | `items`, `page`, `checked_at`, `as_of`, `freshness_state`, `pending_jobs` | `items`, `checked_at`, `as_of`, `freshness_state`, `materialized_at`, `pending_jobs`, `oldest_pending_at`, `materializer_error` 等 9 项 |
| `SharedDisconnectPreview` | `object` | `review_id`, `connector_id`, `evidence_version`, `identity_version`, `config_version`, `fingerprint`, `ready`, `blockers`, `plan` | `review_id`, `connector_id`, `evidence_version`, `identity_version`, `config_version`, `fingerprint`, `ready`, `blockers` 等 9 项 |
| `SharedReviewHistoryPage` | `object` | `items`, `next_cursor` | `items`, `next_cursor`, `snapshot` |
| `SharedScoringConfig` | `object` | `version`, `signals` | `version`, `updated_at`, `updated_by`, `signals` |
| `SharedScoringSignal` | `object` | `key`, `label`, `category`, `enabled`, `weight`, `default_weight`, `min_weight`, `max_weight`, `description` | `key`, `label`, `category`, `enabled`, `weight`, `default_weight`, `min_weight`, `max_weight` 等 9 项 |
| `SharedScoringSignalUpdate` | `object` | `key` | `key`, `enabled`, `weight` |
| `SourceObservability` | `object` | `source_event_type`, `event_count`, `mac_attributed_count` | `source_event_type`, `event_count`, `mac_attributed_count` |
| `StreamBodyRef` | `object` | `class`, `month`, `scope`, `key`, `sha256` | `epoch`, `class`, `month`, `scope`, `key`, `sha256` |
| `StreamDiscoveryReceipt` | `object` | `generation`, `epoch`, `scope_id`, `event_key`, `content_sha256`, `first_accepted_at`, `projected_at`, `read_observed_at`, `result`, `archive_state`, `body_ref` | `generation`, `epoch`, `scope_id`, `event_key`, `content_sha256`, `first_accepted_at`, `projected_at`, `read_observed_at` 等 11 项 |
| `StreamEventIndexItem` | `object` | `observed_at`, `event_key`, `protocol`, `event_type`, `source`, `sensor_id`, `body_ref` | `observed_at`, `event_key`, `protocol`, `event_type`, `source`, `sensor_id`, `subject_ip`, `subject_mac` 等 13 项 |
| `StreamEventIndexPage` | `object` | `events` | `events`, `next_cursor` |
| `StreamRiskCurrentPage` | `object` | `items`, `accepted_after` | `items`, `next_cursor`, `accepted_after` |
| `StreamRiskCutoverResponse` | `object` | `active` | `active`, `status` |
| `StreamRiskCutoverStatus` | `object` | `sensor_id`, `cancel_id`, `accepted_after`, `canceled_subjects`, `prior_canceled_subjects`, `audited_at`, `pending_subjects`, `pending_older_than_5s`, `prior_router_canceled_index_rows` | `sensor_id`, `cancel_id`, `accepted_after`, `canceled_subjects`, `prior_canceled_subjects`, `audited_at`, `pending_subjects`, `pending_older_than_5s` 等 13 项 |
| `StreamRiskSubjectState` | `object` | `state` | `state`, `accepted_after`, `pending_since`, `snapshot` |
| `StreamRouterHistoryGap` | `object` | `cancel_id`, `indexed_after`, `canceled_index_rows`, `prior_processed_events`, `audited_at` | `cancel_id`, `indexed_after`, `canceled_index_rows`, `prior_processed_events`, `audited_at` |
| `StreamSourceHistoryGap` | `object` | `epoch`, `source_owner`, `canceled_records`, `canceled_bytes`, `audit_batches`, `manifest_sha256`, `cutoff_at` | `epoch`, `source_owner`, `canceled_records`, `canceled_bytes`, `audit_batches`, `manifest_sha256`, `cutoff_at` |
| `UpdateEndpointRegistrationRequest` | `object` | `registration_status` | `registration_status`, `owner_account`, `owner_name`, `owner_department`, `asset_tag`, `ownership_class`, `registration_note`, `merge_status` 等 11 项 |
| `UpdateSharedScoringConfigRequest` | `object` | `signals` | `signals` |
| `UserMutation` | `object` | - | `username`, `display_name`, `role`, `password`, `disabled` |
| `WhitelistEntry` | `object` | - | - |
| `WhitelistMutation` | `object` | `type`, `value`, `reason`, `enabled`, `revision` | `type`, `value`, `reason`, `campus_id`, `access_domain`, `enabled`, `revision`, `valid_from` 等 9 项 |
| `WhitelistPage` | `object` | `items`, `page`, `checked_at` | `items`, `page`, `checked_at` |
<!-- END GENERATED: OPENAPI_REFERENCE -->
