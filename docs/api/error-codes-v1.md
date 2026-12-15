# Proxy Sentinel 控制面统一错误码中文映射表（v1）

> **源码基准**：本表由 `scripts/export-api-reference.mjs` 自动扫描 [internal/controlplane/](../../internal/controlplane/) 全部非测试 Go 源码生成并校验。  
> **配套接口文档**：[Proxy Sentinel 控制面 API 参考文档（v1）](control-plane-v1-reference.md)。  
> **自动校验命令**：`node scripts/export-api-reference.mjs --check`。

---

## 1. 统一错误响应契约

控制面除极少数兼容/扩展载荷外，所有错误响应均遵循 `ErrorResponse`（定义于 `internal/controlplane/server.go:302`）：

```json
{
  "code": "error_code_identifier",
  "message": "面向排障或用户的可读说明"
}
```

### 1.1 敏感信息自动脱敏规则

`writeError`（`internal/controlplane/server.go:3465`）在输出响应前会自动检测 `sqlstate`、`pgx:`、`clickhouse`、`dial tcp`、`connection refused`、`x509:`、`select`/`update`/`delete from` 等内部存储或文件系统关键字：
- 一旦命中且属于 `4xx`/`5xx` 内部异常，服务端仅在后台日志打印完整明细，对调用方统一脱敏返回 `"internal storage or service error"`，同时保留精确的业务 `code` 供前端或集成方区分故障域。

### 1.2 特殊结构错误载荷说明

| 错误码 | HTTP 状态码 | 额外返回字段 | 说明 |
| --- | --- | --- | --- |
| `license_required` | `402` | `state`, `license` | 授权未激活、已过期或触发时钟回拨保护，附带当前授权摘要供前端直接引导至 `/settings/license`。 |
| 身份批次部分校验失败 | `422` / `500` | `IdentityIngestBatch` 对象 | `/integrations/identity/events` 整批或部分记录解析异常时返回批次回执与明细计数。 |
| 共享下线前置阻断 | `409` | 预览/阻断详情对象 | `/shared-access/reviews/{id}/disconnect` 前置校验未通过时返回包含具体阻断原因的预检结果。 |
| 在线更新网关失败 | `502` | `FingerprintLibraryStatus` | `/device-fingerprint-library/update` 联网拉取失败时返回当前特征库状态及错误详情。 |

---

## 2. HTTP 状态码分层与重试策略

| HTTP 状态码 | 语义分类 | 调用方默认处置建议 |
| --- | --- | --- |
| `400` / `422` | 请求语法错误、参数越界、语义校验不通过 | **不可直接重试**；检查参数类型、时间范围、分页大小或 JSON 载荷后修正重发。 |
| `401` | 未认证、会话过期或 Bearer/HMAC 签名无效 | 重新登录或刷新集成凭据/时间戳签名后再调用。 |
| `402` | 系统 License 授权受限 | 联系管理员激活或同步授权许可。 |
| `403` | RBAC 权限不足、CSRF 校验失败、全局只读熔断或来源未登记 | 核对账号角色权限、补充 `X-CSRF-Token` 或确认运维窗口只读状态。 |
| `404` / `405` | 资源不存在或 HTTP 方法不支持 | 核对资源 ID 与接口路径/方法定义。 |
| `408` | 上游读取或请求上下文取消/超时 | 缩小查询时间窗口，若为幂等写操作保留原 `Idempotency-Key` 重试。 |
| `409` | 状态冲突、乐观锁版本变化、白名单抑制、冷却期或影子门禁未通过 | 重新拉取最新实体状态/版本号或预览确认信息后再决定下一步操作。 |
| `413` | 请求体超过路由限制（4 MiB / 8 MiB / 32 MiB） | 拆分批次或改用分片上传接口。 |
| `429` | 异步任务队列满或身份入箱队列满 | **遵循 `Retry-After` 退避重试**，写操作保留原批次与 `Idempotency-Key`。 |
| `500` / `502` / `503` | 内部服务异常、上游 4K 网关异常或 PG/CH 存储暂不可用 | 检查 `/readyz` 各组件状态；读接口与带幂等键的写接口可指数退避重试。 |

---

## 3. 全量错误码映射表（自动生成校验区）

<!-- BEGIN GENERATED: ERROR_CODES_TABLE -->
- **覆盖错误码总数**：`585` 个唯一业务/系统错误码（自动扫描自 `internal/controlplane/*.go`）
- **业务域分类数**：`15` 类

### 错误码域分布汇总

| 业务域 | 错误码数量 |
| --- | ---: |
| 案件运营与组织架构 | 34 |
| 北向处置与连接器 | 35 |
| 防代理策略、白黑名单与例外 | 57 |
| 风险快照、流量观察与分页 | 23 |
| 共享上网排查与违规观察 | 42 |
| 认证、鉴权与核心查询 | 81 |
| 身份接入与事件入箱 | 66 |
| 深澜 4K 集成与原生对接 | 52 |
| 授权与许可管理 | 3 |
| 网络发现与路由器观察 | 44 |
| 系统与通用接口 | 37 |
| 异步任务、导出、审计、通知与系统报表 | 51 |
| 异常上网行为与外发报告 | 23 |
| 终端档案、设备指纹与实名登记 | 16 |
| AI 中转与 DPI 应用观测 | 21 |

### 全量错误码中英文映射明细表

#### 案件运营与组织架构（34）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `assignee_required` | `400` | 缺少必需的处理人。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1043, operations.go:1141` |
| `bad_access_point` | `400` | 接入点参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1292, organization_postgres.go:191` |
| `bad_building` | `400` | 楼栋参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1267, organization_postgres.go:165` |
| `bad_campus` | `400` | 校园参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1257, organization_postgres.go:155` |
| `bad_case_batch` | `400` | 案件批次参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1133` |
| `bad_case_batch_operation` | `400` | 案件批次操作参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1137` |
| `bad_case_disposition` | `400` | 案件处置结论参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1079` |
| `bad_case_id` | `400` | 案件编号无效（案件标识 ID参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:924, server.go:1138, violation_api.go:177` |
| `bad_case_priority` | `400` | 案件优先级参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1072` |
| `bad_case_request` | `400` | 案件请求参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1026` |
| `bad_case_status` | `400` | 案件状态参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1057` |
| `bad_comment` | `400` | 评论参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1092` |
| `bad_history_kind` | `400` | 历史记录类别参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `case_history_file.go:15, case_history_postgres.go:23` |
| `bad_network_zone` | `400` | 网络区域参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1277, organization_postgres.go:176` |
| `bad_network_zone_cidr` | `400` | 网络区域CIDR 网段参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1282, organization_postgres.go:180` |
| `bad_organization_kind` | `400` | 组织架构类别参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `operations.go:1233, organization_postgres.go:112` |
| `bad_organization_parent` | `400` | 组织架构上级节点参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `organization_postgres.go:216` |
| `case_closed` | `409` | 案件已关闭。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `operations.go:1083` |
| `case_disposition_required` | `409` | 缺少必需的案件处置结论。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `operations.go:1065` |
| `case_history_unavailable` | `503` | 案件历史记录服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `case_history_postgres.go:40, case_history_postgres.go:51` |
| `case_not_found` | `404` | 案件不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `case_history_file.go:47, case_history_postgres.go:44, case_history_postgres.go:73` |
| `case_not_open` | `409` | 案件未处于开放状态状态。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `operations.go:1047, operations.go:1167` |
| `case_operation_not_found` | `404` | 案件操作不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `operations.go:1099` |
| `case_queue_unavailable` | `503` | 案件队列服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `cases_query.go:29` |
| `case_storage_failed` | `503` | 案件存储失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `case_mutation_postgres.go:17, case_mutation_postgres.go:27, case_mutation_postgres.go:51` |
| `case_unavailable` | `503` | 案件服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `case_history_postgres.go:67, case_history_postgres.go:77, case_history_postgres.go:81` |
| `invalid_case_transition` | `409` | 案件状态流转格式或取值无效。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `operations.go:1061, operations.go:1163` |
| `organization_database_failed` | `500` | 组织架构数据库失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `organization_postgres.go:95` |
| `organization_endpoint_not_found` | `404` | 组织架构端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `operations.go:1300, organization_postgres.go:200` |
| `save_case_batch_failed` | `500` | 保存案件批次失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `operations.go:1189` |
| `save_case_failed` | `500` | 保存案件失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `operations.go:1120` |
| `save_organization_failed` | `500` | 保存组织架构失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `operations.go:1305` |
| `shared_session_case_open` | `409` | 该认证会话已有未关闭案件（共享上网会话案件开放状态）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `operations.go:1109` |
| `sync_cases_failed` | `500` | 同步案件失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `operations.go:906` |

#### 北向处置与连接器（35）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `action_endpoint_not_found` | `404` | 处置动作端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `actions.go:207` |
| `action_master_key_required` | `409` | 未配置后端 `PROXY_SENTINEL_ACTION_MASTER_KEY`，无法加密保存北向连接器或 4K 凭据。 | 在 `0600` 权限的环境文件中配置至少 32 字节的 `PROXY_SENTINEL_ACTION_MASTER_KEY` 并重启控制面。 | `actions.go:304, authorization_database.go:146, srun4k_integration.go:342` |
| `action_not_found` | `404` | 处置动作不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `action_mutation_postgres.go:136, actions.go:201, actions.go:994` |
| `action_not_revocable` | `409` | 处置动作未处于可撤销状态。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `actions.go:1018` |
| `action_read_unavailable` | `503` | 处置动作读取服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `action_reads_postgres.go:19, action_reads_postgres.go:25, actions.go:197` |
| `action_receipt_conflict` | `409` | 处置动作回执版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `actions.go:506` |
| `action_storage_failed` | `503` | 处置记录读取失败（处置动作存储失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `action_mutation_postgres.go:103, action_mutation_postgres.go:122, action_mutation_postgres.go:140` |
| `bad_action` | `400` | 处置动作参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `action_submission_postgres.go:18, actions.go:523` |
| `bad_action_callback` | `400` | 处置动作异步回调参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `action_mutation_postgres.go:84, actions.go:466, actions.go:476` |
| `bad_connector` | `400` | 北向连接器参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:229, actions.go:233, connector_mutation_postgres.go:16` |
| `bad_connector_certificate` | `400` | 证书固定信任仅适用于HTTPS原生4K连接器（北向连接器证书参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:277, actions.go:282` |
| `bad_connector_mode` | `400` | 北向连接器运行模式参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:242` |
| `bad_connector_type` | `400` | 北向连接器类型参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:253` |
| `bad_connector_url` | `400` | 北向连接器URL 地址参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:238` |
| `bad_cursor` | `400` | 发现记录已改用游标分页，请删除 offset 参数（分页游标参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:1122, cases_query.go:22, discovery.go:123` |
| `bad_emergency_stop` | `400` | 紧急停止停止参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:380` |
| `bad_limit` | `400` | 分页上限参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:1117, ai_relay.go:319, audit_seek.go:22` |
| `bad_page` | `400` | 分页参数不正确（分页参数参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `action_reads_postgres.go:29, action_reads_postgres.go:35, action_reads_postgres.go:78` |
| `callback_signature_invalid` | `401` | 北向动作异步回调签名（`X-Proxy-Sentinel-Signature`）或时间戳校验失败。 | 核对 `HMAC-SHA256(secret, timestamp + "." + raw_body)` 算法与 5 分钟时间戳偏差窗口。 | `action_mutation_postgres.go:93, action_mutation_postgres.go:99, action_mutation_postgres.go:108` |
| `check_campus_exception_failed` | `500` | 校验校园例外失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:590, actions.go:596` |
| `connector_not_found` | `404` | 连接器不存在（北向连接器不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `actions.go:419, authorization_database.go:94, four_k_sync.go:342` |
| `connector_secret_required` | `400` | 缺少必需的北向连接器密钥。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:310` |
| `connector_secret_unavailable` | `409` | 北向连接器密钥服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `actions.go:432` |
| `connector_test_failed` | `502` | 北向连接器连通测试失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:452` |
| `connector_unreachable` | `502` | 北向连接器不可达。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:446` |
| `idempotency_key_required` | `400` | 请求头缺少必需的 `Idempotency-Key` 幂等键。 | 为每次独立业务提交生成并携带稳定的 `Idempotency-Key`（重试保持同值）。 | `action_submission_postgres.go:23, actions.go:536, identity_event_batches.go:33` |
| `native_connector_secret_not_supported` | `400` | 原生深澜 4K 连接器使用授权数据库与北向 API 鉴权，不支持传入 HMAC `secret`。 | 移除 `secret` 字段，改由 4K 接入配置维护授权库与 API 凭据。 | `actions.go:257` |
| `read_action_evidence_failed` | `500` | 读取处置动作取证失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:562` |
| `risk_not_found` | `404` | 风险不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `actions.go:557` |
| `save_action_failed` | `500` | 保存处置动作失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:696` |
| `save_connector_failed` | `500 / 503` | 保存北向连接器失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:319, connector_mutation_postgres.go:23, connector_mutation_postgres.go:27` |
| `save_emergency_stop_failed` | `500 / 503` | 保存紧急停止停止失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:388, actions.go:400` |
| `save_revoke_failed` | `500` | 保存撤销失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `actions.go:1001, actions.go:1025` |
| `shadow_gate_required` | `409` | 真实处置模式尚未通过准入验收（需满足至少 7 天影子复核、准确率 ≥95% 且保护对象零误处置）。 | 保持 `mode=shadow`（仅记录、未执行）继续积累验证，严禁强行绕过门禁。 | `actions.go:297` |
| `unsupported_action_type` | `400` | 不支持的处置动作类型。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `actions.go:528` |

#### 防代理策略、白黑名单与例外（57）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `account_required` | `400` | 需要账号 ID（缺少必需的账号）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `policies.go:334, tasks.go:121` |
| `approval_changed` | `409` | 待确认的会话、策略或证据快照已发生变化。 | 重新调用 `approval-preview` 获取最新确认上下文后再提交审批。 | `policies.go:566` |
| `approval_preview_unavailable` | `409` | 会话身份不完整或没有待确认阶段（人工审批预览服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policy_approval_preview.go:83` |
| `bad_approval` | `400` | 确认请求格式错误（人工审批参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `policies.go:452, policies.go:457` |
| `bad_blacklist` | `400` | 请提交有效的黑名单配置（黑名单参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `whitelist.go:327` |
| `bad_exception` | `400` | 例外参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `exceptions.go:67, exceptions.go:80` |
| `bad_policy_import` | `400` | 请求体只能包含一个 JSON 对象（策略导入参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `product_policy_integration.go:405, product_policy_integration.go:409` |
| `bad_product_policy_snapshot` | `400` | 产品策略快照参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `product_policy_integration.go:216, product_policy_integration.go:221, product_policy_integration.go:225` |
| `bad_whitelist` | `400` | 请提交有效的白名单配置（白名单参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `whitelist.go:326` |
| `blacklist_conflict` | `409` | 黑名单版本冲突或重复条目（黑名单版本或状态冲突）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `whitelist.go:327` |
| `blacklist_not_found` | `404` | 黑名单记录或接口不存在（黑名单不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `whitelist.go:327` |
| `blacklist_unavailable` | `503` | 黑名单读取或保存失败（黑名单服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `whitelist.go:327` |
| `builtin_policy_read_only` | `403` | 内置默认观察策略只读保护，不允许删除或修改核心保护语义。 | 如需自定义规则请新建自定义策略或调整允许配置的参数项。 | `policies.go:86, policies.go:205` |
| `disable_exception_failed` | `500` | 禁用例外失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `exceptions.go:99` |
| `exception_endpoint_not_found` | `404` | 例外端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `exceptions.go:106` |
| `exception_not_found` | `404` | 例外不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `exceptions.go:95` |
| `execution_not_found` | `404` | 执行轮次不存在（执行不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `policies.go:486, policy_approval_preview.go:71, policy_execution_mutation_postgres.go:24` |
| `identity_unavailable` | `503` | 身份数据源不支持配额查询（身份服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `policies.go:139, policies.go:339, policies.go:344` |
| `invalid_execution_operation` | `405` | 操作不支持（执行操作格式或取值无效）。 | 核对接口文档与请求参数后重试。 | `policies.go:442, policy_execution_mutation_postgres.go:13` |
| `invalid_policy` | `400` | 策略 ID 与路径不一致（策略格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `policies.go:201, policies.go:215, policies.go:223` |
| `invalid_simulation` | `400` | 策略模拟格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `policies.go:325` |
| `invalid_srun4k_policy` | `400` | 深澜 4K策略格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `policies.go:219` |
| `list_exceptions_failed` | `500` | 列表例外失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `exceptions.go:47` |
| `no_pending_approval` | `409` | 没有待确认阶段（无待处理人工审批）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:599` |
| `observe_only` | `403` | 共享记录不支持执行或撤销（观察仅限）。 | 核对当前账号 RBAC 权限、CSRF Token 或全局只读/白名单策略限制。 | `policies.go:433` |
| `policies_unavailable` | `503` | 策略存储不可用（策略服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `policies.go:90` |
| `policy_changed` | `409` | 策略修订版本已发生变化（乐观锁冲突）。 | 重新拉取最新策略详情与 `revision` 后再提交更新。 | `policy_execution_mutation_postgres.go:98, policy_execution_mutation_postgres.go:108` |
| `policy_conflict` | `409` | 策略已存在或待更新策略不存在（策略版本或状态冲突）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:231, policies.go:252` |
| `policy_import_conflict` | `409` | 策略导入版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `product_policy_integration.go:475` |
| `policy_import_invalid` | `409` | 策略导入格式或取值无效。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `product_policy_integration.go:473` |
| `policy_import_not_found` | `404` | 策略导入批次不存在（策略导入不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `product_policy_integration.go:452, product_policy_integration.go:467` |
| `policy_import_preview_failed` | `503` | 策略导入预览失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:425, product_policy_integration.go:430, product_policy_integration.go:438` |
| `policy_import_publish_failed` | `503` | 策略导入发布失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:477` |
| `policy_import_read_failed` | `503` | 策略导入读取失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:456` |
| `policy_import_storage_unavailable` | `503` | 策略导入存储不可用（策略导入存储服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:376` |
| `policy_not_found` | `404` | 策略不存在（策略不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `policies.go:360` |
| `policy_review_invalid` | `409` | 策略已变化或不再适用，请重新试算（策略人工复核格式或取值无效）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:506` |
| `policy_storage_failed` | `503` | 策略存储失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `policies.go:116, policies.go:176, policies.go:235` |
| `prior_action_uncertain` | `409` | 已有动作结果尚未核清，不能通过重新确认重发（历史前置处置动作状态不确定）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:580` |
| `product_catalog_failed` | `503` | 产品目录失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:346, product_policy_integration.go:357` |
| `product_policy_snapshot_commit_failed` | `503` | 产品策略快照提交失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:234` |
| `product_policy_snapshot_conflict` | `409` | 产品策略快照版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `product_policy_integration.go:230` |
| `product_policy_snapshot_not_found` | `404` | 产品策略快照不存在（产品策略快照不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `product_policy_integration.go:421` |
| `product_policy_status_failed` | `503` | 产品策略状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `product_policy_integration.go:338` |
| `product_policy_storage_unavailable` | `409 / 503` | 产品策略目录存储不可用（产品策略存储服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `product_policy_integration.go:204, product_policy_integration.go:330` |
| `proxy_evidence_unavailable` | `503` | 代理取证服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `policies.go:132, policies.go:393, server.go:2307` |
| `proxy_policy_changed` | `409` | 策略已变更或账号已豁免，请重新试算（代理策略已变更）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:544` |
| `proxy_review_invalid` | `409` | 证据已过期、身份变化或需重新复核（代理人工复核格式或取值无效）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:550` |
| `quota_review_invalid` | `409` | 当前配额违规无法确认（配额人工复核格式或取值无效）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:513, policies.go:519` |
| `save_exception_failed` | `500` | 保存例外失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `exceptions.go:84` |
| `session_approval_unavailable` | `409` | 账号会话身份不完整，请刷新后重新确认（会话人工审批服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:575` |
| `shared_action_unavailable` | `409` | 共享证据当前仅支持人工确认下线（共享上网处置动作服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:559` |
| `shared_review_invalid` | `409` | 共享证据已变化、过期或账号身份无法确认，请重新试算（共享上网人工复核格式或取值无效）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `policies.go:526` |
| `whitelist_conflict` | `409` | 白名单版本冲突或重复条目（白名单版本或状态冲突）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `whitelist.go:326` |
| `whitelist_not_found` | `404` | 白名单记录或接口不存在（白名单不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `whitelist.go:326` |
| `whitelist_suppressed` | `409` | 目标账号、IP 或终端命中生效中的白名单，策略执行已被自动抑制。 | 如需解除抑制，请核查对应白名单条目有效期或作用域。 | `policy_approval_preview.go:78` |
| `whitelist_unavailable` | `503` | 白名单读取失败（白名单服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `policy_approval_preview.go:75, whitelist.go:326` |

#### 风险快照、流量观察与分页（23）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_observation_query` | `400` | 观察记录查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:96, inventory_trace.go:109, inventory_trace.go:115` |
| `bad_pagination_query` | `400` | 分页参数查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:34` |
| `bad_relay_query` | `400` | 中转站查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:68` |
| `bad_risk_cursor` | `400` | 风险分页游标参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `stream_risk_current_api.go:41` |
| `bad_risk_evidence` | `400` | 风险取证参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `stream_risk_evidence_api.go:27` |
| `bad_risk_level` | `400` | 风险级别参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:202, stream_risk_current_api.go:36` |
| `bad_risk_subject` | `400` | 风险主体参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `stream_risk_subject_api.go:26` |
| `bad_stream_query` | `400` | 流式查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:127, server.go:3225, server.go:3236` |
| `bad_subject_type` | `400` | 主体类型参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:198, stream_risk_current_api.go:31` |
| `bad_traffic_cursor` | `400` | 查询范围或来源已改变，请刷新后重试（流量分页游标参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ip_traffic_observations_api.go:39` |
| `bad_traffic_query` | `400` | 请选择本站采集器、有效来源和不超过 15 分钟的时间范围（流量查询参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:164, ip_traffic_observations_api.go:27` |
| `inventory_projection_unavailable` | `503` | 终端库存读模型投影服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `auxiliary_pagination.go:104, inventory_trace.go:81, inventory_trace.go:120` |
| `page_out_of_range` | `400` | 分页参数超出范围。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `auxiliary_pagination.go:30, discovery.go:221, discovery.go:557` |
| `pagination_query_failed` | `503` | 统计或页码定位暂不可用，请刷新后重试（分页参数查询失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `auxiliary_pagination.go:38` |
| `read_stream_risk_evidence_failed` | `500` | 读取流式风险取证失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `stream_risk_evidence_api.go:32` |
| `read_stream_risk_subject_failed` | `500` | 读取流式风险主体失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `stream_risk_subject_api.go:31` |
| `read_stream_risks_failed` | `500` | 读取流式风险失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `stream_risk_current_api.go:45` |
| `risk_cutover_status_failed` | `500` | 风险切换状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `stream_risk_cutover_api.go:22` |
| `stream_index_unavailable` | `503` | 流式索引服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `auxiliary_pagination.go:136, server.go:3217, server.go:3248` |
| `stream_risk_evidence_not_current` | `404` | 流式风险取证未处于当前态状态。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `stream_risk_evidence_api.go:36` |
| `stream_risk_unavailable` | `501 / 503` | 流式风险服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `auxiliary_pagination.go:210, stream_risk_current_api.go:18, stream_risk_evidence_api.go:17` |
| `traffic_observations_failed` | `503` | 流量观察读取失败或超出查询预算，请缩小时间范围后重试（流量观察记录失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ip_traffic_observations_api.go:43` |
| `traffic_observations_unavailable` | `503` | 流量观察查询暂不可用（流量观察记录服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `auxiliary_pagination.go:172, ip_traffic_observations_api.go:32` |

#### 共享上网排查与违规观察（42）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_conclusion` | `400` | 需要有效依据版本、复核结论及理由（复核结论参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_reviews.go:360` |
| `bad_confidence` | `400` | confidence_min 必须为整数（置信度参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_behavior.go:81, shared_behavior.go:89` |
| `bad_confirmation` | `400` | 下线确认格式错误（二次确认参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_disconnect.go:248` |
| `bad_pagination` | `400` | limit 必须为整数（分页参数参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_behavior.go:62, shared_behavior.go:70, shared_behavior.go:182` |
| `bad_reason` | `400` | 需填写复核原因（原因参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `violation_release.go:24` |
| `bad_result` | `400` | 不支持的结果（结果参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_policy_decisions.go:83` |
| `bad_router_only` | `400` | router_only 必须为布尔值（路由器仅限参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_behavior.go:97` |
| `bad_scoring_config` | `400` | 评分配置请求体格式无效（scoring配置参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_scoring_config.go:103, shared_scoring_config.go:107, shared_scoring_config.go:135` |
| `bad_time` | `400` | 时间需使用 RFC3339 格式（时间参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_policy_decisions.go:115, shared_policy_decisions.go:124` |
| `bad_trigger` | `400` | 不支持的策略类型（触发条件参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_policy_decisions.go:68` |
| `confirmation_changed` | `409` | 依据或会话已变化，请重新预览（二次确认已变更）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `shared_disconnect.go:275, shared_disconnect.go:306, shared_disconnect.go:312` |
| `confirmation_storage_failed` | `503` | 确认与任务保存失败（二次确认存储失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_disconnect.go:359` |
| `disconnect_preview_unavailable` | `503` | 预览失败；此结果不代表用户离线（强制下线预览服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_disconnect.go:262` |
| `evidence_changed` | `409` | 依据已变化，请重新复核（取证已变更）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `shared_reviews.go:380` |
| `evidence_unavailable` | `503` | 证据历史读取失败（取证服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_reviews.go:309, shared_reviews.go:320, shared_reviews.go:330` |
| `executions_unavailable` | `503` | 执行记录读取失败（执行服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_reviews.go:421, shared_reviews.go:432, shared_reviews.go:443` |
| `explicit_confirmation_required` | `400` | 执行动作前必须完成显式二次确认。 | 先调用预览接口获取确认摘要与令牌，经人工确认后再提交。 | `shared_disconnect.go:253` |
| `idempotency_required` | `400` | 缺少 `Idempotency-Key` 请求头（本地释放观察预览接口）。 | 补充唯一 `Idempotency-Key` 请求头后重试。 | `violation_release.go:29` |
| `invalid_mcp_request` | `400` | MCP 请求无效（MCP 工具请求格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `violation_mcp.go:232` |
| `observation_save_failed` | `503` | 观察记录保存失败（观察记录保存失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `violation_release.go:49` |
| `policy_decisions_failed` | `503` | 策略统计读取失败（策略判定失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_policy_decisions.go:145, shared_policy_decisions.go:167, shared_policy_decisions.go:176` |
| `policy_decisions_unavailable` | `503` | 共享记录存储不可用（策略判定服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_policy_decisions.go:34, shared_policy_decisions.go:38` |
| `review_endpoint_not_found` | `404` | 复核接口不存在（人工复核端点不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `shared_reviews.go:336` |
| `review_not_found` | `404` | 复核记录不存在（人工复核不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `shared_disconnect.go:260, shared_pagination.go:63, shared_reviews.go:264` |
| `review_position_failed` | `503` | 复核页码定位失败（人工复核定位游标失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_pagination.go:95, shared_pagination.go:113, shared_pagination.go:122` |
| `review_statistics_failed` | `503` | 复核统计读取失败（人工复核统计失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_pagination.go:83` |
| `review_storage_unavailable` | `503` | 复核队列需要 PostgreSQL 存储（人工复核存储服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_reviews.go:186` |
| `review_unavailable` | `503` | 复核记录读取失败（人工复核服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_pagination.go:59, shared_reviews.go:266, shared_reviews.go:275` |
| `reviews_unavailable` | `503` | 复核列表读取失败（人工复核服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_reviews.go:234, shared_reviews.go:243, shared_reviews.go:254` |
| `shared_behavior_not_found` | `404` | 共享行为观察不存在（共享上网异常行为不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `shared_behavior.go:32, shared_behavior.go:45` |
| `shared_behavior_query_invalid` | `400` | 共享上网异常行为查询格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `shared_behavior.go:111` |
| `shared_behavior_timeout` | `http.StatusGatewayTimeout` | 共享行为观察查询超时，请缩小范围或稍后重试（共享上网异常行为超时）。 | 核对接口文档与请求参数后重试。 | `shared_behavior.go:107` |
| `shared_behavior_unavailable` | `503` | 共享行为观察存储不可用（共享上网异常行为服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_behavior.go:18, shared_behavior.go:28, shared_behavior.go:114` |
| `shared_device_profile_not_found` | `404` | 设备档案不存在（共享上网终端设备画像不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `shared_behavior.go:143` |
| `shared_device_profiles_unavailable` | `503` | 设备档案存储不可用（共享上网终端设备画像服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_behavior.go:132, shared_behavior.go:139, shared_behavior.go:151` |
| `shared_scoring_config_unavailable` | `503` | 共享上网scoring配置服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_scoring_config.go:82, shared_scoring_config.go:91, shared_scoring_config.go:123` |
| `shared_status_unavailable` | `503` | 共享任务状态读取失败（共享上网状态服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_observation_status.go:26, shared_observation_status.go:34, shared_observation_status.go:70` |
| `storage_unavailable` | `503` | 保存确认失败（存储服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `shared_disconnect.go:288, shared_disconnect.go:318` |
| `subject_cooldown_active` | `409` | 目标账号处于 5 分钟处置冷却期内，禁止重复下发断开动作。 | 等待冷却期结束后再刷新复核状态。 | `shared_disconnect.go:322` |
| `task_cancelled` | `409` | 确认任务已停止（异步任务已取消）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `shared_disconnect.go:279` |
| `violation_query_failed` | `503` | 统计查询失败（违规观察查询失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `violation_api.go:208, violation_release.go:41` |
| `violation_store_unavailable` | `503` | 观察数据暂不可用（违规观察store服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `violation_api.go:152, violation_release.go:12` |

#### 认证、鉴权与核心查询（81）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `account_identity_not_found` | `404` | 账号身份不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `server.go:1837` |
| `activity_report_failed` | `503` | 活动态势报告失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1080` |
| `apply_risk_exceptions_failed` | `500` | 应用执行风险例外失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2195, server.go:2286` |
| `authentication_required` | `401` | 未登录或会话已失效，需要重新登录认证。 | 引导用户跳转登录页，或检查 Cookie `proxy_sentinel_session` 是否有效。 | `server.go:863, server.go:1314` |
| `bad_account_id` | `400` | 账号标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1807` |
| `bad_activity_as_of` | `400` | 活动态势作为参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2761` |
| `bad_activity_report` | `400` | 活动态势报告参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1058, server.go:1068, server.go:1073` |
| `bad_activity_window` | `400` | 活动态势时间窗口参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2756` |
| `bad_device_id` | `400` | 终端设备标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2686` |
| `bad_device_query` | `400` | 终端设备查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2344, server.go:2368, server.go:2373` |
| `bad_diagnostic_id` | `400` | 诊断标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3094` |
| `bad_dpi_flow_query` | `400` | 深度包检测流量查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2847, server.go:2857, server.go:2895` |
| `bad_dpi_query` | `400` | 深度包检测查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2783, server.go:2799, server.go:2815` |
| `bad_endpoint_registration_request` | `400` | 端点实名登记请求参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1954, server.go:1958` |
| `bad_event_count_query` | `400` | 事件计数查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3205` |
| `bad_event_id` | `400` | 事件标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3273` |
| `bad_event_query` | `400` | 事件查询参数无效（事件查询参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3707, server.go:3522` |
| `bad_fingerprint_bundle` | `400` | 设备指纹特征包参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1588, server.go:1710, tasks.go:173` |
| `bad_flow_id` | `400` | 流量标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2866` |
| `bad_identity_query` | `400` | 身份查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1812, server.go:1874` |
| `bad_ip` | `400` | IP 格式错误（IP 地址参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2207, server.go:2218, server.go:2225` |
| `bad_label_request` | `400` | 标注标签请求参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1772, server.go:1776` |
| `bad_login_request` | `400` | 登录请求体 JSON 解析失败或缺少用户名/密码字段。 | 确认 Content-Type 为 `application/json` 且包含 `username`、`password`。 | `server.go:1281` |
| `bad_overview_as_of` | `400` | 总览作为参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2079` |
| `bad_overview_window` | `400` | 总览时间窗口参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2071` |
| `bad_port` | `400` | 端口参数无效（端口参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3705, server.go:3520` |
| `bad_proxy_review_window` | `400` | 代理人工复核时间窗口参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1092, server.go:1096, server.go:1143` |
| `bad_risk_query` | `400` | 风险查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2189` |
| `bad_risk_window` | `400` | 风险时间窗口参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:2165` |
| `bad_stream_ref` | `400` | 流式引用参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:3253` |
| `case_summary_unavailable` | `503` | 案件汇总服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2114` |
| `cors_forbidden` | `403` | 请求的 `Origin` 不在控制面允许的跨域白名单中。 | 使用同源入口访问或将合规管理端域名加入跨域允许列表。 | `server.go:746` |
| `create_label_failed` | `500` | 创建标注标签失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1792` |
| `csrf_failed` | `403` | 写请求缺少 `X-CSRF-Token` 请求头或与当前会话不匹配。 | 从 `/api/v1/auth/login` 或 `/api/v1/session` 获取 `csrf_token` 并在写请求头携带。 | `server.go:912, server.go:916, server.go:1318` |
| `device_not_found` | `404` | 终端设备不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `server.go:2705` |
| `encode_device_inventory_failed` | `500` | 编码终端设备终端库存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2610` |
| `endpoint_identity_not_found` | `404` | 端点身份不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `server.go:1895` |
| `event_count_failed` | `503` | 事件计数失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3205` |
| `event_count_unavailable` | `501` | 事件计数服务或存储暂不可用。 | 核对接口文档与请求参数后重试。 | `server.go:3197` |
| `invalid_fingerprint_bundle` | `422` | 设备指纹特征包格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `server.go:1595, server.go:1715` |
| `inventory_position_unavailable` | `503` | 终端页码定位尚不可用（终端库存定位游标服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2585` |
| `local_auth_disabled` | `409` | 当前未启用本地账号密码认证（可能处于开发环境无认证或仅 OIDC 模式）。 | 改用 OIDC 单点登录或检查控制面认证启动参数。 | `server.go:1276` |
| `login_failed` | `401` | 用户名/密码校验失败，或因连续失败触发登录速率限制。 | 提示用户核对凭据；若返回 `too many login attempts` 需等待限流窗口结束。 | `server.go:1296` |
| `offline_update_required` | `409` | 当前节点启用了离线特征库模式（`--device-fingerprint-auto-update=false`），禁止在线联网更新。 | 请使用本地校验通过的离线特征包通过 `/api/v1/device-fingerprint-library/import` 导入。 | `server.go:1562, tasks.go:117` |
| `oidc_disabled` | `404` | 未启用 OIDC 单点登录认证。 | 改用本地登录或确认服务端 OIDC 参数已正确配置。 | `server.go:840, server.go:848` |
| `oidc_login_failed` | `401` | OIDC 单点登录回调校验失败（state、nonce、签名或用户信息无效）。 | 重新发起 `/api/v1/auth/oidc/start` 登录流程并检查 IdP 时钟与回调地址。 | `server.go:853` |
| `persist_fingerprint_version_failed` | `500` | 持久化设备指纹版本失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1574, server.go:1599` |
| `rate_limited` | `429` | 请求频率超出限制，请稍后重试（ratelimited）。 | 缩小查询时间窗或遵循 `Retry-After` 退避重试。 | `server.go:897` |
| `read_account_identity_failed` | `500` | 读取账号身份失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1833` |
| `read_activity_failed` | `500` | 读取活动态势失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2335, server.go:2774` |
| `read_device_conflicts_failed` | `500` | 读取终端设备冲突失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2743` |
| `read_device_failed` | `500` | 读取终端设备失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2701` |
| `read_device_inventory_failed` | `500` | 读取终端设备终端库存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2565` |
| `read_device_recognition_summary_failed` | `500` | 读取终端设备识别汇总失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:974` |
| `read_device_signals_failed` | `500` | 读取终端设备信号失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2724` |
| `read_devices_failed` | `500` | 读取终端设备失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2387` |
| `read_dpi_fingerprint_conflicts_failed` | `500` | 读取深度包检测设备指纹冲突失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2838` |
| `read_dpi_flow_failed` | `500` | 读取深度包检测流量失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2873` |
| `read_dpi_flows_failed` | `503` | 读取深度包检测流量失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2857, server.go:2905` |
| `read_dpi_overview_failed` | `500` | 读取深度包检测总览失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2790` |
| `read_dpi_protocol_flows_failed` | `500` | 读取深度包检测协议流量失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2822` |
| `read_dpi_trends_failed` | `500` | 读取深度包检测趋势失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2806` |
| `read_endpoint_ecosystem_evidence_failed` | `500` | 读取端点生态协议取证失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1906` |
| `read_endpoint_identity_failed` | `500` | 读取端点身份失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1891` |
| `read_event_failed` | `500` | 读取事件失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3280` |
| `read_events_failed` | `500` | 读取事件失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2919` |
| `read_evidence_failed` | `500` | 读取取证失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2302` |
| `read_ingest_diagnostics_failed` | `500` | 读取采集入库诊断失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3075, server.go:3083, server.go:3102` |
| `read_ingest_errors_failed` | `500` | 读取采集入库错误失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3151, server.go:3159` |
| `read_ingest_event_types_failed` | `500` | 读取采集入库事件types失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3129` |
| `read_ingest_status_failed` | `500` | 读取采集入库状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3053` |
| `read_ip_devices_failed` | `500` | 读取IP 地址终端设备失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2351` |
| `read_overview_activity_failed` | `500` | 读取总览活动态势失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2090` |
| `read_overview_failed` | `500` | 读取总览失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2085` |
| `read_proxy_review_failed` | `500` | 读取代理人工复核失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1150` |
| `read_proxy_reviews_failed` | `500` | 读取代理人工复核失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1121` |
| `read_risks_failed` | `500 / 503` | 读取风险失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2189, server.go:2267` |
| `read_shadow_runs_failed` | `500` | 读取影子模式运行批次失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:2943, server.go:2955` |
| `stream_body_error` | `500` | 流式正文错误。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3260` |
| `stream_index_error` | `503` | 流式索引错误。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:3238` |
| `update_endpoint_registration_failed` | `500` | 更新端点实名登记失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `server.go:1981` |

#### 身份接入与事件入箱（66）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_bridge_catalog` | `400` | 认证桥接目录参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `bridge_catalog.go:34` |
| `bad_identity_batch` | `400 / 422` | 身份批次参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_event_batches.go:45, identity_event_batches.go:49, identity_event_batches.go:53` |
| `bad_identity_batch_id` | `400` | 身份批次标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_event_batches.go:152, identity_ingest.go:394` |
| `bad_identity_bridge_config` | `400` | 请输入有效的4K地址（身份认证桥接配置参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_bridge.go:337` |
| `bad_identity_bridge_filter` | `400` | 同步记录筛选条件无效（身份认证桥接筛选条件参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_bridge.go:456, identity_bridge_runs_seek.go:50` |
| `bad_identity_bridge_heartbeat` | `400` | 身份认证桥接心跳参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_bridge.go:240` |
| `bad_identity_bridge_run` | `400` | 身份认证桥接运行批次参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_bridge.go:288` |
| `bad_identity_chunk` | `400` | 身份分片参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_reconciliation.go:271, identity_reconciliation.go:276` |
| `bad_identity_record` | `400` | 身份记录参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_ingest.go:156` |
| `bad_identity_snapshot` | `400` | 身份快照参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_reconciliation.go:216, identity_reconciliation.go:378, identity_reconciliation.go:463` |
| `bad_identity_upload` | `400` | 身份上传参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `identity_reconciliation.go:186, identity_reconciliation.go:193, identity_reconciliation.go:197` |
| `bridge_catalog_commit_failed` | `503` | 4K产品目录保存失败（认证桥接目录提交失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `bridge_catalog.go:45` |
| `bridge_catalog_conflict` | `409` | 认证桥接目录版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `bridge_catalog.go:41` |
| `identity_batch_lookup_failed` | `500` | 身份批次检索失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:125` |
| `identity_batch_not_found` | `404` | 身份批次不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `identity_event_batches.go:166, identity_ingest.go:407` |
| `identity_batch_not_replayable` | `409` | 身份批次未处于可重放状态。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_ingest.go:421` |
| `identity_batch_read_failed` | `500` | 身份批次读取失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:411` |
| `identity_batch_replay_failed` | `500` | 身份批次重放失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:442` |
| `identity_batch_scan_failed` | `500` | 身份批次扫描失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:199` |
| `identity_batch_status_failed` | `500` | 身份批次状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:168, identity_ingest.go:186, identity_ingest.go:215` |
| `identity_batch_status_unavailable` | `503` | 身份批次状态服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_event_batches.go:170` |
| `identity_batches_failed` | `500 / 503` | 身份批次失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_batch_seek.go:76, identity_batch_seek.go:87, identity_batch_seek.go:102` |
| `identity_bridge_config_failed` | `503` | 4K地址保存失败（身份认证桥接配置失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:345` |
| `identity_bridge_config_unavailable` | `503` | 认证同步配置读取失败（身份认证桥接配置服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:226, identity_bridge.go:363` |
| `identity_bridge_heartbeat_failed` | `503` | 身份认证桥接心跳失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:248, identity_bridge.go:253, identity_bridge.go:258` |
| `identity_bridge_invalid_response` | `502` | 认证同步服务返回数据格式无效（身份认证桥接格式或取值无效响应）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:544` |
| `identity_bridge_not_found` | `404` | 身份认证桥接不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `identity_bridge.go:315` |
| `identity_bridge_quarantine_clear_failed` | `503` | 清空隔离队列失败（身份认证桥接隔离清除失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:537` |
| `identity_bridge_run_failed` | `503` | 身份认证桥接运行批次失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:293` |
| `identity_bridge_runs_unavailable` | `503` | 同步记录读取失败（身份认证桥接运行批次服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:464, identity_bridge.go:469, identity_bridge.go:481` |
| `identity_bridge_runtime_update_failed` | `500` | 已清空远端隔离队列，但同步本地运行态失败（身份认证桥接运行态更新失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:549` |
| `identity_bridge_status_unavailable` | `503` | 认证同步状态读取失败（身份认证桥接状态服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:375` |
| `identity_bridge_storage_unavailable` | `503` | 身份认证桥接存储服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:160, identity_bridge.go:303` |
| `identity_bridge_unavailable` | `503` | 认证同步桥接地址无效（身份认证桥接服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:508, identity_bridge.go:513, identity_bridge.go:521` |
| `identity_chunk_conflict` | `409` | 身份分片版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:293` |
| `identity_chunk_save_failed` | `503` | 身份分片保存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_reconciliation.go:289` |
| `identity_inbox_owned` | `409` | 身份入箱队列归属。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_ingest.go:415` |
| `identity_inbox_paused` | `503` | 当前身份范围入箱通道已暂停。 | 检查身份接入范围启用状态或控制面维护状态。 | `identity_event_batches.go:28` |
| `identity_inbox_unavailable` | `503` | 认证身份入箱存储暂不可用。 | 保留原批次与 `Idempotency-Key` 并在退避后重试（切勿丢弃批次）。 | `identity_event_batches.go:38, identity_event_batches.go:156` |
| `identity_ingest_unavailable` | `409` | 身份采集入库服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_ingest.go:204, identity_ingest.go:433` |
| `identity_materializer_status_failed` | `503` | 身份物化器状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:286` |
| `identity_publication_unavailable` | `503` | 身份发布清单服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_publication.go:18` |
| `identity_reconciliation_unavailable` | `409` | 身份对账同步服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:302, identity_reconciliation.go:454` |
| `identity_replay_unavailable` | `409` | 身份重放服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_ingest.go:383` |
| `identity_snapshot_cancelled` | `408` | 身份快照处理已取消，请重试（身份快照已取消）。 | 缩小查询时间窗或遵循 `Retry-After` 退避重试。 | `identity_local_work.go:72` |
| `identity_snapshot_commit_failed` | `503` | 身份快照提交失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_reconciliation.go:389, identity_reconciliation.go:493` |
| `identity_snapshot_conflict` | `409` | 身份快照版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:386, identity_reconciliation.go:489` |
| `identity_snapshot_timeout` | `408` | 身份快照处理超时，请重试（身份快照超时）。 | 缩小查询时间窗或遵循 `Retry-After` 退避重试。 | `identity_local_work.go:76` |
| `identity_source_cancelled` | `408` | 身份来源归属校验请求被取消。 | 保留当前批次并在网络稳定后重试。 | `identity_authority.go:135` |
| `identity_source_not_registered` | `403` | 请求携带的身份来源未在控制面登记或已被停用。 | 在后台或配置文件核对 `identity-sources.json` 来源登记信息。 | `identity_authority.go:141` |
| `identity_source_timeout` | `408` | 身份来源归属校验超时。 | 检查 PostgreSQL 延迟并按原批次重试。 | `identity_authority.go:137` |
| `identity_source_unavailable` | `503` | 身份来源权威配置存储暂不可用。 | 检查 PostgreSQL 连通性并退避重试。 | `identity_authority.go:139` |
| `identity_sources_unavailable` | `503` | 身份来源状态不可用（身份来源服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:258, identity_ingest.go:265` |
| `identity_status_failed` | `500` | 身份状态失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_ingest.go:276` |
| `identity_summary_unavailable` | `503` | 身份统计摘要读取失败（身份汇总服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_bridge.go:390` |
| `identity_upload_commit_failed` | `503` | 身份上传提交失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_reconciliation.go:309, identity_reconciliation.go:337, identity_reconciliation.go:393` |
| `identity_upload_conflict` | `409` | 身份上传版本或状态冲突。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:226, identity_reconciliation.go:232` |
| `identity_upload_create_failed` | `503` | 身份上传创建失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_reconciliation.go:210` |
| `identity_upload_failed` | `503` | 身份上传失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `identity_reconciliation.go:221, identity_reconciliation.go:328` |
| `identity_upload_incomplete` | `409` | 身份上传不完整。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:348, identity_reconciliation.go:365` |
| `identity_upload_invalid` | `409` | 身份上传格式或取值无效。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:354` |
| `identity_upload_not_found` | `404` | 身份上传不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `identity_reconciliation.go:253, identity_reconciliation.go:318` |
| `identity_upload_not_writable` | `409` | 身份上传未处于可写状态。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:284` |
| `identity_upload_unavailable` | `409` | 身份上传服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `identity_reconciliation.go:179, identity_reconciliation.go:248` |
| `integration_auth_failed` | `401` | 外部集成认证失败。 | 检查会话 Cookie 或外部集成 Bearer/HMAC 鉴权凭据是否有效。 | `identity_bridge.go:156, identity_event_batches.go:24, identity_event_batches.go:148` |
| `mixed_identity_scope` | `422` | 同一身份批次中混入了多个不同的校区（campus_id）或接入域（access_domain）。 | 按单一完整授权作用域拆分批次后分别投递。 | `identity_event_batches.go:108` |

#### 深澜 4K 集成与原生对接（52）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `4k_authorization_unavailable` | `502` | 深澜 4K授权服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `authorization_database.go:175` |
| `bad_4k_database` | `400` | 数据库配置不能超过 16 KiB（深澜 4K数据库参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `authorization_database.go:116, authorization_database.go:123, authorization_database.go:158` |
| `bad_four_k_sync` | `400` | 请求体只能包含一个JSON对象（深澜 4K同步参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `four_k_sync.go:323, four_k_sync.go:327` |
| `bad_identity_source` | `400` | 请填写身份来源、校区、接入域、受控网段和有效清单地址（身份来源参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `managed_identity.go:121` |
| `bad_srun4k_configuration` | `400` | 请填写有效的上下线事件Redis地址（深澜 4K配置参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `srun4k_integration.go:334, srun4k_integration.go:401` |
| `configuration_changed` | `409` | 配置已变化，请重新打开后保存（配置已变更）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `managed_identity.go:159` |
| `configuration_save_failed` | `503` | 4K 数据库配置保存失败（配置保存失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `authorization_database.go:128, authorization_database.go:134, authorization_database.go:140` |
| `configuration_storage_required` | `503` | 4K 数据库配置需要 PostgreSQL 存储（缺少必需的配置存储）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `authorization_database.go:82, managed_identity.go:65` |
| `configuration_unavailable` | `503` | 连接器配置不可用（配置服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `authorization_database.go:90, authorization_database.go:101, managed_identity.go:75` |
| `database_password_required` | `400` | 首次配置需要数据库密码（缺少必需的数据库密码）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `authorization_database.go:152` |
| `disconnect_not_reversible` | `409` | 强制下线属于一次性断开当前会话动作，无法撤销。 | 无需撤销操作，终端重新认证即可重新上线。 | `native_cancel.go:30` |
| `four_k_capability_save_failed` | `503` | 深澜 4Kcapability保存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:382` |
| `four_k_connector_unavailable` | `503` | 深澜 4K北向连接器服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:337` |
| `four_k_directory_failed` | `503` | 深澜 4K目录失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:252, four_k_sync.go:356` |
| `four_k_directory_unavailable` | `503` | 4K目录存储不可用（深澜 4K目录服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:222` |
| `four_k_identity_snapshot_stale` | `409` | 4K 在线身份快照已超过允许新鲜度窗口，暂阻断高风险自动动作。 | 检查 4K 在线 Redis 连通性及身份同步任务运行状态。 | `four_k_sync.go:372` |
| `four_k_identity_sync_waiting` | `409` | 4K用户身份采集器尚未提交完整快照（深澜 4K身份同步等待中）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `four_k_sync.go:368` |
| `four_k_management_unavailable` | `502` | 深澜 4K管理服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:351` |
| `four_k_product_snapshot_stale` | `409` | 4K 产品与控制目录快照已过期。 | 触发 4K 目录同步或排查目录 Redis（16382）连通性。 | `four_k_sync.go:364` |
| `four_k_product_sync_waiting` | `409` | 4K产品采集器尚未提交完整快照（深澜 4K产品同步等待中）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `four_k_sync.go:360` |
| `four_k_source_unavailable` | `503` | 4K目录来源读取失败（深澜 4K来源服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:230, four_k_sync.go:240` |
| `four_k_sync_storage_unavailable` | `503` | 4K同步需要PostgreSQL存储（深澜 4K同步存储服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `four_k_sync.go:314` |
| `identity_source_capacity` | `409` | 身份来源已达到16个有界同步配置的上限（身份来源容量上限）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `managed_identity.go:154` |
| `identity_status_unavailable` | `503` | 身份配置读取失败（身份状态服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `managed_identity_preview.go:48, shared_access_status.go:18, shared_observation_status.go:123` |
| `invalid_account` | `400` | 请提供明确账号（账号格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `managed_identity_preview.go:16, native_preview.go:31` |
| `inventory_credential_required` | `400` | 首次配置或更换清单地址时需要填写已有接口凭据（缺少必需的终端库存凭据）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `managed_identity.go:180` |
| `native_api_unavailable` | `502 / 503` | 管理接口地址无效（原生API 接口服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `managed_identity_preview.go:33, native_probe.go:26, native_probe.go:85` |
| `native_cancel_journal_failed` | `503` | 动作已停止调度，但取消登记尚未完成，请重试（原生取消日志流水失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_cancel.go:58` |
| `native_cancel_save_failed` | `500` | 停止请求保存失败（原生取消保存失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_cancel.go:50` |
| `native_cancel_unavailable` | `503` | 原生动作持久化不可用（原生取消服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_cancel.go:36` |
| `native_certificate_unavailable` | `503` | 服务器信任证书无效（原生证书服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `managed_identity_preview.go:26` |
| `native_connector_required` | `409` | 请先启用原生4K连接器（缺少必需的原生北向连接器）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `four_k_sync.go:346, managed_identity.go:80, managed_identity.go:132` |
| `native_connector_unavailable` | `404` | 未配置该原生连接器（原生北向连接器服务或存储暂不可用）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `native_preview.go:26` |
| `native_inventory_unavailable` | `502 / 503` | 完整在线清单不可用（原生终端库存服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_preview.go:38, native_probe.go:36` |
| `native_observation_unavailable` | `503` | 账号在线查询失败或返回字段无效；此结果不代表用户离线（原生观察记录服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `managed_identity_preview.go:42` |
| `native_observations_unavailable` | `503` | 原生观察记录服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_observations.go:46, native_observations.go:53` |
| `native_plan_unavailable` | `409` | 当前清单无法确认账号在线目标，请刷新身份数据（原生执行计划服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `native_preview.go:43` |
| `native_probe_unavailable` | `503` | 原生只读检查未配置（原生探活服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `native_probe.go:18` |
| `native_runtime_unavailable` | `409` | 请先配置4K数据库授权（原生运行态服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `native_probe.go:77` |
| `notification_not_retractable` | `409` | 通知消息已进入投递或已发送，无法撤回。 | 仅支持审计留痕，不支持撤回已发送通知。 | `native_cancel.go:28` |
| `srun4k_authorization_refresh_failed` | `503 / srunOperationFailureStatus(err)` | 4K授权状态读取失败（深澜 4K授权刷新失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `srun4k_integration.go:269, srun4k_integration.go:274` |
| `srun4k_endpoint_not_found` | `404` | 深澜4K接入接口不存在（深澜 4K端点不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `srun4k_integration.go:215` |
| `srun4k_host_conflict` | `409` | 4K 接入目标主机地址冲突或与既有来源配置不兼容。 | 检查是否与其他 4K 接入或托管桥接配置冲突。 | `srun4k_integration.go:354` |
| `srun4k_list_failed` | `503` | 深澜 4K列表失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `srun4k_integration.go:221` |
| `srun4k_not_found` | `404` | 深澜4K接入不存在（深澜 4K不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `srun4k_integration.go:238, srun4k_integration.go:251` |
| `srun4k_read_failed` | `503` | 深澜 4K读取失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `srun4k_integration.go:242` |
| `srun4k_save_failed` | `503` | 4K接入保存暂不可用（深澜 4K保存失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `srun4k_integration.go:347, srun4k_integration.go:356, srun4k_integration.go:377` |
| `srun4k_secure_connection_required` | `403` | 提交或配置 4K 敏感凭据时必须通过 HTTPS 或本机回环安全通道访问。 | 通过 HTTPS 入口或 SSH 本地端口转发访问控制面。 | `srun4k_integration.go:338` |
| `srun4k_storage_unavailable` | `503` | 深澜4K接入需要PostgreSQL存储（深澜 4K存储服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `srun4k_integration.go:210` |
| `srun4k_sync_failed` | `动态(4xx/5xx)` | 深澜 4K同步失败。 | 核对接口文档与请求参数后重试。 | `srun4k_integration.go:284` |
| `srun4k_test_failed` | `动态(4xx/5xx)` | 深澜 4K连通测试失败。 | 核对接口文档与请求参数后重试。 | `srun4k_integration.go:261` |
| `timed_disable_not_reversible` | `409` | 4K 定时禁用已提交，将按 `disable_time` 到期自动恢复；当前北向 SDK 无提前恢复接口。 | 向运营人员提示到期自动恢复时间，切勿伪造“已恢复”状态。 | `native_cancel.go:26` |

#### 授权与许可管理（3）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `license_activate_failed` | `400` | License 激活或同步失败（签名为空、验签失败、机器码不匹配或已过期）。 | 核对 DMI UUID 机器码与 RSA 离线授权文本后重新提交。 | `license.go:203` |
| `license_required` | `402` | 系统未获得有效深澜 License 授权（未激活、已过期或触发时钟回拨保护），业务接口被拦截（HTTP 402）。 | 管理员前往 `/settings/license` 或调用 `/api/v1/license/activate` 完成离线/在线激活。 | `license.go:151` |
| `license_unavailable` | `503` | License 授权管理器尚未初始化或存储暂不可用。 | 检查 PostgreSQL 连接及 `/readyz` 状态。 | `license.go:180, license.go:188, license.go:212` |

#### 网络发现与路由器观察（44）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_filter` | `400` | router_status 仅支持 candidate、likely、confirmed（筛选条件参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:562, discovery.go:579, discovery.go:602` |
| `bad_profile` | `400` | 标识、采集节点、站点和网络范围必填（画像参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery_active.go:62, discovery_active.go:69` |
| `bad_receipt_key` | `400` | 事件回执定位信息无效（回执密钥或键参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:482, discovery.go:499, discovery.go:505` |
| `bad_router_observation_id` | `400` | 路由观察标识无效（路由器观察记录标识 ID参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `router_observations.go:24` |
| `bad_router_observation_query` | `400` | 路由观察游标无效（路由器观察记录查询参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `router_observations.go:41, router_observations.go:47` |
| `bad_scan` | `400` | 探测配置无效（扫描参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:645, discovery.go:649, discovery.go:654` |
| `bad_schedule` | `400` | 请求无效（调度计划参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery_active.go:136` |
| `bad_snapshot` | `400` | 快照参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:192, shared_pagination.go:35, shared_policy_decisions.go:91` |
| `bad_source` | `400` | 接入源配置无效（来源参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:415, discovery.go:419` |
| `chassis_candidates` | `500` | 读取同机箱候选失败（机框候选）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:146` |
| `coverage_read` | `500` | 读取协议采集状态失败（识别覆盖率读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery_coverage.go:45, discovery_coverage.go:51, discovery_coverage.go:75` |
| `discovery_metadata_read` | `500` | 读取发现设备总数失败（设备发现元数据读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:581` |
| `discovery_position_failed` | `500` | 读取发现页码位置失败（设备发现定位游标失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:565` |
| `discovery_read` | `500` | 读取发现证据失败（设备发现读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:258, discovery.go:293, discovery.go:308` |
| `discovery_scope_map` | `500` | 握手观测范围配置无效（设备发现作用域映射）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:282` |
| `discovery_storage` | `503` | 网络设备发现需要 PostgreSQL（设备发现存储）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:102` |
| `encryption_unavailable` | `503` | 凭据加密不可用（加密服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:447, managed_identity.go:168` |
| `history_read` | `500` | 读取设备历史失败（历史记录读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:228` |
| `invalid_scope` | `400` | 缺少有效的设备观测范围（作用域格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:277` |
| `legacy_204_route_disabled` | `404` | 204 资产发现接口在当前模式已停用（历史兼容204路由已停用）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `discovery.go:94` |
| `metadata_read_path` | `409` | 当前发现读取路径不支持此统计接口（元数据读取路径）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery.go:573` |
| `node_read` | `500` | 读取采集节点失败（节点读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:235, discovery.go:245, discovery.go:251` |
| `poll_pending` | `409` | 轮询待处理。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery.go:474` |
| `position_read_path` | `409` | 当前发现读取路径不支持页码定位（定位游标读取路径）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery.go:546` |
| `profile_read` | `500` | 读取配置失败（画像读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery_active.go:27, discovery_active.go:38, discovery_active.go:42` |
| `profile_save` | `500` | 保存失败（画像保存）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery_active.go:74, discovery_active.go:79, discovery_active.go:85` |
| `read_router_observation_failed` | `500` | 读取路由器观察记录失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `router_observations.go:29` |
| `read_router_observations_failed` | `500` | 读取路由器观察记录失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `router_observations.go:50` |
| `receipt_not_found` | `404` | 事件回执不存在（回执不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `discovery.go:491` |
| `receipt_read` | `500` | 读取事件回执失败（回执读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:487, discovery.go:507` |
| `router_observation_not_found` | `404` | 路由观察不存在（路由器观察记录不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `router_observations.go:33` |
| `router_observations_unavailable` | `503` | 路由观察存储不可用（路由器观察记录服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `router_observations.go:16` |
| `scan_pending` | `409` | 扫描待处理。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery_active.go:125` |
| `schedule_failed` | `500` | 更新失败（调度计划失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery_active.go:141` |
| `secret_required` | `400` | 需要 SNMP 只读凭据（缺少必需的密钥）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `discovery.go:452` |
| `source_save` | `500` | 保存失败（来源保存）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:424, discovery.go:429, discovery.go:436` |
| `statistics_read` | `500` | 读取发现统计失败（统计读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:162` |
| `storage_required` | `503` | 网络发现需要 PostgreSQL（缺少必需的存储）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery_active.go:14` |
| `summary_read` | `500` | 读取汇总失败（汇总读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:666, discovery.go:671, discovery.go:679` |
| `task_read` | `500` | 读取任务失败（异步任务读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:613, discovery.go:621, discovery.go:627` |
| `task_stop` | `500` | 停止任务失败（异步任务停止）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:635` |
| `trends_read` | `500` | 读取发现趋势失败（趋势读取）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `discovery.go:178` |
| `trial_required` | `409` | 当前版本须先完成试扫（缺少必需的试扫）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery_active.go:146` |
| `version_conflict` | `409` | 配置已变化，请刷新后重试（版本版本或状态冲突）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `discovery.go:440, discovery_active.go:89` |

#### 系统与通用接口（37）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `api_token_not_found` | `404` | API Token 不存在（API 接口token不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `api_tokens.go:954, api_tokens.go:969` |
| `api_tokens_unavailable` | `503` | API Token 服务未就绪（API 接口tokens服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `api_tokens.go:887` |
| `bad_api_token_request` | `400` | 请求体格式无效（API 接口token请求参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `api_tokens.go:925` |
| `bad_batch_request` | `400` | 批量查询请求体格式无效（批次请求参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1199` |
| `bad_evidence_path` | `400` | 取证路径参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `inventory_trace.go:25` |
| `bad_online_account_query` | `400` | online账号查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `online_accounts.go:29, online_accounts.go:34, online_accounts.go:39` |
| `bad_online_ip_query` | `400` | onlineIP 地址查询参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `online_accounts.go:86, online_accounts.go:93, online_accounts.go:98` |
| `batch_limit_exceeded` | `400` | fmt.Sprintf("单次批量查询最多支持 %d 个目标", openMaxBatchItems)（批次分页上限exceeded）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1208` |
| `connector_storage_failed` | `503` | 连接器读取失败（北向连接器存储失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `connector_mutation_postgres.go:87, native_preview.go:17, tasks.go:134` |
| `create_api_token_failed` | `400` | 创建API 接口token失败。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `api_tokens.go:930` |
| `delete_api_token_failed` | `500` | 删除 API Token 失败（删除API 接口token失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `api_tokens.go:965` |
| `empty_batch_request` | `400` | ips 与 account_ids 不能同时为空（空值批次请求）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1204` |
| `endpoint_not_found` | `404` | 端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `inventory_trace.go:92` |
| `evidence_not_retained` | `404` | 原始会话不在保留库中，关联事实仍留存（取证未处于保留期状态）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `inventory_trace.go:50, inventory_trace.go:69` |
| `invalid_account_id` | `400` | 请提供有效的认证账号（账号标识 ID格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1174, open_api.go:1246` |
| `invalid_api_token_id` | `400` | Token 标识无效（API 接口token标识 ID格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `api_tokens.go:945` |
| `invalid_category` | `400` | category 仅支持 all / router / shared_proxy（category格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1275` |
| `invalid_days` | `400` | fmt.Sprintf("days 必须是 1 到 %d 之间的整数", openMaxWindowDays)（days格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1154, open_api.go:1179, open_api.go:1216` |
| `invalid_include_history` | `400` | include_history 必须是 true 或 false（include历史记录格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1161, open_api.go:1186` |
| `invalid_ip` | `400` | 请提供合法的 IPv4 或 IPv6 地址（IP 地址格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1149, open_api.go:1232` |
| `invalid_limit` | `400` | limit 必须在 1 到 200 之间（分页上限格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `api_tokens.go:901, applications.go:128, native_observations.go:37` |
| `invalid_online_only` | `400` | online_only 必须是 true 或 false（online仅限格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1282` |
| `invalid_page` | `400` | page 参数无效（分页参数格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1294` |
| `invalid_verdict` | `400` | verdict 仅支持 all / confirmed / suspected（verdict格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `open_api.go:1268` |
| `inventory_detail_failed` | `500` | 读取终端摘要失败（终端库存详情失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:88` |
| `inventory_projection_not_ready` | `503` | 终端库存读模型投影未处于就绪状态。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:127, server.go:2562` |
| `list_api_token_logs_failed` | `500` | 读取调用流水失败（列表API 接口token日志失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `api_tokens.go:906` |
| `list_api_tokens_failed` | `500` | 读取 API Token 列表失败（列表API 接口tokens失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `api_tokens.go:918` |
| `method_not_allowed` | `405` | HTTP 请求方法不被该接口支持。 | 对照接口参考文档改用正确的 GET/POST/PUT/DELETE 方法。 | `api_tokens.go:896, api_tokens.go:936, applications.go:105` |
| `observation_read_failed` | `500` | 读取溯源明细失败（观察记录读取失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:131` |
| `online_accounts_unavailable` | `503` | 认证在线账号列表暂不可用，请稍后重试（online账号服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `online_accounts.go:63` |
| `online_ips_unavailable` | `503` | 认证在线 IP 列表暂不可用，请稍后重试（onlineips服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `online_accounts.go:128` |
| `revoke_api_token_failed` | `500` | 吊销 API Token 失败（撤销API 接口token失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `api_tokens.go:950` |
| `session_evidence_failed` | `400` | 会话证据引用无效或读取失败（会话取证失败）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `inventory_trace.go:46` |
| `session_evidence_unavailable` | `503` | 会话证据入口不可用（会话取证服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:39` |
| `snapshot_evidence_failed` | `500` | 读取快照证据失败（快照取证失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:65` |
| `snapshot_evidence_unavailable` | `503` | 快照证据入口不可用（快照取证服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `inventory_trace.go:58` |

#### 异步任务、导出、审计、通知与系统报表（51）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_audit_id` | `400` | 审计日志标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `audit_seek.go:59, server.go:3033` |
| `bad_connector_task` | `400` | 北向连接器异步任务参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `tasks.go:127` |
| `bad_export_kind` | `400` | 导出类别参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `exports.go:77` |
| `bad_export_request` | `400` | 导出请求参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `exports.go:73` |
| `bad_export_window` | `400` | 导出时间窗口参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `exports.go:81` |
| `bad_notification_channel` | `400` | 请求格式不正确（通知通道参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `notifications.go:572, notifications.go:577, notifications.go:586` |
| `bad_notification_template` | `400` | 请求格式不正确（通知模板参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `notifications.go:469, notifications.go:475, notifications.go:512` |
| `bad_notification_test` | `400` | 请求格式不正确（通知连通测试参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `notifications.go:700, notifications.go:714` |
| `bad_user` | `400` | 用户参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `users.go:55, users.go:74` |
| `bad_window` | `400` | 查询窗口仅支持 15m 或 1h（时间窗口参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `defense_reports.go:100, discovery.go:139, discovery.go:171` |
| `create_user_failed` | `400` | 创建用户失败。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `users.go:60` |
| `export_endpoint_not_found` | `404` | 导出端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `exports.go:145` |
| `export_forbidden` | `403` | 无权访问或下载其他用户的导出任务。 | 由导出创建者本人或管理员获取。 | `exports.go:109` |
| `export_not_found` | `404` | 导出不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `exports.go:99, exports.go:104` |
| `export_not_ready` | `409` | 导出文件尚未生成完毕，暂不可下载。 | 轮询 `/api/v1/exports/{export_id}` 直至 `status=completed`。 | `exports.go:132` |
| `export_terminal` | `409` | 导出任务已处于终态，不能取消。 | 无需继续取消，可按需新建导出任务。 | `exports.go:119` |
| `idempotency_conflict` | `409` | 同一 `Idempotency-Key` 对应的请求体与历史提交不一致，拒绝重复覆盖。 | 若是新业务动作请更换新的 `Idempotency-Key`；重试原请求须保持请求体完全一致。 | `tasks.go:268` |
| `invalid_window` | `400` | 请选择有效时段（时间窗口格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `defense_reports.go:58` |
| `list_users_failed` | `500` | 列表用户失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `users.go:35` |
| `native_preview_unavailable` | `409` | 原生预览服务或存储暂不可用。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `tasks.go:143` |
| `notification_channel_exists` | `409` | 通道标识已存在（通知通道已存在）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `notifications.go:583` |
| `notification_channel_not_found` | `404` | 通知通道不存在（通知通道不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `notifications.go:612, notifications.go:632, notifications.go:661` |
| `notification_channel_unavailable` | `400` | 通知通道服务或存储暂不可用。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `notifications.go:805` |
| `notification_not_cancellable` | `409` | 该通知当前不可取消（通知未处于可取消状态）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `notifications.go:789` |
| `notification_not_found` | `404` | 通知记录不存在（通知不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `notifications.go:764` |
| `notification_not_retryable` | `409` | 该通知当前不可重试（通知未处于可重试状态）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `notifications.go:778` |
| `notification_secret_unavailable` | `409` | 通知通道密钥不可用（通知密钥服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `notifications.go:822` |
| `notification_template_not_found` | `400 / 404` | 通知模板不存在（通知模板不存在）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `notifications.go:497, notifications.go:517, notifications.go:540` |
| `notifications_unavailable` | `503` | 通知配置存储不可用（通知服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `notifications.go:427, notifications.go:458, notifications.go:501` |
| `read_audit_logs_failed` | `500 / 503` | 读取审计日志失败（读取审计日志日志失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `audit_seek.go:66, server.go:2992, server.go:3004` |
| `recognition_statistics_not_ready` | `503` | 设备识别统计尚未就绪，请稍后重试（识别统计未处于就绪状态）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `statistics_cache.go:134, statistics_cache.go:337, statistics_cache.go:378` |
| `router_report_unavailable` | `503` | 路由器统计不可用（路由器报告服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `defense_reports.go:18, defense_reports.go:25` |
| `shared_behavior_report_unavailable` | `503` | 共享观测统计不可用（共享上网异常行为报告服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `defense_reports.go:38, defense_reports.go:73` |
| `shared_report_unavailable` | `503` | 共享时段统计不可用（共享上网报告服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `defense_reports.go:65` |
| `shared_trend_unavailable` | `503` | 共享判定统计不可用（共享上网趋势服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `defense_reports.go:104, defense_reports.go:133, defense_reports.go:143` |
| `statistics_cancelled` | `503` | 统计已取消。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `statistics_cache.go:285` |
| `task_actor_disabled` | `403` | 异步任务操作人已停用。 | 核对当前账号 RBAC 权限、CSRF Token 或全局只读/白名单策略限制。 | `tasks.go:497` |
| `task_actor_invalid` | `500` | 异步任务操作人格式或取值无效。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `tasks.go:484` |
| `task_committing` | `409` | 规则激活任务正在提交生效阶段，不允许取消。 | 等待提交完成后再检查规则状态。 | `tasks.go:366` |
| `task_execution_failed` | `500` | 异步任务执行失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `tasks.go:479` |
| `task_forbidden` | `403` | 无权操作其他用户创建的异步任务。 | 使用任务创建者账号或管理员账号操作。 | `tasks.go:343` |
| `task_input_invalid` | `400` | 异步任务输入格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `tasks.go:204, tasks.go:225, tasks.go:507` |
| `task_input_unavailable` | `500` | 异步任务输入服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `tasks.go:512` |
| `task_not_found` | `404` | 异步任务不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `tasks.go:332, tasks.go:339` |
| `task_operation_invalid` | `400 / 405` | 异步任务操作格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `tasks.go:63, tasks.go:383, tasks.go:489` |
| `task_queue_full` | `429` | 异步任务队列已满（HTTP 429），系统拒绝接收新任务以保护稳定性。 | 等待现有任务完成后再重试提交。 | `tasks.go:290` |
| `task_request_invalid` | `500` | 异步任务请求格式或取值无效。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `tasks.go:536` |
| `task_storage_failed` | `503` | 异步任务存储失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `tasks.go:149, tasks.go:156, tasks.go:230` |
| `task_terminal` | `409` | 异步任务已处于终态（完成/失败/已取消），无法再次取消。 | 直接查询任务最终状态即可。 | `tasks.go:356, tasks.go:361` |
| `update_user_failed` | `动态(4xx/5xx)` | 更新用户失败。 | 核对接口文档与请求参数后重试。 | `users.go:83` |
| `user_endpoint_not_found` | `404` | 用户端点不存在。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `users.go:69` |

#### 异常上网行为与外发报告（23）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_behavior_report_channel` | `400` | 请求格式不正确（异常行为报告通道参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `behavior_reports.go:119, behavior_reports.go:124, behavior_reports.go:133` |
| `bad_behavior_report_test` | `400` | 请求格式不正确（异常行为报告连通测试参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `behavior_reports.go:296` |
| `bad_destination_target_rule` | `400` | 请求格式不正确（目标地址目标规则参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `destination_targets.go:89, destination_targets.go:94, destination_targets.go:110` |
| `behavior_anomaly_unavailable` | `503` | 异常行为分析服务未初始化（异常行为异常行为服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:994` |
| `behavior_report_channel_exists` | `409` | 通道标识已存在（异常行为报告通道已存在）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `behavior_reports.go:130` |
| `behavior_report_channel_not_found` | `404` | 上报通道不存在（异常行为报告通道不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `behavior_reports.go:164, behavior_reports.go:180, behavior_reports.go:208` |
| `behavior_report_not_cancellable` | `409` | 该上报当前不可取消（异常行为报告未处于可取消状态）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `behavior_reports.go:454` |
| `behavior_report_not_found` | `404` | 上报记录不存在（异常行为报告不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `behavior_reports.go:429` |
| `behavior_report_not_retryable` | `409` | 该上报当前不可重试（异常行为报告未处于可重试状态）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `behavior_reports.go:443` |
| `behavior_report_secret_unavailable` | `409` | 上报通道密钥不可用（异常行为报告密钥服务或存储暂不可用）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `behavior_reports.go:308` |
| `behavior_reports_unavailable` | `503` | 行为上报存储不可用（异常行为报告服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_reports.go:77, behavior_reports.go:102, behavior_reports.go:168` |
| `delete_failed` | `500` | 删除失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:1182` |
| `destination_target_rule_exists` | `409` | 规则标识已存在（目标地址目标规则已存在）。 | 刷新最新资源版本/状态，解决版本冲突或前置条件限制后重试。 | `destination_targets.go:107` |
| `destination_target_rule_not_found` | `404` | 规则不存在（目标地址目标规则不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `destination_targets.go:154, destination_targets.go:168, destination_targets.go:194` |
| `destination_targets_unavailable` | `503` | 内网目标访问存储不可用（目标地址目标服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `destination_targets.go:55, destination_targets.go:78, destination_targets.go:101` |
| `invalid_json` | `400` | 请求体不是合法的 JSON 格式，或超出大小限制。 | 校验请求体 JSON 语法及字段类型后重发。 | `behavior_anomaly.go:1043, behavior_anomaly.go:1119, behavior_anomaly.go:1133` |
| `invalid_rule_type` | `400` | 不支持的规则类型（规则类型格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `behavior_anomaly.go:1140` |
| `invalid_status` | `400` | 不支持的研判状态（状态格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `behavior_anomaly.go:1050` |
| `query_failed` | `500` | 查询失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:1001, behavior_anomaly.go:1024, behavior_anomaly.go:1097` |
| `read_only` | `403` | 控制面处于全局只读熔断模式（`--read-only`），当前写操作被安全策略阻断。 | 仅允许本地只读观察与显式放行的组织/授权/局部维护入口；确认运维窗口后方可关闭只读开关。 | `behavior_reports.go:114, behavior_reports.go:175, behavior_reports.go:204` |
| `review_failed` | `500` | 人工复核失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:1063` |
| `save_failed` | `500` | 保存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:1124` |
| `scan_failed` | `500` | 扫描失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `behavior_anomaly.go:1033` |

#### 终端档案、设备指纹与实名登记（16）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `bad_endpoint_id` | `400` | 端点标识 ID参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `device_names.go:19, device_names.go:51, inventory_trace.go:17` |
| `bad_name_note` | `400` | 名称备注参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `device_names.go:35` |
| `bad_offset` | `400` | 偏移量参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `device_names.go:72` |
| `bad_registration_query` | `400` | 登记台账使用游标分页（实名登记查询参数或格式无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `endpoint_registration_catalog.go:19, endpoint_registration_catalog.go:26, endpoint_registration_catalog.go:31` |
| `coverage_unavailable` | `503` | 指纹覆盖统计暂不可用（识别覆盖率服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `fingerprint_catalog.go:82` |
| `invalid_pagination` | `400` | 分页参数无效（分页参数格式或取值无效）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `fingerprint_catalog.go:26, fingerprint_catalog.go:34, fingerprint_catalog.go:74` |
| `name_evidence_failed` | `500` | 名称取证失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `device_names.go:84` |
| `permission_denied` | `403` | 当前登录角色缺少目标接口所需的 RBAC 细粒度权限。 | 根据 `message` 中的 `required permission` 确认角色权限矩阵，切勿绕过服务端校验。 | `fingerprint_catalog.go:67, server.go:886, server.go:890` |
| `registration_catalog_failed` | `500` | 读取登记台账失败（实名登记目录失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `endpoint_registration_catalog.go:85` |
| `registration_catalog_unavailable` | `503` | 登记台账存储不可用（实名登记目录服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `endpoint_registration_catalog.go:45` |
| `registration_metadata_failed` | `500` | 读取登记统计失败（实名登记元数据失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `endpoint_registration_catalog.go:77` |
| `registration_position_failed` | `500` | 读取登记台账页码位置失败（实名登记定位游标失败）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `endpoint_registration_catalog.go:68` |
| `registration_position_unavailable` | `503` | 登记台账页码定位不可用（实名登记定位游标服务或存储暂不可用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `endpoint_registration_catalog.go:59` |
| `source_not_found` | `404` | 指纹来源不存在（来源不存在）。 | 确认资源 ID 与请求路径拼写无误且对象尚未被删除。 | `fingerprint_catalog.go:64` |
| `unsupported` | `501` | 不支持。 | 核对接口文档与请求参数后重试。 | `device_names.go:26` |
| `update_name_failed` | `400` | 更新名称失败。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `device_names.go:41` |

#### AI 中转与 DPI 应用观测（21）

| 错误码（`code`） | HTTP 状态码 | 中文说明 | 客户端处置建议 | 源码位置 |
| --- | --- | --- | --- | --- |
| `ai_relay_delete_failed` | `500` | AI中转站删除失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ai_relay.go:289` |
| `ai_relay_load_failed` | `500` | AI中转站加载失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ai_relay.go:205, ai_relay.go:264` |
| `ai_relay_query_failed` | `500` | AI中转站查询失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ai_relay.go:342` |
| `ai_relay_save_failed` | `500` | AI中转站保存失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ai_relay.go:230` |
| `ai_relay_unavailable` | `503` | AI中转站服务或存储暂不可用。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `ai_relay.go:302, auxiliary_pagination.go:75` |
| `application_query_failed` | `503` | 应用查询失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `applications.go:121, applications.go:143` |
| `application_update_failed` | `400` | 应用更新失败。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `applications.go:97, tasks.go:213` |
| `applications_disabled` | `503` | 应用观测尚未启用（应用观测已停用）。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `applications.go:21, applications.go:109` |
| `bad_domain` | `400` | 域名参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:245, ai_relay.go:250` |
| `bad_from` | `400` | 起始时间参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:325` |
| `bad_json` | `400` | JSON 请求体参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:192` |
| `bad_time_range` | `400` | 时间范围参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:337, auxiliary_pagination.go:57, auxiliary_pagination.go:64` |
| `bad_to` | `400` | 结束时间参数或格式无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:332` |
| `builtin_indicator_readonly` | `400` | 内置 AI 中转站域名不可删除（内置特征指标只读）。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:255` |
| `export_storage_failed` | `503` | 导出存储失败。 | 检查 `/readyz`、PostgreSQL/ClickHouse 及上游外部系统连通性后重试。 | `applications.go:39, exports.go:89, exports.go:123` |
| `invalid_application_query` | `400` | 应用查询格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `applications.go:32` |
| `invalid_cursor` | `400` | 分页游标格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `applications.go:138, native_observations.go:30` |
| `invalid_indicator` | `400` | 特征指标格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `ai_relay.go:197` |
| `invalid_offset` | `400` | 偏移量格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `applications.go:133` |
| `invalid_query` | `400` | 查询格式或取值无效。 | 检查请求路径、查询参数或 JSON 字段格式/取值范围后修正重发。 | `applications.go:114` |
| `not_found` | `404` | 请求的 API 路径或目标资源不存在。 | 核对接口版本前缀 `/api/v1` 及资源 ID。 | `ai_relay.go:283, api_tokens.go:977, applications.go:92` |
<!-- END GENERATED: ERROR_CODES_TABLE -->
