# 当前工作（2026-12-07，北京时间）

本页仅维护当前现场基线版本、未完成缺口与下一步；历史发布与单次排障记录均保存在 Git 历史中。现场瞬时状态以当次只读检查为准。

## 当前现场基线
- **184（`222.204.3.184`）**：运行 **`2026.12.07-fae82352`**（PG `267/267`、CH `78/78` 一致，单版本保留，旧包与 `previous` 已清理；已上线深澜 License 授权与大白话版用户异常上网行为分析模块）。
- **109（`219.229.251.109`）**：运行 **`2026.12.07-e65d6180`**（PG `267/267`、CH `78/78` 一致，单版本保留，旧包与 `previous` 已清理；PG `4c/6g` + CH `8c/14g` + CH 系统日志 7 天 TTL，已恢复共享行为物化与报表秒级响应）。
- **已移除入口**：`/settings/rules` 已移除未使用的应用域名特征库入口，仅保留设备特征库与 AI 中转站域名库。
- **采集配置**：开启镜像采集时默认启用轻量过滤 Zeek DHCP（`PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp`）、`device-signal`、`handshake-signal` 与 `128 MiB` 抓包内核缓冲。

## 2026-12-07 109 共享无记录与报表设备查询超时根治（`e65d6180`）
- **根因定位**：① 109 为 30 GiB 内存 + 单块 7200 转机械盘，旧 `auto` 档将 `<32 GiB` 归为 `medium` 仅分配 ClickHouse `6g`（上限 `5.40 GiB`），导致 `shared behavior` 聚合查询 1 小时内 OOM 54 次（`Code 241`）并叠加 `11.16 GiB` 未收敛 `system.trace_log` 拖死磁盘 IO，造成报表维度查询超时（`Code 159` / `8s` 预热超时 / `503`）；② [shared_behavior_materializer.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/store/shared_behavior_materializer.go) 的覆盖校验仅认 `suricata`/`zeek-http`，未将原生轻量 `handshake-sidecar`（`handshake.jsonl`）计入应用层 HTTP/TLS 覆盖，导致所有关闭 Suricata 的轻量节点恒报 `application_checkpoint_missing` 而直接跳过共享产出。
- **修复与调优**：补齐 `handshake-sidecar` 在 `ingest_checkpoints` 与 `shared_capture_progress` 中的严格应用层覆盖认定并新增单测（[shared_behavior_materializer_test.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/store/shared_behavior_materializer_test.go)）；[platform-lib.sh](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/scripts/deploy/platform-lib.sh) 调整 `auto` 档位（`>=28 GiB → large`，`medium` CH `6g → 8g`）并通过全量 146 项部署单测；109 扩容存储容器至 PG `4c/6g`、CH `8c/14g`，生效 `query_log` 7 天 TTL、清理 `system.trace_log` 与 `processors_profile_log` 并热生效 PG 机械盘写优化（`synchronous_commit=off`、`commit_delay=10000`、`work_mem=32MB`）。
- **109 现场验收（`2026.12.07-e65d6180`）**：`127.0.0.1:80/readyz` 全组件 `ready`，`18082/readyz` 为 `healthy`；`shared-behavior` 转绿（`coverage_verified: true, coverage_blockers: []`）首轮即产出 `4` 条 `candidate` 共享行为记录；`endpoint_recognition_catalog_warmed` 由 `>8000ms` 超时降至 **`404ms`**，控制面零 500/503，负载由 `31.9` 降至 `8.09` 并持续回落，已清理旧版 `2026.12.03-f2b2ed59`。

## 2026-12-07 深澜 License 授权与异常上网行为分析上线（`103e2d31`）
- 新增深澜自助授权 RSA 离线验签、防时钟回拨、可选在线同步/撤销与钉钉直扫二维码管理页（`/settings/license`），沿用 `srun-dpi` 与 DMI UUID；默认观测模式（`PROXY_SENTINEL_LICENSE_ENFORCE=false`），现场 `system_license_state` 已自动落盘机器码与签名高水位时间。
- 新增基于 Go + ClickHouse 原生融合开源算法（RITA 心跳、eTLD+1/香农熵 DNS 隧道、7 天个人基线偏离、矿池/高危端口与合规域名特征）的异常上网行为分析模块（`/behavior-anomalies`），与防代理风险分和自动封禁严格隔离。
- 184 现场验收（`2026.12.07-fae82352`）：异常行为呈现全面改造为通俗大白话与中文量化指标及排查建议；`18080/readyz` 为 `ready`（`0.018s`、全活动组件 `ready`），`18082/readyz` 为 `healthy`（`products=29, controls=24, online_sessions=19093, processing_queue=0`）；自动体检耗时 `8.9s`，产出 `146` 条大白话异常提醒（重点关注 `69` 条）。

## 2026-12-07 认证入箱、4K 目录重启与单机机械盘高并发打磨
- 认证入箱与心跳热路径优化（`3a082fda`）：新增 `identityAcceptCache`（[identity_inbox.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/store/identity_inbox.go)），缓存已初始化 scope 与 30 秒 TTL active cutover；4K 桥接存活心跳启用事务内异步提交（[identity_bridge.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/controlplane/identity_bridge.go)）并复用长连接客户端（[main.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/cmd/legacy-4k-identity-bridge/main.go)）；入箱服务端超时放宽至 12 秒（[identity_event_batches.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/controlplane/identity_event_batches.go)）；单机械盘 PG 参数固化至 [storage.yml](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/deploy/compose/storage.yml)。184 连续 2 小时午高峰实测 `deadline=true` 503 与慢 `204` 均为 `0`。
- 重启稳定性与 `/readyz` 防抖优化（`d12885a4`）：桥接心跳在同 `active_host + active_config_version` 重启时保留既有 `last_snapshot_at/last_event_at`，4K 桥遇 `409` 清空陈旧 `pending` 且首次建库前保持 `pending` 5 秒重试（[catalog.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/cmd/legacy-4k-identity-bridge/catalog.go)）；为 `passive_stream_capture` 探针增加仅针对 `disabled` 状态的 30 秒缓存（[passive_stream_capture_health.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/controlplane/passive_stream_capture_health.go)）。
- 184 现场验收（`2026.12.07-d12885a4`）：`18080/readyz` 连续探活 **`0.011s–0.032s`**、全活动组件 `ready`、`passive_stream_capture` 稳定 `disabled`；`18082/readyz` 为 **`healthy`**（`catalog_state: "healthy"`, `products=29, controls=24`, `processing_queue=0`）。

## 2026-12-05 工程护栏与文档精简
- 新增 Go 架构分层边界测试（`internal/arch_test.go`）、证据可解释性与行为弱证据防误确认测试（`internal/evidence/guardrails_test.go`、`internal/risk/guardrails_test.go`）、策略安全不变式测试（`internal/policy/guardrails_test.go`）。
- 新增前端静态规范检查（`scripts/check-frontend-guardrails.mjs`）接入 `pnpm lint`，统一收口至 `make verify-guardrails`。
- 完成面向智能体文本的 3 条件 × 3 次重复盲法消融评估，将 `AGENTS.md` 精简至最简核心红线，清理过时 `PLAN.md`、`skills/` 及一次性历史文档。

## 待跟进事项
- **109 网络侧镜像范围**：如需覆盖 4K 活跃宿舍/无线用户完整防代理检测，需协调网络侧将 `10.128.x.x`、`10.129.x.x`、`10.110.x.x` 网段流量及 DHCP 报文镜像至 `enp3s0f3`。
