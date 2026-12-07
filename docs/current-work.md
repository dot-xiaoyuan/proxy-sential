# 当前工作（2026-12-07，北京时间）

本页仅维护当前现场基线版本、未完成缺口与下一步；历史发布与单次排障记录均保存在 Git 历史中。现场瞬时状态以当次只读检查为准。

## 当前现场基线
- **184（`222.204.3.184`）**：运行 **`2026.12.07-3a082fda`**（PG `265/265`、CH `78/78` 一致，单版本保留，旧包与 `previous` 已清理；已热加载 PG 单机械盘调优 `autovacuum_vacuum_cost_limit=200`、`autovacuum_vacuum_cost_delay=15ms`、`commit_delay=5000`、`commit_siblings=5`）。
- **109（`219.229.251.109`）**：运行 `2026.12.03-f2b2ed59`（PG `265/265`、CH `78/78` 一致）。
- **已移除入口**：`/settings/rules` 已移除未使用的应用域名特征库入口，仅保留设备特征库与 AI 中转站域名库。
- **采集配置**：开启镜像采集时默认启用轻量过滤 Zeek DHCP（`PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp`）、`device-signal`、`handshake-signal` 与 `128 MiB` 抓包内核缓冲。

## 2026-12-07 认证入箱与单机机械盘高并发打磨
- 新增认证入箱 `identityAcceptCache`（[identity_inbox.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/store/identity_inbox.go)），缓存已初始化 scope 与 30 秒 TTL active cutover 并支持异常回退自愈；4K 桥接存活心跳启用事务内异步提交（[identity_bridge.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/controlplane/identity_bridge.go)）并复用长连接 HTTP 客户端（[main.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/cmd/legacy-4k-identity-bridge/main.go)）；入箱服务端超时放宽至 12 秒（[identity_event_batches.go](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/internal/controlplane/identity_event_batches.go)）。
- 将单机械盘 `autovacuum` 限流与 5ms 组提交参数固化至 [storage.yml](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/deploy/compose/storage.yml)，并修复 [SharedPolicyRecords.tsx](file:///Users/yuantong/Developer/Projects/work/proxy-sentinel/anti-proxy/frontend/src/pages/SharedPolicyRecords.tsx) 的 Hook 依赖警告。
- 184 现场验收（18,522 在线高峰）：`18080/readyz` 耗时 `0.026s`，`identity_pipeline` 恢复 **`ready`**，心跳慢 `204` 与 `deadline=true` 503 清零，PG `WALWrite` 排队连接由 26 降至 8。

## 2026-12-05 工程护栏与文档精简
- 新增 Go 架构分层边界测试（`internal/arch_test.go`）、证据可解释性与行为弱证据防误确认测试（`internal/evidence/guardrails_test.go`、`internal/risk/guardrails_test.go`）、策略安全不变式测试（`internal/policy/guardrails_test.go`）。
- 新增前端静态规范检查（`scripts/check-frontend-guardrails.mjs`）接入 `pnpm lint`，统一收口至 `make verify-guardrails`。
- 完成面向智能体文本的 3 条件 × 3 次重复盲法消融评估，将 `AGENTS.md` 精简至最简核心红线，清理过时 `PLAN.md`、`skills/` 及一次性历史文档。

## 待跟进事项
- **109 网络侧镜像范围**：如需覆盖 4K 活跃宿舍/无线用户完整防代理检测，需协调网络侧将 `10.128.x.x`、`10.129.x.x`、`10.110.x.x` 网段流量及 DHCP 报文镜像至 `enp3s0f3`。
