# 当前工作（2026-12-05，北京时间）

本页仅维护当前现场基线版本、未完成缺口与下一步；历史发布与单次排障记录均保存在 Git 历史中。现场瞬时状态以当次只读检查为准。

## 当前现场基线
- **184（`222.204.3.184`）与 109（`219.229.251.109`）**：均运行 `2026.12.03-f2b2ed59`（PG `265/265`、CH `78/78` 一致，单版本保留，旧包与 `previous` 已清理）。
- **已移除入口**：`/settings/rules` 已移除未使用的应用域名特征库入口，仅保留设备特征库与 AI 中转站域名库。
- **采集配置**：开启镜像采集时默认启用轻量过滤 Zeek DHCP（`PROXY_SENTINEL_ZEEK_CAPTURE_MODE=dhcp`）、`device-signal`、`handshake-signal` 与 `128 MiB` 抓包内核缓冲。

## 2026-12-05 工程护栏与文档精简
- 新增 Go 架构分层边界测试（`internal/arch_test.go`）、证据可解释性与行为弱证据防误确认测试（`internal/evidence/guardrails_test.go`、`internal/risk/guardrails_test.go`）、策略安全不变式测试（`internal/policy/guardrails_test.go`）。
- 新增前端静态规范检查（`scripts/check-frontend-guardrails.mjs`）接入 `pnpm lint`，统一收口至 `make verify-guardrails`。
- 完成面向智能体文本的 3 条件 × 3 次重复盲法消融评估，将 `AGENTS.md` 精简至最简核心红线，清理过时 `PLAN.md`、`skills/` 及一次性历史文档。

## 待跟进事项
- **109 网络侧镜像范围**：如需覆盖 4K 活跃宿舍/无线用户完整防代理检测，需协调网络侧将 `10.128.x.x`、`10.129.x.x`、`10.110.x.x` 网段流量及 DHCP 报文镜像至 `enp3s0f3`。
