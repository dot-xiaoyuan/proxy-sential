# Proxy Sentinel 开发约定

> 架构分层、安全不变式、API 契约与前端样式/禁词规范已由 `make verify-guardrails`（`internal/arch_test.go`、`internal/evidence/guardrails_test.go`、`internal/risk/guardrails_test.go`、`internal/policy/guardrails_test.go`、`scripts/check-frontend-guardrails.mjs`、`scripts/check-api-contract.mjs`、`frontend/tests/e2e/ui-audit.spec.ts`）强制执行。本文仅保留自动化检查无法捕获的领域判断与现场安全红线。

## 工作线与业务边界
- 本工作区对应 184 防代理线（`codex/proxy-184`）；204 被动资产发现需求在 `../proxy-sentinel-204`。204 资产类型不得直接触发 184 风险分、白名单或处置。
- 观察运行期间，任何入口不得实际发送通知、下线、封禁或解封；共享处置记录状态须明确为“仅记录、未执行”。
- 不建设扫描行为的影子评估/人工标注页面，不生成 AI 通报或通报草稿。
- 不删除唯一原文、案件证据或未核验归档；不改写已应用数据库迁移；不把 mock 或短样本宣称为现场验收。

## 现场发布红线
- 目标主机为 `root@222.204.3.184`（根目录 `/opt/proxy-sentinel`），不得误投 `192.168.0.30`。完成完整功能或独立修复且通过代码验证与现场只读预检后，可直接部署至 184、验收并记录。
- 184 为测试联调环境：默认跳过数据库备份（含迁移须传 `--skip-backup`），不在 184 造数压测。
- 本地与现场仅保留单一当前发布包 `proxy-sentinel-current.tar.gz`（包内版本 `YYYY.MM.DD-<short-sha>`），验收后清理旧包与无引用旧程序目录。

## 验证与提交
- 后端改动运行相关 `go test`、`go vet`、`go build`；前端改动在 `frontend/` 运行 `pnpm typecheck`、`pnpm lint`、`pnpm test`、`pnpm build`（UI 改动需完成 `pnpm ui:audit`）；统一门禁执行 `make verify-guardrails`。
- 提交信息使用中文动宾短语（如“完成… / 修复… / 优化…”）。
