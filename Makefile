.PHONY: deploy deploy-ui deploy-backend deploy-dev package package-airgap deploy-airgap status doctor logs backup rollback local-doctor local-pull local-sync local-up local-down local-status local-logs local-reset local-test eventbus-up eventbus-down eventbus-status eventbus-smoke

VERSION ?= $(shell git rev-parse --short HEAD)

# 开发环境前端快捷更新，默认目标为 30。
deploy-ui:
	@./scripts/deploy/deploy-ui.sh "$(or $(TARGET),root@192.168.0.30)"

deploy-backend:
	@./scripts/deploy/deploy-backend.sh "$(or $(TARGET),root@192.168.0.30)"

# 前后端依次更新，适用于已安装的开发环境。
deploy-dev:
	@$(MAKE) deploy-backend
	@$(MAKE) deploy-ui

deploy:
	@test -n "$(TARGET)" || (echo "TARGET is required, for example root@192.168.0.30" >&2; exit 2)
	@test -n "$(ENV_FILE)" || (echo "ENV_FILE is required" >&2; exit 2)
	@./scripts/deploy/deploy-openeuler.sh --target "$(TARGET)" --version "$(VERSION)" --env-file "$(ENV_FILE)"

package:
	@./scripts/deploy/build-release.sh --version "$(VERSION)" --output "dist/proxy-sentinel-$(VERSION).tar.gz"

package-airgap:
	@test -n "$(DEPENDENCY_HOST)" || (echo "DEPENDENCY_HOST is required, for example root@192.168.0.30" >&2; exit 2)
	@./scripts/deploy/build-airgap-bundle.sh --version "$(VERSION)" --dependency-host "$(DEPENDENCY_HOST)" --output "dist/proxy-sentinel-airgap-$(VERSION).tar.gz"

deploy-airgap:
	@test -n "$(TARGET)" || (echo "TARGET is required" >&2; exit 2)
	@test -n "$(BUNDLE)" || (echo "BUNDLE is required" >&2; exit 2)
	@test -n "$(INTERFACE)" || (echo "INTERFACE is required" >&2; exit 2)
	@./scripts/deploy/deploy-airgap-openeuler.sh --target "$(TARGET)" --bundle "$(BUNDLE)" --interface "$(INTERFACE)" --sensor-id "$(or $(SENSOR_ID),office-30)"

status doctor logs backup rollback:
	@test -n "$(TARGET)" || (echo "TARGET is required" >&2; exit 2)
	@ssh -t "$(TARGET)" sudo proxy-sentinelctl $@

# 本地 Zeek 回放工作流：只操作本机 OrbStack，不接触现场。
local-doctor:
	@./scripts/local/local-stack.sh doctor

local-pull:
	@./scripts/local/pull-zeek-30.sh $(PULL_ARGS)

# 增量镜像 0.30 的 Zeek/Suricata 日志，例如 SYNC_ARGS="--daemon --with-eve --with-ttl"
local-sync:
	@./scripts/local/local-stack.sh sync $(SYNC_ARGS)

local-up:
	@./scripts/local/local-stack.sh up $(LOCAL_ARGS)

local-down:
	@./scripts/local/local-stack.sh down

local-status:
	@./scripts/local/local-stack.sh status

local-logs:
	@./scripts/local/local-stack.sh logs $(LOG)

local-reset:
	@./scripts/local/local-stack.sh reset

local-test:
	@python3 -m unittest discover -s scripts/local -p 'test_*.py' -v

# 本地 Redpanda 单节点：只用于事件总线 Phase 1 验证，不接触 184。
eventbus-up:
	@./scripts/local/eventbus-stack.sh up

eventbus-down:
	@./scripts/local/eventbus-stack.sh down

eventbus-status:
	@./scripts/local/eventbus-stack.sh status

eventbus-smoke:
	@./scripts/local/eventbus-stack.sh smoke

# 184 快照 + 本地前后端联调；capture 只读访问现场，其余命令只操作本机。
.PHONY: dev184-snapshot dev184-up dev184-restart dev184-down dev184-status
dev184-snapshot:
	@python3 scripts/local/dev184.py capture

dev184-up:
	@python3 scripts/local/dev184.py up

dev184-restart:
	@python3 scripts/local/dev184.py restart

dev184-down:
	@python3 scripts/local/dev184.py down

dev184-status:
	@python3 scripts/local/dev184.py status

.PHONY: verify-guardrails
verify-guardrails:
	@go test ./internal -run TestArchitectureBoundaries
	@go test ./internal/evidence -run TestEvidenceExplainabilityGuardrails
	@go test ./internal/risk -run TestBehavioralEvidenceCannotConfirmAlone
	@go test ./internal/policy -run TestPolicySafetyGuardrails
	@go vet ./internal/evidence/... ./internal/risk/... ./internal/policy/...
	@cd frontend && pnpm typecheck && pnpm lint
