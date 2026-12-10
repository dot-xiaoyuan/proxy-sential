package controlplane

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proxy-sentinel/internal/license"
)

// LicenseOptions 定义控制面 License 授权运行配置。
type LicenseOptions struct {
	Project            string
	MachineID          string
	PublicKeyPEM       string
	PublicKeyFile      string
	LegacySalt         string
	StateDir           string
	Enforce            bool
	OnlineCheckEnabled bool
	OnlineEndpoint     string
	WarningDays        int
	BuildUnix          int64
}

type activateLicenseRequest struct {
	LicenseCode string `json:"license_code"`
}

func (s *Server) initLicense(opts LicenseOptions, shadowDir string) error {
	pubPEM := strings.TrimSpace(opts.PublicKeyPEM)
	if pubPEM == "" && strings.TrimSpace(opts.PublicKeyFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(opts.PublicKeyFile))
		if err != nil {
			return err
		}
		pubPEM = string(raw)
	}
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" && shadowDir != "" {
		stateDir = filepath.Join(shadowDir, "license")
	}

	var persistence license.Persistence
	if s.operations != nil && s.operations.db != nil {
		persistence = &license.PostgresPersistence{DB: s.operations.db}
	} else if stateDir != "" {
		persistence = &license.FilePersistence{Path: filepath.Join(stateDir, "license-state.json")}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mgr, err := license.NewManager(ctx, license.Config{
		Project:            opts.Project,
		MachineIDOverride:  opts.MachineID,
		PublicKeyPEM:       pubPEM,
		LegacySalt:         opts.LegacySalt,
		StateDir:           stateDir,
		Enforce:            opts.Enforce,
		OnlineCheckEnabled: opts.OnlineCheckEnabled,
		OnlineEndpoint:     opts.OnlineEndpoint,
		WarningDays:        opts.WarningDays,
		BuildUnix:          opts.BuildUnix,
		Persistence:        persistence,
	})
	if err != nil {
		return err
	}
	s.license = mgr
	return nil
}

func (s *Server) startLicenseWorker(ctx context.Context) {
	if s.license == nil {
		return
	}
	status := s.license.Status()
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		clockTicker := time.NewTicker(10 * time.Minute)
		defer clockTicker.Stop()

		var onlineCh <-chan time.Time
		if status.OnlineCheckEnabled {
			onlineTicker := time.NewTicker(license.DefaultOnlineSyncInterval)
			defer onlineTicker.Stop()
			onlineCh = onlineTicker.C
			// 启动后异步执行一次非阻塞在线状态核验
			syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, err := s.license.SyncOnline(syncCtx, "system-startup"); err != nil {
				log.Printf("license startup online sync skipped/degraded: %v", err)
			}
			cancel()
		}

		for {
			select {
			case <-ctx.Done():
				return
			case <-clockTicker.C:
				tickCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				s.license.TickClock(tickCtx)
				cancel()
			case <-onlineCh:
				syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if _, err := s.license.SyncOnline(syncCtx, "system-periodic"); err != nil {
					log.Printf("license periodic online sync degraded: %v", err)
				}
				cancel()
			}
		}
	}()
}

// licenseGateAllowedPath 判断在授权失效/未激活时放行的部署配置与基础运维接口（档位 A）。
// 原则：一线部署期免授权完成认证对接、采集源联调、组织权限、通知通道与策略规则预配置；
// 态势监测、共享名单、资产台账、异常巡检以及所有动作处置执行均须持有有效授权。
func licenseGateAllowedPath(method, path string) bool {
	// 1. 会话、授权与基础系统运维
	if method == http.MethodGet && (path == "/session" || path == "/system/status") {
		return true
	}
	if path == "/license" || path == "/license/activate" || path == "/license/sync" {
		return true
	}
	if strings.HasPrefix(path, "/tasks/") {
		return true
	}
	if method == http.MethodGet && (path == "/audit-logs" || strings.HasPrefix(path, "/audit-logs/")) {
		return true
	}

	// 2. 数据源、认证对接与处置连接器配置（不含 /actions/execute、/actions/:id/revoke 等实际处置）
	if _, _, _, ok := srun4KPath(path); ok {
		return true
	}
	if strings.HasPrefix(path, "/integrations/identity/") ||
		strings.HasPrefix(path, "/integrations/product-policy/") ||
		path == "/integrations/4k-directory" {
		return true
	}
	if strings.HasPrefix(path, "/ingest/") {
		return true
	}
	if path == "/actions/connectors" || strings.HasPrefix(path, "/actions/connectors/") {
		return true
	}

	// 3. 通知与上报通道配置（投递箱仅允许只读查看，禁止未授权重发）
	if path == "/notifications/templates" || strings.HasPrefix(path, "/notifications/templates/") ||
		path == "/notifications/channels" || strings.HasPrefix(path, "/notifications/channels/") ||
		path == "/notifications/test" {
		return true
	}
	if method == http.MethodGet && (path == "/notifications/outbox" || strings.HasPrefix(path, "/notifications/outbox/")) {
		return true
	}
	if path == "/behavior-reports/channels" || strings.HasPrefix(path, "/behavior-reports/channels/") {
		return true
	}
	if method == http.MethodGet && (path == "/behavior-reports/outbox" || strings.HasPrefix(path, "/behavior-reports/outbox/")) {
		return true
	}

	// 4. 组织与权限管理
	if path == "/users" || strings.HasPrefix(path, "/users/") ||
		path == "/organization" || strings.HasPrefix(path, "/organization/") {
		return true
	}

	// 5. 规则与策略预配置（策略命中记录、审批执行与真实账号试算仍需授权）
	if path == "/policies" || (strings.HasPrefix(path, "/policies/") && !strings.HasSuffix(path, "/simulate")) {
		return true
	}
	if path == "/policy-imports" || strings.HasPrefix(path, "/policy-imports/") ||
		path == "/campus-exceptions" || strings.HasPrefix(path, "/campus-exceptions/") ||
		path == "/destination-targets" || strings.HasPrefix(path, "/destination-targets/") ||
		path == "/shared-access/scoring-config" || path == "/shared-access/scoring-config/reset" {
		return true
	}
	if path == "/whitelist" || strings.HasPrefix(path, "/whitelist/") ||
		path == "/blacklist" || strings.HasPrefix(path, "/blacklist/") {
		return true
	}
	if path == "/rules/status" || path == "/rules/reload" ||
		path == "/device-fingerprint-library" || strings.HasPrefix(path, "/device-fingerprint-library/") ||
		path == "/application-library" || strings.HasPrefix(path, "/application-library/") ||
		path == "/ai-relay/indicators" || strings.HasPrefix(path, "/ai-relay/indicators/") {
		return true
	}
	return false
}

// licenseMutationAllowedInReadOnly 授权激活与在线同步允许在只读观察模式下执行，
// 防止观察模式现场无法激活或续期授权。
func licenseMutationAllowedInReadOnly(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	return path == "/license/activate" || path == "/license/sync"
}

func (s *Server) isLicenseBlocked() bool {
	return s.license != nil && s.license.IsBlocked()
}

func (s *Server) writeLicenseBlockedError(w http.ResponseWriter) {
	st := s.license.Status()
	msg := st.Reason
	if msg == "" {
		msg = "系统未获得有效授权，监测与处置功能已暂停，请先前往授权管理页面激活"
	}
	writeJSON(w, http.StatusPaymentRequired, map[string]any{
		"code":    "license_required",
		"message": msg,
		"state":   st.State,
		"license": st,
	})
}

func (s *Server) handleLicenseStatus(w http.ResponseWriter, _ *http.Request) {
	if s.license == nil {
		writeError(w, http.StatusServiceUnavailable, "license_unavailable", "license manager is not initialized")
		return
	}
	writeJSON(w, http.StatusOK, s.license.Status())
}

func (s *Server) handleLicenseActivate(w http.ResponseWriter, r *http.Request) {
	if s.license == nil {
		writeError(w, http.StatusServiceUnavailable, "license_unavailable", "license manager is not initialized")
		return
	}
	var req activateLicenseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "请求体不是合法的 JSON 格式")
		return
	}
	actor := "admin"
	if session := sessionFromContext(r.Context()); strings.TrimSpace(session.User.ID) != "" {
		actor = session.User.ID
	}
	st, err := s.license.Activate(r.Context(), req.LicenseCode, actor)
	if err != nil {
		s.appendAudit(r.Context(), "license.activate", st.MachineID, "failed: "+err.Error())
		writeError(w, http.StatusBadRequest, "license_activate_failed", err.Error())
		return
	}
	s.appendAudit(r.Context(), "license.activate", st.MachineID, "activated:"+string(st.State))
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleLicenseSync(w http.ResponseWriter, r *http.Request) {
	if s.license == nil {
		writeError(w, http.StatusServiceUnavailable, "license_unavailable", "license manager is not initialized")
		return
	}
	actor := "admin"
	if session := sessionFromContext(r.Context()); strings.TrimSpace(session.User.ID) != "" {
		actor = session.User.ID
	}
	syncCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := s.license.SyncOnline(syncCtx, actor)
	if err != nil {
		s.appendAudit(r.Context(), "license.sync", st.MachineID, "degraded: "+err.Error())
		// 即使在线不可达，仍返回最新状态对象并附带提示，方便纯内网现场排查
		writeJSON(w, http.StatusOK, st)
		return
	}
	s.appendAudit(r.Context(), "license.sync", st.MachineID, "synced:"+string(st.State))
	writeJSON(w, http.StatusOK, st)
}
