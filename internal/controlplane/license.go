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

// licenseGateBlockedPath 判断在授权失效/未激活时被拦截的策略执行与动作处置写接口。
// 原则：全站监测、检测、记录、报表、资产台账与所有部署配置均免授权开放；
// 仅拦截真实策略执行、动作下发/解封以及通知/上报重发。
func licenseGateBlockedPath(method, path string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	// 1. 手动执行或撤销处置动作（放行 /actions/connectors/* 连接器配置与连通性测试）
	if path == "/actions/execute" {
		return true
	}
	if strings.HasPrefix(path, "/actions/") && strings.HasSuffix(path, "/revoke") {
		return true
	}
	// 2. 策略执行记录的审批/执行/放行等写操作（GET 查看执行记录照常放行）
	if strings.HasPrefix(path, "/policy-executions/") {
		return true
	}
	// 3. 通知投递箱与行为上报投递箱的手动触发/重发（通道与模板配置、连通性测试照常放行）
	if strings.HasPrefix(path, "/notifications/outbox/") || strings.HasPrefix(path, "/behavior-reports/outbox/") {
		return true
	}
	// 4. 共享上网人工下线复核的预览与提交（防止未授权状态下写入下线授权与待执行动作）
	if sharedDisconnectPath(path) {
		return true
	}
	return false
}

// licenseGateAllowedPath 返回授权失效/未激活时是否放行该请求。
func licenseGateAllowedPath(method, path string) bool {
	return !licenseGateBlockedPath(method, path)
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
		msg = "系统未获得有效授权，策略执行与处置功能已暂停，请先前往授权管理页面激活"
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
