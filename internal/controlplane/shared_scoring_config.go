package controlplane

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"
)

type updateSharedScoringConfigRequest struct {
	Signals []sharedaccess.BehaviorScoringSignalUpdate `json:"signals"`
}

var (
	memorySharedScoringMu    sync.Mutex
	memorySharedScoringState = map[*Server]sharedaccess.BehaviorScoringConfig{}
)

// sharedScoringConfigMutationAllowedInReadOnly 允许在观察/只读模式下调整共享评分配置，
// 该配置仅影响行为研判分值与启停开关，不会触发任何下线、封禁或通知执行。
func sharedScoringConfigMutationAllowedInReadOnly(method, path string) bool {
	return (method == http.MethodPut && path == "/shared-access/scoring-config") ||
		(method == http.MethodPost && path == "/shared-access/scoring-config/reset")
}

// sessionAllowsRoutePermission 统一处理路由级权限兼容与 API Token 严格作用域隔离。
func sessionAllowsRoutePermission(session Session, method, path, permission string) bool {
	if session.isAPIToken {
		if path == "/mcp" {
			return sessionHasPermission(session, apiTokenScopeMCPRead)
		}
		if strings.HasPrefix(path, "/open/") {
			return sessionHasPermission(session, apiTokenScopeOpenAPIRead)
		}
		return false
	}
	if strings.HasPrefix(path, "/open/") {
		return sessionHasPermission(session, "risks:read") || sessionHasPermission(session, "identity:read")
	}
	if method == http.MethodGet && path == "/shared-access/scoring-config" {
		return sessionHasPermission(session, "risks:read") || sessionHasPermission(session, "policies:read")
	}
	return sessionHasPermission(session, permission)
}

func (s *Server) handleSharedScoringConfig(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "/shared-access/scoring-config":
		switch r.Method {
		case http.MethodGet:
			s.handleGetSharedScoringConfig(w, r)
		case http.MethodPut:
			s.handleUpdateSharedScoringConfig(w, r)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "不支持的请求方法")
		}
	case "/shared-access/scoring-config/reset":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "不支持的请求方法")
			return
		}
		s.handleResetSharedScoringConfig(w, r)
	default:
		writeError(w, http.StatusNotFound, "not_found", "api endpoint not found")
	}
}

func (s *Server) handleGetSharedScoringConfig(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()

	if cfgStore, ok := s.reader.(store.SharedScoringConfigStore); ok && cfgStore != nil {
		cfg, err := cfgStore.GetSharedScoringConfig(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "读取共享评分配置失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, cfg)
		return
	}
	if s.operations != nil && s.operations.db != nil {
		cfg, err := store.GetSharedScoringConfigWithDB(ctx, s.operations.db)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "读取共享评分配置失败: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, cfg)
		return
	}
	writeJSON(w, http.StatusOK, s.loadMemorySharedScoringConfig())
}

func (s *Server) handleUpdateSharedScoringConfig(w http.ResponseWriter, r *http.Request) {
	var req updateSharedScoringConfigRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_scoring_config", "评分配置请求体格式无效")
		return
	}
	if _, err := sharedaccess.DefaultBehaviorScoringConfig().ApplyUpdates(req.Signals, "", time.Now().UTC()); err != nil {
		writeError(w, http.StatusBadRequest, "bad_scoring_config", err.Error())
		return
	}

	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	actor := strings.TrimSpace(sessionFromContext(ctx).User.ID)
	if actor == "" {
		actor = "system"
	}

	var saved sharedaccess.BehaviorScoringConfig
	var err error
	if cfgStore, ok := s.reader.(store.SharedScoringConfigStore); ok && cfgStore != nil {
		saved, err = cfgStore.SaveSharedScoringConfig(ctx, req.Signals, actor)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "保存共享评分配置失败: "+err.Error())
			return
		}
	} else if s.operations != nil && s.operations.db != nil {
		saved, err = store.SaveSharedScoringConfigWithDB(ctx, s.operations.db, req.Signals, actor)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "保存共享评分配置失败: "+err.Error())
			return
		}
	} else {
		saved, err = s.saveMemorySharedScoringConfig(req.Signals, actor)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_scoring_config", err.Error())
			return
		}
	}

	s.appendAudit(ctx, "shared_access.scoring_config.update", store.SharedScoringConfigSettingKey, "succeeded")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleResetSharedScoringConfig(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithRequestTimeout(r.Context())
	defer cancel()
	actor := strings.TrimSpace(sessionFromContext(ctx).User.ID)
	if actor == "" {
		actor = "system"
	}

	var resetCfg sharedaccess.BehaviorScoringConfig
	var err error
	if cfgStore, ok := s.reader.(store.SharedScoringConfigStore); ok && cfgStore != nil {
		resetCfg, err = cfgStore.ResetSharedScoringConfig(ctx, actor)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "重置共享评分配置失败: "+err.Error())
			return
		}
	} else if s.operations != nil && s.operations.db != nil {
		resetCfg, err = store.ResetSharedScoringConfigWithDB(ctx, s.operations.db, actor)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "shared_scoring_config_unavailable", "重置共享评分配置失败: "+err.Error())
			return
		}
	} else {
		resetCfg = s.resetMemorySharedScoringConfig(actor)
	}

	s.appendAudit(ctx, "shared_access.scoring_config.reset", store.SharedScoringConfigSettingKey, "succeeded")
	writeJSON(w, http.StatusOK, resetCfg)
}

func (s *Server) memoryScoringConfigPath() string {
	if s == nil || strings.TrimSpace(s.shadowDir) == "" {
		return ""
	}
	return filepath.Join(s.shadowDir, "shared_scoring_config.json")
}

func (s *Server) loadMemorySharedScoringConfig() sharedaccess.BehaviorScoringConfig {
	memorySharedScoringMu.Lock()
	defer memorySharedScoringMu.Unlock()
	if cfg, ok := memorySharedScoringState[s]; ok {
		return cfg
	}
	if filePath := s.memoryScoringConfigPath(); filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			var loaded sharedaccess.BehaviorScoringConfig
			if json.Unmarshal(raw, &loaded) == nil {
				cfg := sharedaccess.NormalizeBehaviorScoringConfig(loaded)
				memorySharedScoringState[s] = cfg
				return cfg
			}
		}
	}
	return sharedaccess.DefaultBehaviorScoringConfig()
}

func (s *Server) saveMemorySharedScoringConfig(updates []sharedaccess.BehaviorScoringSignalUpdate, actor string) (sharedaccess.BehaviorScoringConfig, error) {
	memorySharedScoringMu.Lock()
	defer memorySharedScoringMu.Unlock()
	current := sharedaccess.DefaultBehaviorScoringConfig()
	if existing, ok := memorySharedScoringState[s]; ok {
		current = existing
	} else if filePath := s.memoryScoringConfigPath(); filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			var loaded sharedaccess.BehaviorScoringConfig
			if json.Unmarshal(raw, &loaded) == nil {
				current = sharedaccess.NormalizeBehaviorScoringConfig(loaded)
			}
		}
	}
	next, err := current.ApplyUpdates(updates, actor, time.Now().UTC())
	if err != nil {
		return sharedaccess.BehaviorScoringConfig{}, err
	}
	memorySharedScoringState[s] = next
	if filePath := s.memoryScoringConfigPath(); filePath != "" {
		if raw, marshalErr := json.MarshalIndent(next, "", "  "); marshalErr == nil {
			_ = os.MkdirAll(filepath.Dir(filePath), 0o755)
			_ = os.WriteFile(filePath, raw, 0o600)
		}
	}
	return next, nil
}

func (s *Server) resetMemorySharedScoringConfig(actor string) sharedaccess.BehaviorScoringConfig {
	memorySharedScoringMu.Lock()
	defer memorySharedScoringMu.Unlock()
	current := sharedaccess.DefaultBehaviorScoringConfig()
	if existing, ok := memorySharedScoringState[s]; ok {
		current = existing
	}
	next := sharedaccess.ResetBehaviorScoringConfig(current, actor, time.Now().UTC())
	memorySharedScoringState[s] = next
	if filePath := s.memoryScoringConfigPath(); filePath != "" {
		if raw, marshalErr := json.MarshalIndent(next, "", "  "); marshalErr == nil {
			_ = os.MkdirAll(filepath.Dir(filePath), 0o755)
			_ = os.WriteFile(filePath, raw, 0o600)
		}
	}
	return next
}
