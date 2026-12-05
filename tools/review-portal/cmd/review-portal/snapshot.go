package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
)

// SnapshotFile 对应 capture_184_snapshot.py 生成的脱敏快照结构。
type SnapshotFile struct {
	SchemaVersion    string                      `json:"schema_version"`
	CapturedAt       string                      `json:"captured_at"`
	Source           string                      `json:"source"`
	AnonymizedCounts map[string]int              `json:"anonymized_counts"`
	Endpoints        map[string]SnapshotEndpoint `json:"endpoints"`
}

type SnapshotEndpoint struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// SnapshotStore 负责加载快照并为 /api/v1/* 提供只读回放。
type SnapshotStore struct {
	path string

	mu        sync.RWMutex
	meta      SnapshotFile
	exact     map[string]SnapshotEndpoint
	byPath    map[string]SnapshotEndpoint
	loaded    bool
	loadError string
}

func NewSnapshotStore(path string) *SnapshotStore {
	s := &SnapshotStore{
		path:   path,
		exact:  make(map[string]SnapshotEndpoint),
		byPath: make(map[string]SnapshotEndpoint),
	}
	_ = s.Reload()
	return s
}

func (s *SnapshotStore) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path == "" {
		s.loaded = false
		s.loadError = "未指定 snapshot.json 路径"
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		s.loaded = false
		s.loadError = err.Error()
		return err
	}
	var snap SnapshotFile
	if err := json.Unmarshal(raw, &snap); err != nil {
		s.loaded = false
		s.loadError = fmt.Sprintf("解析快照失败: %v", err)
		return err
	}
	exact := make(map[string]SnapshotEndpoint, len(snap.Endpoints))
	byPath := make(map[string]SnapshotEndpoint, len(snap.Endpoints))

	// 稳定遍历以挑选同一路径下信息量最丰富的默认回退快照
	keys := make([]string, 0, len(snap.Endpoints))
	for k := range snap.Endpoints {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		ep := snap.Endpoints[k]
		if ep.Status == 0 {
			ep.Status = http.StatusOK
		}
		exact[normalizeRequestKey(k)] = ep
		basePath := strings.SplitN(k, "?", 2)[0]
		if prev, exists := byPath[basePath]; !exists || len(ep.Body) > len(prev.Body) {
			byPath[basePath] = ep
		}
	}

	s.meta = snap
	s.exact = exact
	s.byPath = byPath
	s.loaded = true
	s.loadError = ""
	return nil
}

func (s *SnapshotStore) MetaInfo() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]any{
		"loaded":            s.loaded,
		"source":            s.meta.Source,
		"captured_at":       s.meta.CapturedAt,
		"endpoints_count":   len(s.exact),
		"anonymized_counts": s.meta.AnonymizedCounts,
		"load_error":        s.loadError,
	}
}

func normalizeRequestKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.RawQuery == "" {
		return u.Path
	}
	q := u.Query()
	// 忽略前端自动附加的缓存破坏参数
	q.Del("_t")
	q.Del("ts")
	encoded := q.Encode()
	if encoded == "" {
		return u.Path
	}
	return u.Path + "?" + encoded
}

// ServeAPI 处理所有 /api/v1/* 请求：动态返回演示会话、回放只读快照、拦截全部写操作。
func (s *SnapshotStore) ServeAPI(auth *AuthManager) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. 动态会话接口：使前端直接进入全菜单只读演示状态，不弹原系统登录页
		if r.URL.Path == "/api/v1/session" && r.Method == http.MethodGet {
			user := auth.CurrentUser(r)
			name := "演示同事"
			id := "demo-reviewer"
			if user != nil {
				name = user.DisplayName
				id = user.Username
			}
			writeJSON(w, http.StatusOK, buildDemoSession(id, name))
			return
		}
		if r.URL.Path == "/api/v1/auth/logout" && r.Method == http.MethodPost {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			return
		}

		// 2. 拦截一切写请求，保护只读演示边界
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "当前为 184 只读演示与标注环境，已拦截写操作。请在右下角点击“开始标注”提交意见。",
			})
			return
		}

		// 3. 快照匹配：精确 query -> 同路径回退 -> 安全空结构兜底
		reqKey := normalizeRequestKey(r.URL.RequestURI())
		s.mu.RLock()
		ep, ok := s.exact[reqKey]
		if !ok {
			ep, ok = s.byPath[r.URL.Path]
		}
		s.mu.RUnlock()

		if ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Review-Snapshot", "hit")
			w.WriteHeader(ep.Status)
			_, _ = w.Write(ep.Body)
			return
		}

		// 未在快照中的边缘接口返回安全空结构，避免前端页面崩溃
		w.Header().Set("X-Review-Snapshot", "fallback-empty")
		writeJSON(w, http.StatusOK, defaultFallbackPayload(r.URL.Path))
	})
}

func defaultFallbackPayload(path string) map[string]any {
	if strings.HasSuffix(path, "/metadata") {
		return map[string]any{"total": 0, "has_more": false}
	}
	if strings.HasSuffix(path, "/position") {
		return map[string]any{"position": 0, "total": 0}
	}
	if strings.HasSuffix(path, "/count") {
		return map[string]any{"count": 0}
	}
	if strings.HasPrefix(path, "/api/v1/router-observations/") {
		return map[string]any{
			"assessment_id":   strings.TrimPrefix(path, "/api/v1/router-observations/"),
			"status":          "candidate",
			"role":            "router",
			"score":           0,
			"evidence":        []any{},
			"score_breakdown": []any{},
			"history":         []any{},
			"conflicts":       []any{},
			"auth_sessions":   []any{},
		}
	}
	return map[string]any{
		"items":    []any{},
		"records":  []any{},
		"evidence": []any{},
		"history":  []any{},
		"total":    0,
		"has_more": false,
	}
}

func buildDemoSession(userID, displayName string) map[string]any {
	return map[string]any{
		"user": map[string]any{
			"id":   userID,
			"name": displayName + "（演示只读）",
		},
		"role": "operator",
		"permissions": []string{
			"policies:read",
			"risks:read",
			"evidence:read",
			"events:read",
			"shadow:read",
			"audit:read",
			"ingest:read",
			"dpi:read",
			"exports:read",
			"cases:read",
			"identity:read",
			"organization:read",
			"actions:read",
			"users:manage",
			"notifications:read",
			"destination-targets:read",
			"behavior-reports:read",
		},
	}
}
