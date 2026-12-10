package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/sharedaccess"
	"proxy-sentinel/internal/store"
)

type auditRecordingReader struct {
	store.Reader
	audits []store.AuditLog
}

func (r *auditRecordingReader) AppendAuditLog(_ context.Context, log store.AuditLog) error {
	r.audits = append(r.audits, log)
	return nil
}

func TestSharedScoringConfigReadPermissionsAndAuth(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.auth.enabled = true
	s.auth.sessions["viewer-token"] = authSession{User: localUser{ID: "viewer-1", Role: "viewer"}, CSRFToken: "csrf-v", ExpiresAt: time.Now().Add(time.Hour)}

	// 未登录访问必须被拒绝。
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/scoring-config", nil)
	unauthRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated GET, got %d %s", unauthRec.Code, unauthRec.Body.String())
	}

	// 只读角色拥有 risks:read / policies:read，可读取配置。
	req := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/scoring-config", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "viewer-token"})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer GET, got %d %s", rec.Code, rec.Body.String())
	}
	var cfg sharedaccess.BehaviorScoringConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode response failed: %v", err)
	}
	if len(cfg.Signals) != 7 {
		t.Fatalf("expected 7 scoring signals, got %d", len(cfg.Signals))
	}

	// 验证仅持有 policies:read 或仅持有 risks:read 时均放行，二者均无时拒绝。
	if !sessionAllowsRoutePermission(Session{Permissions: []string{"policies:read"}}, http.MethodGet, "/shared-access/scoring-config", "risks:read") {
		t.Fatal("expected policies:read to allow GET /shared-access/scoring-config")
	}
	if !sessionAllowsRoutePermission(Session{Permissions: []string{"risks:read"}}, http.MethodGet, "/shared-access/scoring-config", "risks:read") {
		t.Fatal("expected risks:read to allow GET /shared-access/scoring-config")
	}
	if sessionAllowsRoutePermission(Session{Permissions: []string{"cases:read"}}, http.MethodGet, "/shared-access/scoring-config", "risks:read") {
		t.Fatal("expected cases:read alone not to allow GET /shared-access/scoring-config")
	}
}

func TestSharedScoringConfigUpdateResetPermissionsReadOnlyAndAudit(t *testing.T) {
	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	auditReader := &auditRecordingReader{Reader: s.reader}
	s.reader = auditReader
	s.auth.enabled = true
	s.auth.sessions["operator-token"] = authSession{User: localUser{ID: "op-1", Role: "operator"}, CSRFToken: "csrf-op", ExpiresAt: time.Now().Add(time.Hour)}
	s.auth.sessions["admin-token"] = authSession{User: localUser{ID: "admin-1", Role: "admin"}, CSRFToken: "csrf-admin", ExpiresAt: time.Now().Add(time.Hour)}

	// operator 缺少 policies:manage 权限，不能修改或重置。
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/v1/shared-access/scoring-config", `{"signals":[{"key":"ttl_path","enabled":false,"weight":0}]}`},
		{http.MethodPost, "/api/v1/shared-access/scoring-config/reset", `{}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "operator-token"})
		req.Header.Set("X-CSRF-Token", "csrf-op")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "policies:manage") {
			t.Fatalf("%s %s expected policies:manage 403, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// admin 在全局 readOnly（观察模式）下允许局部更新并写入审计日志。
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/shared-access/scoring-config", strings.NewReader(`{"signals":[{"key":"ttl_path","enabled":false,"weight":0},{"key":"ua_os","weight":45}]}`))
	putReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "admin-token"})
	putReq.Header.Set("X-CSRF-Token", "csrf-admin")
	putRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("expected 200 in readOnly mode for admin PUT, got %d %s", putRec.Code, putRec.Body.String())
	}
	var updated sharedaccess.BehaviorScoringConfig
	if err := json.Unmarshal(putRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.UpdatedBy != "admin-1" || updated.Version != 2 {
		t.Fatalf("unexpected updated metadata: %+v", updated)
	}
	if sig, _ := updated.Signal("ttl_path"); sig.Enabled || sig.Weight != 0 {
		t.Fatalf("ttl_path not updated: %+v", sig)
	}
	if sig, _ := updated.Signal("ua_os"); !sig.Enabled || sig.Weight != 45 {
		t.Fatalf("ua_os not updated: %+v", sig)
	}

	// 非法参数返回 400。
	badReq := httptest.NewRequest(http.MethodPut, "/api/v1/shared-access/scoring-config", strings.NewReader(`{"signals":[{"key":"ttl_path","weight":150}]}`))
	badReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "admin-token"})
	badReq.Header.Set("X-CSRF-Token", "csrf-admin")
	badRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || !strings.Contains(badRec.Body.String(), "bad_scoring_config") {
		t.Fatalf("expected 400 bad_scoring_config, got %d %s", badRec.Code, badRec.Body.String())
	}

	// admin 在 readOnly 模式下执行重置，恢复默认值并写审计日志。
	resetReq := httptest.NewRequest(http.MethodPost, "/api/v1/shared-access/scoring-config/reset", nil)
	resetReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "admin-token"})
	resetReq.Header.Set("X-CSRF-Token", "csrf-admin")
	resetRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(resetRec, resetReq)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 in readOnly mode for admin reset, got %d %s", resetRec.Code, resetRec.Body.String())
	}
	var resetCfg sharedaccess.BehaviorScoringConfig
	if err := json.Unmarshal(resetRec.Body.Bytes(), &resetCfg); err != nil {
		t.Fatal(err)
	}
	if sig, _ := resetCfg.Signal("ttl_path"); !sig.Enabled || sig.Weight != 35 {
		t.Fatalf("ttl_path not reset: %+v", sig)
	}
	if len(auditReader.audits) != 2 || auditReader.audits[0].Action != "shared_access.scoring_config.update" || auditReader.audits[1].Action != "shared_access.scoring_config.reset" {
		t.Fatalf("unexpected audit records: %+v", auditReader.audits)
	}
}

func TestSharedScoringConfigPersistsToControlPlaneSettingsDB(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer store.InvalidateSharedScoringConfigCacheForDB(db)

	s := NewServer(Options{ShadowDir: t.TempDir(), ReadOnly: true})
	s.operations = &operationsState{db: db}
	s.auth.enabled = true
	s.auth.sessions["admin-token"] = authSession{User: localUser{ID: "admin", Role: "admin"}, CSRFToken: "csrf-admin", ExpiresAt: time.Now().Add(time.Hour)}

	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1`).
		WithArgs(store.SharedScoringConfigSettingKey).
		WillReturnError(sql.ErrNoRows)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/scoring-config", nil)
	getReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "admin-token"})
	getRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET failed: %d %s", getRec.Code, getRec.Body.String())
	}

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1 FOR UPDATE`).
		WithArgs(store.SharedScoringConfigSettingKey).
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(`INSERT INTO control_plane_settings`).
		WithArgs(store.SharedScoringConfigSettingKey, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/shared-access/scoring-config", strings.NewReader(`{"signals":[{"key":"tls_stack","enabled":false,"weight":0}]}`))
	putReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "admin-token"})
	putReq.Header.Set("X-CSRF-Token", "csrf-admin")
	putRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT failed: %d %s", putRec.Code, putRec.Body.String())
	}

	if err = mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
