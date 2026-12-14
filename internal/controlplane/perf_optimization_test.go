package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"proxy-sentinel/internal/store"
)

func TestPostgresSessionCacheHitExpiryAndActiveInvalidation(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	manager, err := newAuthManagerWithDB("", false, "", db)
	if err != nil {
		t.Fatal(err)
	}
	manager.now = func() time.Time { return now }

	token := "test-session-token-1"
	hash := tokenHash(token)
	expires := now.Add(time.Hour)

	// 1. 首次查询查 PG 并写入 8s 短缓存；第 2 次查询命中缓存不再查 PG。
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}).
			AddRow("u-1", "admin", "管理员", "admin", "hash", false, expires, false))

	if session, ok := manager.currentPostgres(token); !ok || session.User.ID != "u-1" {
		t.Fatalf("first lookup failed: ok=%v session=%+v", ok, session)
	}
	if session, ok := manager.currentPostgres(token); !ok || session.User.ID != "u-1" {
		t.Fatalf("cached lookup failed: ok=%v session=%+v", ok, session)
	}

	// 2. 超过 TTL（8s）后自动重新查 PG。
	now = now.Add(postgresSessionCacheTTL + time.Second)
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}).
			AddRow("u-1", "admin", "管理员", "admin", "hash", false, expires, false))
	if session, ok := manager.currentPostgres(token); !ok || session.User.ID != "u-1" {
		t.Fatalf("post-ttl lookup failed: ok=%v session=%+v", ok, session)
	}

	// 3. 登出立即主动失效缓存，下次请求必须重查 PG 且返回未认证（绝不缓存失败）。
	mock.ExpectExec(`DELETE FROM local_auth_sessions WHERE session_hash=\$1`).
		WithArgs(hash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	manager.logout(logoutReq)

	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}))
	if _, ok := manager.currentPostgres(token); ok {
		t.Fatal("logged-out session must be invalidated immediately")
	}

	// 4. 改密/禁用用户提交后立即失效该用户全部会话缓存。
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}).
			AddRow("u-1", "admin", "管理员", "admin", "hash", false, expires, false))
	if _, ok := manager.currentPostgres(token); !ok {
		t.Fatal("expected active session before disable")
	}

	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE local_users SET disabled=\$2,updated_at=now\(\) WHERE user_id=\$1`).
		WithArgs("u-1", true).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`DELETE FROM local_auth_sessions WHERE user_id=\$1`).
		WithArgs("u-1").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT user_id,username,display_name,role,disabled FROM local_users WHERE user_id=\$1`).
		WithArgs("u-1").
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "disabled"}).AddRow("u-1", "admin", "管理员", "admin", true))
	mock.ExpectCommit()

	if _, err := manager.updateUser(context.Background(), "u-1", "disable", userMutation{}); err != nil {
		t.Fatalf("disable user err=%v", err)
	}
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}))
	if _, ok := manager.currentPostgres(token); ok {
		t.Fatal("disabled user's cached session must be invalidated immediately")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceInventoryPageCacheRespectsBudgetAndNeverCachesErrors(t *testing.T) {
	c := newDeviceInventoryPageCache(5 * time.Second)

	// 1. 错误绝不缓存，下次调用重新加载。
	attempts := 0
	_, err := c.getMode(context.Background(), "k1", false, func(loadCtx context.Context) (store.DeviceInventoryListPage, error) {
		attempts++
		deadline, ok := loadCtx.Deadline()
		if !ok {
			t.Fatal("loadCtx must carry a deadline")
		}
		if remaining := time.Until(deadline); remaining > deviceInventoryLoadTimeout+200*time.Millisecond {
			t.Fatalf("loadCtx budget=%v exceeded 10s limit", remaining)
		}
		return store.DeviceInventoryListPage{}, errors.New("db timeout")
	})
	if err == nil {
		t.Fatal("expected error from failing loader")
	}
	page, err := c.getMode(context.Background(), "k1", false, func(context.Context) (store.DeviceInventoryListPage, error) {
		attempts++
		return store.DeviceInventoryListPage{Page: store.Page{Total: 7}}, nil
	})
	if err != nil || page.Page.Total != 7 || attempts != 2 {
		t.Fatalf("error must not be cached: page=%+v err=%v attempts=%d", page, err, attempts)
	}

	// 2. 外层传入更短 deadline 时，loadCtx 必须继承更短预算而非拉长至 10s/15s。
	shortCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.getMode(shortCtx, "k2", false, func(loadCtx context.Context) (store.DeviceInventoryListPage, error) {
		deadline, ok := loadCtx.Deadline()
		if !ok || time.Until(deadline) > 2500*time.Millisecond {
			t.Fatalf("loadCtx ignored shorter caller budget: %v", time.Until(deadline))
		}
		return store.DeviceInventoryListPage{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnrichDeviceInventorySkipsDiscoveryTableInStreamMode(t *testing.T) {
	t.Setenv("PROXY_SENTINEL_DISCOVERY_CURRENT_SOURCE", "stream")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &Server{
		operations: &operationsState{db: db},
		readDB:     db,
	}
	page := &store.DeviceInventoryListPage{
		Items: []store.DeviceInventoryListItem{{EndpointID: "mac:aa:bb:cc:dd:ee:ff", PrimaryMAC: "aa:bb:cc:dd:ee:ff"}},
	}
	s.enrichDeviceInventory(context.Background(), page)
	// stream 模式下不应发起任何 discovery.Summaries SQL 查询。
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityIngestLoadBatchStatusUsesIndexedFastPathAndCache(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	state := &identityIngestState{batches: map[string]IdentityIngestBatch{}, db: db}
	latest := time.Date(2026, 12, 11, 11, 30, 0, 0, time.UTC)

	// 1. 大表路径（reltuples >= 10000）：使用索引首条 + 部分索引 + 估算，绝不执行全表扫描。
	mock.ExpectQuery(`SELECT received_at FROM identity_ingest_batches ORDER BY received_at DESC LIMIT 1`).
		WillReturnRows(sqlmock.NewRows([]string{"received_at"}).AddRow(latest))
	mock.ExpectQuery(`SELECT count\(\*\) FILTER \(WHERE status='failed'\), count\(\*\) FROM identity_ingest_batches WHERE status <> 'completed'`).
		WillReturnRows(sqlmock.NewRows([]string{"failed", "non_completed"}).AddRow(3, 5))
	mock.ExpectQuery(`SELECT COALESCE\(\(SELECT reltuples::bigint FROM pg_class`).
		WillReturnRows(sqlmock.NewRows([]string{"reltuples"}).AddRow(int64(1323457)))

	completed, failed, lastSeen, err := state.loadBatchStatus(context.Background(), db, false)
	if err != nil {
		t.Fatalf("loadBatchStatus large table err=%v", err)
	}
	if completed != 1323452 || failed != 3 || lastSeen != latest.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected large table stats: completed=%d failed=%d last=%s", completed, failed, lastSeen)
	}

	// 2. 缓存有效期内（30s）命中缓存不查库。
	c2, f2, l2, err := state.loadBatchStatus(context.Background(), db, false)
	if err != nil || c2 != completed || f2 != failed || l2 != lastSeen {
		t.Fatalf("cached status mismatch: %d %d %s %v", c2, f2, l2, err)
	}

	// 3. refresh=true 穿透缓存；小表（reltuples < 10000）走精确 count。
	mock.ExpectQuery(`SELECT received_at FROM identity_ingest_batches ORDER BY received_at DESC LIMIT 1`).
		WillReturnRows(sqlmock.NewRows([]string{"received_at"}).AddRow(latest))
	mock.ExpectQuery(`SELECT count\(\*\) FILTER \(WHERE status='failed'\), count\(\*\) FROM identity_ingest_batches WHERE status <> 'completed'`).
		WillReturnRows(sqlmock.NewRows([]string{"failed", "non_completed"}).AddRow(1, 2))
	mock.ExpectQuery(`SELECT COALESCE\(\(SELECT reltuples::bigint FROM pg_class`).
		WillReturnRows(sqlmock.NewRows([]string{"reltuples"}).AddRow(int64(42)))
	mock.ExpectQuery(`SELECT count\(\*\) FROM identity_ingest_batches WHERE status='completed'`).
		WillReturnRows(sqlmock.NewRows([]string{"completed"}).AddRow(40))

	c3, f3, _, err := state.loadBatchStatus(context.Background(), db, true)
	if err != nil || c3 != 40 || f3 != 1 {
		t.Fatalf("small table exact status failed: completed=%d failed=%d err=%v", c3, f3, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedAccessSummaryUsesStatisticsCacheAndRefreshBypass(t *testing.T) {
	for _, path := range []string{
		"/shared-access/observations/summary",
		"/router-observations/summary",
		"/policy-decisions/shared-trend",
	} {
		if !isStatisticsRoute(path) {
			t.Fatalf("%s must be routed through statisticsCache", path)
		}
		if got := statisticsRefreshInterval(path); got != sharedSummaryRefreshAfter {
			t.Fatalf("%s refresh interval = %v, want %v", path, got, sharedSummaryRefreshAfter)
		}
	}
	cache := newStatisticsCache()
	calls := 0
	dispatch := func(w http.ResponseWriter, r *http.Request, _ string) {
		calls++
		writeJSON(w, http.StatusOK, map[string]any{"outlets": calls, "window": r.URL.Query().Get("window")})
	}

	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/observations/summary?window=today", nil)
		cache.serve(w, req, "/shared-access/observations/summary", dispatch)
		if w.Code != http.StatusOK {
			t.Fatalf("call %d status=%d body=%s", i, w.Code, w.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("expected 1 backend call with cache hit, got %d", calls)
	}

	// refresh=true 穿透缓存并刷新为最新值。
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/shared-access/observations/summary?window=today&refresh=true", nil)
	cache.serve(w, req, "/shared-access/observations/summary", dispatch)
	if w.Code != http.StatusOK || calls != 2 {
		t.Fatalf("expected refresh=true to bypass cache: status=%d calls=%d", w.Code, calls)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil || int(payload["outlets"].(float64)) != 2 {
		t.Fatalf("unexpected refreshed payload: %s", w.Body.String())
	}
}

func TestObserveLongOnlineUsesGoComputedCutoffWithoutPGIntervalSubtraction(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 11, 11, 0, 0, 0, time.UTC)
	since8d := now.Add(-8 * 24 * time.Hour)
	since7d := now.Add(-7 * 24 * time.Hour)

	mock.ExpectQuery(`SELECT cursor_value FROM violation_worker_state`).
		WithArgs("online7").
		WillReturnRows(sqlmock.NewRows([]string{"cursor_value"}))
	mock.ExpectQuery(`SELECT DISTINCT account_id FROM account_sessions`).
		WithArgs("").
		WillReturnRows(sqlmock.NewRows([]string{"account_id"}).AddRow("stu-1001"))
	mock.ExpectExec(`INSERT INTO violation_worker_state`).
		WithArgs("online7", "stu-1001").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT session_id,started_at,COALESCE\(ended_at,\$2\) FROM account_sessions\s+WHERE account_id=\$1 AND COALESCE\(ended_at,\$2\)>=\$3`).
		WithArgs("stu-1001", now, since8d).
		WillReturnRows(sqlmock.NewRows([]string{"session_id", "started_at", "ended_at"}).
			AddRow("sess-1", now.Add(-8*24*time.Hour), now))
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM violation_observations WHERE kind='拟核实提醒' AND target=\$1 AND observed_at>\$2\)`).
		WithArgs("stu-1001", since7d).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	s := &Server{operations: &operationsState{db: db}}
	s.observeLongOnline(context.Background(), now)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresSessionCachePreventsStaleWritebackAfterConcurrentInvalidation(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 11, 12, 10, 0, 0, time.UTC)
	manager, err := newAuthManagerWithDB("", false, "", db)
	if err != nil {
		t.Fatal(err)
	}
	manager.now = func() time.Time { return now }

	token := "concurrent-token-1"
	hash := tokenHash(token)
	expires := now.Add(time.Hour)

	// 模拟请求 A 正在执行 PG 查询期间，请求 B 完成了登出失效操作。
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillDelayFor(60 * time.Millisecond).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}).
			AddRow("u-race", "admin", "管理员", "admin", "hash", false, expires, false))
	mock.ExpectExec(`DELETE FROM local_auth_sessions WHERE session_hash=\$1`).
		WithArgs(hash).
		WillReturnResult(sqlmock.NewResult(0, 1))

	doneA := make(chan bool, 1)
	go func() {
		_, ok := manager.currentPostgres(token)
		doneA <- ok
	}()

	time.Sleep(20 * time.Millisecond)
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	manager.logout(logoutReq)

	if ok := <-doneA; !ok {
		t.Fatal("in-flight request A should complete with its DB result")
	}

	// 验证请求 A 绝未将已登出会话回写进缓存：紧接着的请求 C 必须查 PG 并被拒绝。
	mock.ExpectQuery(`SELECT u\.user_id,u\.username,u\.display_name,u\.role,u\.password_hash,u\.disabled,s\.expires_at`).
		WithArgs(hash).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled", "expires_at", "touch_due"}))
	if _, ok := manager.currentPostgres(token); ok {
		t.Fatal("stale in-flight read must not write back revoked session after concurrent logout")
	}

	// 验证 OIDC loginExternal 变更角色提交后立即失效该用户的旧会话缓存。
	oldToken := "oidc-old-token"
	oldHash := tokenHash(oldToken)
	manager.mu.Lock()
	manager.pgSessionCache[oldHash] = cachedPostgresSession{
		session:   authSession{User: localUser{ID: "oidc-u1", Role: "admin"}, ExpiresAt: expires},
		expiresAt: now.Add(postgresSessionCacheTTL),
	}
	manager.mu.Unlock()

	mock.ExpectBegin()
	mock.ExpectQuery(`INSERT INTO local_users`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "username", "display_name", "role", "password_hash", "disabled"}).
			AddRow("oidc-u1", "oidc-u1", "测试用户", "viewer", "external-auth-disabled", false))
	mock.ExpectExec(`INSERT INTO local_auth_sessions`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	if _, _, err := manager.loginExternal(context.Background(), "https://idp.example", "sub-1", "测试用户", "viewer"); err != nil {
		t.Fatalf("loginExternal err=%v", err)
	}
	manager.mu.Lock()
	_, stillCached := manager.pgSessionCache[oldHash]
	manager.mu.Unlock()
	if stillCached {
		t.Fatal("loginExternal must invalidate existing cached sessions for the updated user")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
