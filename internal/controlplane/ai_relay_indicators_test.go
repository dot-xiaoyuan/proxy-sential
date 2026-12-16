package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/airelay"
	"proxy-sentinel/internal/store"
)

type aiRelayUsageTestReader struct {
	store.Reader
	lastQuery       store.AIRelayUsageQuery
	mu              sync.Mutex
	syncCount       int
	backfillDomains []string
}

func (r *aiRelayUsageTestReader) ListAIRelayUsage(_ context.Context, q store.AIRelayUsageQuery) (store.AIRelayUsagePage, error) {
	r.lastQuery = q
	return store.AIRelayUsagePage{}, nil
}

func (r *aiRelayUsageTestReader) SyncAIRelayMatchView(_ context.Context, _ *airelay.Matcher) error {
	r.mu.Lock()
	r.syncCount++
	r.mu.Unlock()
	return nil
}

func (r *aiRelayUsageTestReader) BackfillAIRelayCustomDomains(_ context.Context, _ *airelay.Matcher, domains []string) error {
	r.mu.Lock()
	r.backfillDomains = append(r.backfillDomains, domains...)
	r.mu.Unlock()
	return nil
}

func TestAIRelayIndicatorsReturnsEmbeddedLibrary(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).handleAIRelayIndicators(w, httptest.NewRequest("GET", "/api/v1/ai-relay/indicators", nil))
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	var body struct {
		Version    string `json:"version"`
		Indicators []struct {
			Domain string `json:"domain"`
			NameZH string `json:"name_zh"`
		} `json:"indicators"`
		OfficialDomains []string `json:"official_domains"`
		Sources         []struct {
			ID string `json:"id"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Version == "" || len(body.Indicators) == 0 || len(body.OfficialDomains) == 0 || len(body.Sources) == 0 {
		t.Fatalf("incomplete embedded library: %+v", body)
	}
	for _, indicator := range body.Indicators {
		if indicator.NameZH == "" {
			t.Errorf("missing Chinese name for %s", indicator.Domain)
		}
	}
}

func TestAIRelayUsagesAllowsClockSkewTolerance(t *testing.T) {
	r := &aiRelayUsageTestReader{}
	s := &Server{reader: r}
	now := time.Now().UTC()

	// 在 5 分钟时钟/网络延迟宽容范围内应放行
	fromOK := now.Add(-7*24*time.Hour - 3*time.Minute).Format(time.RFC3339)
	toOK := now.Add(-3 * time.Minute).Format(time.RFC3339)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/ai-relay/usages?from="+url.QueryEscape(fromOK)+"&to="+url.QueryEscape(toOK), nil)
	s.handleAIRelayUsages(w, req)
	if w.Code != 200 {
		t.Fatalf("expected 200 within 5m tolerance, got %d: %s", w.Code, w.Body.String())
	}

	// 超过 5 分钟宽容范围应拒绝
	fromExpired := now.Add(-7*24*time.Hour - 6*time.Minute).Format(time.RFC3339)
	toExpired := now.Add(-6 * time.Minute).Format(time.RFC3339)
	w = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/ai-relay/usages?from="+url.QueryEscape(fromExpired)+"&to="+url.QueryEscape(toExpired), nil)
	s.handleAIRelayUsages(w, req)
	if w.Code != 400 {
		t.Fatalf("expected 400 beyond 5m tolerance, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAIRelayCustomIndicatorCRUDAndSync(t *testing.T) {
	reader := &aiRelayUsageTestReader{}
	s := NewServer(Options{ShadowDir: t.TempDir()})
	s.reader = reader

	// 1. 新增自定义域名
	payload := `{"domain":"Custom-Relay.Example","name_zh":"校园自建中转","name":"Custom Relay","category":"relay","match_type":"subdomain","confidence":0.85,"note":"巡检发现"}`
	w := httptest.NewRecorder()
	s.handleSaveAIRelayIndicator(w, httptest.NewRequest("POST", "/api/v1/ai-relay/indicators", bytes.NewBufferString(payload)))
	if w.Code != 200 {
		t.Fatalf("save custom indicator status=%d body=%s", w.Code, w.Body.String())
	}
	var saved struct {
		CustomCount int                 `json:"custom_count"`
		Indicators  []airelay.Indicator `json:"indicators"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.CustomCount != 1 {
		t.Fatalf("expected custom_count=1, got %d", saved.CustomCount)
	}
	found := false
	for _, item := range saved.Indicators {
		if item.Domain == "custom-relay.example" && item.Custom && item.NameZH == "校园自建中转" {
			found = true
		}
	}
	if !found {
		t.Fatalf("custom indicator missing from response: %+v", saved)
	}

	// 2. 验证 ListAIRelayUsage 收到合并后的自定义 Matcher
	now := time.Now().UTC()
	w = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/ai-relay/usages?from="+url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339))+"&to="+url.QueryEscape(now.Format(time.RFC3339)), nil)
	s.handleAIRelayUsages(w, req)
	if w.Code != 200 || reader.lastQuery.Matcher == nil {
		t.Fatalf("expected merged matcher in usage query, code=%d matcher=%v", w.Code, reader.lastQuery.Matcher)
	}
	if _, ok := reader.lastQuery.Matcher.Match("api.custom-relay.example"); !ok {
		t.Fatal("merged matcher in usage query failed to match custom domain")
	}

	// 3. 拒绝删除内置域名
	w = httptest.NewRecorder()
	s.handleDeleteAIRelayIndicator(w, httptest.NewRequest("DELETE", "/api/v1/ai-relay/indicators/yunwu.ai", nil), "yunwu.ai")
	if w.Code != 400 {
		t.Fatalf("expected 400 when deleting built-in indicator, got %d", w.Code)
	}

	// 4. 拒绝新增官方供应商域名
	w = httptest.NewRecorder()
	s.handleSaveAIRelayIndicator(w, httptest.NewRequest("POST", "/api/v1/ai-relay/indicators", bytes.NewBufferString(`{"domain":"api.openai.com"}`)))
	if w.Code != 400 {
		t.Fatalf("expected 400 for official domain, got %d", w.Code)
	}

	// 5. 删除自定义域名
	w = httptest.NewRecorder()
	s.handleDeleteAIRelayIndicator(w, httptest.NewRequest("DELETE", "/api/v1/ai-relay/indicators/custom-relay.example", nil), "custom-relay.example")
	if w.Code != 200 {
		t.Fatalf("delete custom indicator status=%d body=%s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.CustomCount != 0 {
		t.Fatalf("expected custom_count=0 after delete, got %d", saved.CustomCount)
	}
	reader.mu.Lock()
	syncCount := reader.syncCount
	reader.mu.Unlock()
	if syncCount < 2 {
		t.Fatalf("expected ClickHouse MV sync on save and delete, got %d", syncCount)
	}
	s.Close()
}

func TestAIRelayCustomIndicatorPostgresForUpdateTransaction(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mock.ExpectBegin()
	mock.ExpectExec(`INSERT INTO control_plane_settings`).
		WithArgs(aiRelayCustomIndicatorsKey).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT setting_value FROM control_plane_settings WHERE setting_key=\$1 FOR UPDATE`).
		WithArgs(aiRelayCustomIndicatorsKey).
		WillReturnRows(sqlmock.NewRows([]string{"setting_value"}).AddRow([]byte(`[]`)))
	mock.ExpectExec(`UPDATE control_plane_settings SET setting_value=\$2::jsonb,updated_at=now\(\) WHERE setting_key=\$1`).
		WithArgs(aiRelayCustomIndicatorsKey, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	s := &Server{
		operations: &operationsState{db: db},
		aiRelay:    &aiRelayState{},
		bgCtx:      context.Background(),
		bgWG:       &sync.WaitGroup{},
	}
	payload := `{"domain":"tx-lock.example","name_zh":"测试中转","name":"TX Lock","category":"relay","match_type":"subdomain","confidence":0.85}`
	w := httptest.NewRecorder()
	s.handleSaveAIRelayIndicator(w, httptest.NewRequest("POST", "/api/v1/ai-relay/indicators", bytes.NewBufferString(payload)))
	if w.Code != 200 {
		t.Fatalf("save with PG tx status=%d body=%s", w.Code, w.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expected FOR UPDATE transaction SQL, err=%v", err)
	}
}
