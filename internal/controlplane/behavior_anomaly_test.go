package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"proxy-sentinel/internal/behavioranomaly"
	"proxy-sentinel/internal/store"
)

type stubBehaviorAnomalyReader struct {
	store.Reader
	batch    behavioranomaly.ObservationBatch
	accounts map[string]string
	err      error
}

func (r *stubBehaviorAnomalyReader) CollectBehaviorAnomalyObservations(_ context.Context, _ behavioranomaly.Config, _ []behavioranomaly.CustomRule) (behavioranomaly.ObservationBatch, error) {
	if r.err != nil {
		return behavioranomaly.ObservationBatch{}, r.err
	}
	return r.batch, nil
}

func (r *stubBehaviorAnomalyReader) LookupBehaviorAnomalyAccount(_ context.Context, ip string, _ time.Time) (string, error) {
	return r.accounts[ip], nil
}

func TestBehaviorAnomalyLifecycleScanReviewAndWhitelist(t *testing.T) {
	shadowDir := t.TempDir()
	authFile := shadowDir + "/auth.json"
	if err := BootstrapAdmin(authFile, "admin", "系统管理员", "long-password-123"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	srv, err := NewServerWithError(Options{
		ShadowDir: shadowDir,
		AuthFile:  authFile,
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()

	now := time.Now().UTC()
	srv.reader = &stubBehaviorAnomalyReader{
		Reader: srv.reader,
		batch: behavioranomaly.ObservationBatch{
			Now: now,
			DomainHits: []behavioranomaly.DomainObservation{
				{SubjectIP: "10.151.135.29", CampusID: "ncu", Domain: "abc.trycloudflare.com", Hits: 8, FirstSeen: now.Add(-time.Hour), LastSeen: now},
				{SubjectIP: "10.202.43.254", CampusID: "ncu", Domain: "missav01.com", Hits: 3, FirstSeen: now.Add(-time.Hour), LastSeen: now},
			},
			PortFanouts: []behavioranomaly.PortObservation{
				{SubjectIP: "10.202.192.165", UniquePorts24h: 14278, Buckets10m: 15349, SamplePorts: []int{35873, 38750}},
			},
		},
		accounts: map[string]string{
			"10.151.135.29":  "20230001",
			"10.202.192.165": "20230002",
		},
	}
	handler := srv.Handler()

	// 登录管理员获取 Cookie + CSRF
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "long-password-123"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var session Session
	_ = json.Unmarshal(loginRec.Body.Bytes(), &session)
	cookies := loginRec.Result().Cookies()
	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if session.CSRFToken != "" {
			req.Header.Set("X-CSRF-Token", session.CSRFToken)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. 触发扫描
	scanRec := doReq(http.MethodPost, "/api/v1/behavior-anomalies/scan", map[string]any{})
	if scanRec.Code != http.StatusOK {
		t.Fatalf("scan expected 200, got %d: %s", scanRec.Code, scanRec.Body.String())
	}
	var run BehaviorAnomalyRun
	_ = json.Unmarshal(scanRec.Body.Bytes(), &run)
	if run.FindingsCount != 3 || run.HighRiskCount < 2 {
		t.Fatalf("unexpected run summary: %+v", run)
	}

	// 2. 总览接口与分页列表接口
	ovRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies/overview", nil)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("overview expected 200, got %d: %s", ovRec.Code, ovRec.Body.String())
	}
	var ov BehaviorAnomalyOverview
	_ = json.Unmarshal(ovRec.Body.Bytes(), &ov)
	if ov.TotalOpen != 3 || ov.AffectedAccounts != 2 {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	listRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?category=c2_tunnel", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list expected 200, got %d", listRec.Code)
	}
	var list BehaviorAnomalyListResponse
	_ = json.Unmarshal(listRec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0].AccountID != "20230001" {
		t.Fatalf("unexpected filtered findings: %+v", list.Items)
	}

	// 3. 研判一键加白 -> 应自动新增白名单规则并将该线索置为 whitelisted
	findingID := list.Items[0].FindingID
	revRec := doReq(http.MethodPost, "/api/v1/behavior-anomalies/"+findingID+"/review", map[string]any{
		"status":        "whitelisted",
		"note":          "教学实验室临时演示隧道",
		"add_whitelist": true,
	})
	if revRec.Code != http.StatusOK {
		t.Fatalf("review expected 200, got %d: %s", revRec.Code, revRec.Body.String())
	}

	// 4. 导入自定义情报域名并查询规则列表
	impRec := doReq(http.MethodPost, "/api/v1/behavior-anomalies/rules/import", map[string]any{
		"rule_type": "intel_domain",
		"category":  "malware_mining",
		"severity":  "critical",
		"label":     "校内情报黑名单",
		"lines":     "bad-c2.example\nmining-test.example,自定义矿池",
	})
	if impRec.Code != http.StatusOK {
		t.Fatalf("import expected 200, got %d: %s", impRec.Code, impRec.Body.String())
	}
	rulesRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies/rules", nil)
	var rulesResp BehaviorAnomalyRulesResponse
	_ = json.Unmarshal(rulesRec.Body.Bytes(), &rulesResp)
	if len(rulesResp.CustomRules) != 3 {
		t.Fatalf("expected 3 custom rules (1 whitelist + 2 imported), got %d", len(rulesResp.CustomRules))
	}

	// 5. 关闭境外受限社媒开关并重扫，应自动清理当日不再命中的未研判线索，同时保留已加白记录
	reader := srv.reader.(*stubBehaviorAnomalyReader)
	reader.batch.DomainHits = append(reader.batch.DomainHits, behavioranomaly.DomainObservation{
		SubjectIP: "10.202.99.88", CampusID: "ncu", Domain: "api.x.com", Hits: 5, FirstSeen: now.Add(-time.Hour), LastSeen: now,
	})
	_ = doReq(http.MethodPost, "/api/v1/behavior-anomalies/scan", map[string]any{})
	withMediaRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?rule_key=restricted_overseas_media", nil)
	var withMedia BehaviorAnomalyListResponse
	_ = json.Unmarshal(withMediaRec.Body.Bytes(), &withMedia)
	if withMedia.Total != 1 {
		t.Fatalf("expected 1 overseas media finding when enabled, got %d", withMedia.Total)
	}

	cfgOff := behavioranomaly.DefaultConfig()
	cfgOff.EnableOverseasMedia = false
	putRec := doReq(http.MethodPut, "/api/v1/behavior-anomalies/config", cfgOff)
	if putRec.Code != http.StatusOK {
		t.Fatalf("put config expected 200, got %d: %s", putRec.Code, putRec.Body.String())
	}
	_ = doReq(http.MethodPost, "/api/v1/behavior-anomalies/scan", map[string]any{})
	withoutMediaRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?rule_key=restricted_overseas_media", nil)
	var withoutMedia BehaviorAnomalyListResponse
	_ = json.Unmarshal(withoutMediaRec.Body.Bytes(), &withoutMedia)
	if withoutMedia.Total != 0 {
		t.Fatalf("expected stale open overseas media finding reconciled to 0 when disabled, got %d", withoutMedia.Total)
	}
	wlRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?status=whitelisted", nil)
	var wlList BehaviorAnomalyListResponse
	_ = json.Unmarshal(wlRec.Body.Bytes(), &wlList)
	if wlList.Total != 1 {
		t.Fatalf("expected whitelisted finding preserved after scan reconciliation, got %d", wlList.Total)
	}

	// 6. ClickHouse 核心采集失败时必须中止扫描并完整保留既有未研判(open)线索，绝不可误清空全表 open 记录
	beforeFailRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?status=open", nil)
	var beforeFail BehaviorAnomalyListResponse
	_ = json.Unmarshal(beforeFailRec.Body.Bytes(), &beforeFail)
	if beforeFail.Total == 0 {
		t.Fatalf("expected at least 1 open finding before simulating collection failure")
	}
	reader.err = errors.New("行为异常采集失败（高熵子域扫描）: Code: 241 MEMORY_LIMIT_EXCEEDED")
	failRun, scanErr := srv.runBehaviorAnomalyScan(context.Background(), "scheduled")
	if scanErr == nil || failRun.Status != "failed" || failRun.ErrorMessage == "" {
		t.Fatalf("expected failed scan run on collection error, got run=%+v err=%v", failRun, scanErr)
	}
	afterFailRec := doReq(http.MethodGet, "/api/v1/behavior-anomalies?status=open", nil)
	var afterFail BehaviorAnomalyListResponse
	_ = json.Unmarshal(afterFailRec.Body.Bytes(), &afterFail)
	if afterFail.Total != beforeFail.Total {
		t.Fatalf("collection failure wiped open findings: before=%d after=%d", beforeFail.Total, afterFail.Total)
	}
}
