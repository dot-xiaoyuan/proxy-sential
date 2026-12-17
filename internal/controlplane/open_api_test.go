package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/store"
)

type fakeOpenAPIReader struct {
	store.Reader
	onlineIPs          []store.OnlineIPItem
	assessments        []evidence.RouterAssessment
	accountAssessments map[string][]evidence.RouterAssessment
	lastRouterQuery    store.RouterQuery
	onlineErr          error
	routerErr          error
	routerCalls        int
	mu                 sync.Mutex
}

func (f *fakeOpenAPIReader) ListOnlineIPs(_ context.Context, query store.OnlineIPQuery) (store.OnlineIPListResponse, error) {
	if f.onlineErr != nil {
		return store.OnlineIPListResponse{}, f.onlineErr
	}
	items := make([]store.OnlineIPItem, 0, len(f.onlineIPs))
	qLower := strings.ToLower(strings.TrimSpace(query.Q))
	counts := store.OnlineIPCounts{}
	for _, it := range f.onlineIPs {
		counts.TotalIPs++
		if it.IPFamily == "ipv6" {
			counts.IPv6IPs++
		} else {
			counts.IPv4IPs++
		}
		switch it.RiskStatus {
		case "confirmed":
			counts.Confirmed++
		case "suspected":
			counts.Suspected++
		default:
			counts.Normal++
		}
		if query.RiskScope != "" && query.RiskScope != "all" && it.RiskStatus != query.RiskScope {
			continue
		}
		if qLower != "" {
			blob := strings.ToLower(it.IP + " " + it.AccountID + " " + it.MAC + " " + it.Brand + " " + it.Model + " " + it.RouterBrand + " " + it.RouterModel)
			if !strings.Contains(blob, qLower) {
				continue
			}
		}
		items = append(items, it)
	}
	page := query.Page
	if page <= 0 {
		page = 1
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	}
	start := (page - 1) * limit
	if start > len(items) {
		start = len(items)
	}
	end := start + limit
	if end > len(items) {
		end = len(items)
	}
	return store.OnlineIPListResponse{
		AsOf:              "2026-12-15T12:00:00Z",
		IdentityConnected: true,
		Counts:            counts,
		Items:             items[start:end],
		Page: store.OnlineAccountPage{
			Page:    page,
			Limit:   limit,
			Total:   len(items),
			HasMore: end < len(items),
		},
	}, nil
}

func (f *fakeOpenAPIReader) ListRouterObservations(_ context.Context, query store.RouterQuery) (store.RouterAssessmentPage, error) {
	f.mu.Lock()
	f.routerCalls++
	f.lastRouterQuery = query
	routerErr := f.routerErr
	f.mu.Unlock()
	if routerErr != nil {
		return store.RouterAssessmentPage{}, routerErr
	}
	if acct := strings.TrimSpace(query.AccountID); acct != "" {
		if mapped, ok := f.accountAssessments[acct]; ok {
			return store.RouterAssessmentPage{
				Items: append([]evidence.RouterAssessment(nil), mapped...),
				Page:  store.RouterAssessmentPageInfo{Limit: query.Limit, Total: len(mapped)},
			}, nil
		}
		out := make([]evidence.RouterAssessment, 0, len(f.assessments))
		for _, a := range f.assessments {
			for _, b := range a.AuthBindings {
				if strings.EqualFold(strings.TrimSpace(b.AccountID), acct) {
					out = append(out, a)
					break
				}
			}
		}
		return store.RouterAssessmentPage{
			Items: out,
			Page:  store.RouterAssessmentPageInfo{Limit: query.Limit, Total: len(out)},
		}, nil
	}
	out := make([]evidence.RouterAssessment, 0, len(f.assessments))
	for _, a := range f.assessments {
		if query.IP != "" && !strings.EqualFold(a.IP, query.IP) {
			continue
		}
		if query.Keyword != "" {
			kw := strings.ToLower(query.Keyword)
			matched := strings.Contains(strings.ToLower(a.IP+" "+a.MAC+" "+a.Brand+" "+a.Model), kw)
			if !matched {
				continue
			}
		}
		out = append(out, a)
	}
	return store.RouterAssessmentPage{
		Items: out,
		Page:  store.RouterAssessmentPageInfo{Limit: query.Limit, Total: len(out)},
	}, nil
}

func (f *fakeOpenAPIReader) GetRouterObservation(_ context.Context, id string) (store.RouterObservationDetail, bool, error) {
	for _, a := range f.assessments {
		if a.AssessmentID == id {
			return store.RouterObservationDetail{RouterAssessment: a, Current: true}, true, nil
		}
	}
	return store.RouterObservationDetail{}, false, nil
}

func newTestOpenAPIServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	dir := t.TempDir()
	authMgr, err := newAuthManager("", false, "")
	if err != nil {
		t.Fatalf("newAuthManager: %v", err)
	}
	authMgr.enabled = true
	tokenMgr := newAPITokenManager(nil, filepath.Join(dir, "api-tokens.json"))

	nowStr := time.Now().UTC().Format(time.RFC3339)
	reader := &fakeOpenAPIReader{
		onlineIPs: []store.OnlineIPItem{
			{
				IP:              "10.133.3.149",
				IPFamily:        "ipv4",
				AccountID:       "416100260049",
				CampusID:        "ncu-main",
				EndpointID:      "mac:9c:47:82:fa:15:fa",
				MAC:             "9c:47:82:fa:15:fa",
				VLAN:            "3391",
				NASIP:           "10.0.0.1",
				DeviceType:      "router",
				Brand:           "TP-Link",
				Model:           "TL-XDR3010",
				ConfidenceScore: 0.88,
				IsRouter:        true,
				RouterStatus:    "confirmed",
				RouterBrand:     "TP-Link",
				RouterModel:     "TL-XDR3010",
				RiskStatus:      "confirmed",
				RiskReason:      "命中路由器协议指纹与 OUI 特征",
				StartedAt:       nowStr,
				LastSeen:        nowStr,
			},
			{
				IP:              "10.133.4.55",
				IPFamily:        "ipv4",
				AccountID:       "202600001111",
				CampusID:        "ncu-main",
				EndpointID:      "mac:aa:bb:cc:dd:ee:01",
				MAC:             "aa:bb:cc:dd:ee:01",
				DeviceType:      "phone",
				Brand:           "Apple",
				Model:           "iPhone",
				ConfidenceScore: 0.90,
				IsRouter:        false,
				RiskStatus:      "normal",
				StartedAt:       nowStr,
				LastSeen:        nowStr,
			},
			{
				IP:              "10.133.5.88",
				IPFamily:        "ipv4",
				AccountID:       "202600002222",
				CampusID:        "ncu-main",
				EndpointID:      "mac:aa:bb:cc:dd:ee:02",
				MAC:             "aa:bb:cc:dd:ee:02",
				DeviceType:      "phone",
				Brand:           "Xiaomi",
				ConfidenceScore: 0.85,
				IsRouter:        false,
				RiskStatus:      "confirmed",
				SharedOutcome:   "confirmed",
				RiskReason:      "检测到多类终端并发 TTL 特征（热点共享）",
				StartedAt:       nowStr,
				LastSeen:        nowStr,
			},
		},
		assessments: []evidence.RouterAssessment{
			{
				AssessmentID:    "ra-reassigned-ip",
				EndpointID:      "mac:11:22:33:44:55:66",
				IP:              "10.133.4.55",
				MAC:             "11:22:33:44:55:66",
				Brand:           "Huawei",
				Model:           "AX3 Pro",
				Status:          "confirmed",
				ConfirmedRouter: true,
				Confidence:      92,
				Sources:         []string{"dhcp", "ssdp"},
				FirstSeen:       nowStr,
				LastSeen:        nowStr,
				AuthBindings:    []evidence.RouterAuthBinding{{AccountID: "old-user-9999"}},
			},
			{
				AssessmentID:    "ra-offline-ip",
				EndpointID:      "mac:77:88:99:aa:bb:cc",
				IP:              "10.133.9.200",
				MAC:             "77:88:99:aa:bb:cc",
				Brand:           "Xiaomi",
				Model:           "BE3600",
				Status:          "confirmed",
				ConfirmedRouter: true,
				Confidence:      90,
				Sources:         []string{"mdns", "dhcp"},
				FirstSeen:       nowStr,
				LastSeen:        nowStr,
				AuthBindings:    []evidence.RouterAuthBinding{{AccountID: "offline-user-88"}},
			},
		},
	}

	s := &Server{
		auth:       authMgr,
		apiTokens:  tokenMgr,
		operations: &operationsState{},
		reader:     reader,
		readOnly:   true, // 确认只读模式下开放查询与 MCP 仍可正常工作
	}

	openTok, err := tokenMgr.Create(context.Background(), APITokenCreateRequest{
		Name:   "校内网管只读查询",
		Scopes: []string{apiTokenScopeOpenAPIRead},
	}, "admin")
	if err != nil {
		t.Fatalf("create open token: %v", err)
	}
	mcpTok, err := tokenMgr.Create(context.Background(), APITokenCreateRequest{
		Name:   "AI 助手 MCP",
		Scopes: []string{apiTokenScopeMCPRead},
	}, "admin")
	if err != nil {
		t.Fatalf("create mcp token: %v", err)
	}
	return s, openTok.PlainToken, mcpTok.PlainToken
}

func TestAPITokenScopeIsolationAndRevocation(t *testing.T) {
	s, openToken, mcpToken := newTestOpenAPIServer(t)

	// 1. open-api:read Token 可以访问 /api/v1/open/*（支持 Bearer 与 X-API-Key）
	req := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149", nil)
	req.Header.Set("Authorization", "Bearer "+openToken)
	rec := httptest.NewRecorder()
	s.serveAPI(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("open token GET /open/router-status/by-ip got %d: %s", rec.Code, rec.Body.String())
	}

	reqKey := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149", nil)
	reqKey.Header.Set("X-API-Key", openToken)
	recKey := httptest.NewRecorder()
	s.serveAPI(recKey, reqKey)
	if recKey.Code != http.StatusOK {
		t.Fatalf("X-API-Key GET /open/router-status/by-ip got %d: %s", recKey.Code, recKey.Body.String())
	}

	// 2. open-api:read Token 禁止越权访问 /api/v1/mcp、/api/v1/users、/api/v1/api-tokens
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{http.MethodGet, "/api/v1/users", ""},
		{http.MethodGet, "/api/v1/api-tokens", ""},
		{http.MethodGet, "/api/v1/policies", ""},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+openToken)
		w := httptest.NewRecorder()
		s.serveAPI(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("open token %s %s expected 403, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 3. mcp:read Token 可以访问 /api/v1/mcp（无需 CSRF），但禁止访问 /api/v1/open/* 与 /api/v1/users
	mcpReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	mcpReq.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpRec := httptest.NewRecorder()
	s.serveAPI(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp token POST /mcp got %d: %s", mcpRec.Code, mcpRec.Body.String())
	}

	mcpBlocked := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149", nil)
	mcpBlocked.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpBlockedRec := httptest.NewRecorder()
	s.serveAPI(mcpBlockedRec, mcpBlocked)
	if mcpBlockedRec.Code != http.StatusForbidden {
		t.Fatalf("mcp token GET /open/* expected 403, got %d", mcpBlockedRec.Code)
	}

	// 4. 吊销后立即返回 401
	list, err := s.apiTokens.List(context.Background())
	if err != nil || len(list) == 0 {
		t.Fatalf("list api tokens: %v", err)
	}
	var openID string
	for _, tok := range list {
		if len(tok.Scopes) == 1 && tok.Scopes[0] == apiTokenScopeOpenAPIRead {
			openID = tok.TokenID
		}
	}
	if _, found, err := s.apiTokens.Revoke(context.Background(), openID, "admin"); err != nil || !found {
		t.Fatalf("revoke token: found=%v err=%v", found, err)
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+openToken)
	revokedRec := httptest.NewRecorder()
	s.serveAPI(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token expected 401, got %d: %s", revokedRec.Code, revokedRec.Body.String())
	}
}

func TestOpenAPIRouterAndSharedVerdictSemantics(t *testing.T) {
	s, openToken, _ := newTestOpenAPIServer(t)

	// 1. 当前在线确认路由器
	r1 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149&days=7", nil)
	r1.Header.Set("Authorization", "Bearer "+openToken)
	w1 := httptest.NewRecorder()
	s.serveAPI(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w1.Code, w1.Body.String())
	}
	var resp1 OpenIPRouterStatusResponse
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp1.RouterVerdict != "confirmed" || resp1.SharedProxyVerdict != "none" || resp1.VerdictScope != "current" || !resp1.Current.Online || resp1.Current.Confidence != 88 {
		t.Fatalf("unexpected router ip verdict: %+v", resp1)
	}

	// 2. 动态 IP 复用防误判：当前在线是正常手机用户 202600001111，但历史上 old-user-9999 在该 IP 用过路由器
	r2 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.4.55&days=7", nil)
	r2.Header.Set("Authorization", "Bearer "+openToken)
	w2 := httptest.NewRecorder()
	s.serveAPI(w2, r2)
	var resp2 OpenIPRouterStatusResponse
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp2.RouterVerdict != "none" || resp2.VerdictScope != "none" {
		t.Fatalf("dynamic IP reassigned to clean user should keep top-level verdict=none, got %+v", resp2)
	}
	if resp2.History.RouterVerdict != "confirmed" || len(resp2.History.Records) != 1 || resp2.History.Records[0].MatchesCurrentAccount == nil || *resp2.History.Records[0].MatchesCurrentAccount {
		t.Fatalf("expected historical record flagged matches_current_account=false, got %+v", resp2.History)
	}

	// 3. 热点共享代理（非路由器）：router_verdict=none, shared_proxy_verdict=confirmed
	r3 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.5.88", nil)
	r3.Header.Set("Authorization", "Bearer "+openToken)
	w3 := httptest.NewRecorder()
	s.serveAPI(w3, r3)
	var resp3 OpenIPRouterStatusResponse
	_ = json.Unmarshal(w3.Body.Bytes(), &resp3)
	if resp3.RouterVerdict != "none" || resp3.SharedProxyVerdict != "confirmed" {
		t.Fatalf("hotspot should separate router=none and shared=confirmed, got %+v", resp3)
	}

	// 4. 当前离线但历史确认使用路由器
	r4 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.9.200", nil)
	r4.Header.Set("Authorization", "Bearer "+openToken)
	w4 := httptest.NewRecorder()
	s.serveAPI(w4, r4)
	var resp4 OpenIPRouterStatusResponse
	_ = json.Unmarshal(w4.Body.Bytes(), &resp4)
	if resp4.Current.Online || resp4.RouterVerdict != "confirmed" || resp4.VerdictScope != "history" {
		t.Fatalf("offline historical router verdict mismatch: %+v", resp4)
	}

	// 5. 按账号查询 + 批量查询 + 路由器名单拉取
	r5 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-account?account_id=416100260049", nil)
	r5.Header.Set("Authorization", "Bearer "+openToken)
	w5 := httptest.NewRecorder()
	s.serveAPI(w5, r5)
	var acctResp OpenAccountRouterStatusResponse
	_ = json.Unmarshal(w5.Body.Bytes(), &acctResp)
	if !acctResp.Online || acctResp.RouterVerdict != "confirmed" || acctResp.OnlineDeviceCount != 1 {
		t.Fatalf("account router status mismatch: %+v", acctResp)
	}

	rBatch := httptest.NewRequest(http.MethodPost, "/api/v1/open/router-status/batch", strings.NewReader(`{"ips":["10.133.3.149","10.133.5.88"],"account_ids":["offline-user-88"],"days":7}`))
	rBatch.Header.Set("Authorization", "Bearer "+openToken)
	wBatch := httptest.NewRecorder()
	s.serveAPI(wBatch, rBatch)
	if wBatch.Code != http.StatusOK {
		t.Fatalf("batch status=%d body=%s", wBatch.Code, wBatch.Body.String())
	}
	var batchResp OpenBatchRouterStatusResponse
	_ = json.Unmarshal(wBatch.Body.Bytes(), &batchResp)
	if len(batchResp.IPs) != 2 || len(batchResp.Accounts) != 1 || batchResp.Accounts[0].RouterVerdict != "confirmed" {
		t.Fatalf("batch response mismatch: %+v", batchResp)
	}

	rList := httptest.NewRequest(http.MethodGet, "/api/v1/open/routers?category=router&online_only=false", nil)
	rList.Header.Set("Authorization", "Bearer "+openToken)
	wList := httptest.NewRecorder()
	s.serveAPI(wList, rList)
	var listResp OpenRouterListResponse
	_ = json.Unmarshal(wList.Body.Bytes(), &listResp)
	if listResp.Page.Total < 2 || listResp.Counts.RouterConfirmed < 2 {
		t.Fatalf("routers list mismatch: %+v", listResp)
	}
}

func TestStreamableHTTPMCPToolsCall(t *testing.T) {
	s, _, mcpToken := newTestOpenAPIServer(t)

	// 1. initialize 返回协议版本和 Mcp-Session-Id
	initReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1.0"}}}`))
	initReq.Header.Set("Authorization", "Bearer "+mcpToken)
	initRec := httptest.NewRecorder()
	s.serveAPI(initRec, initReq)
	if initRec.Code != http.StatusOK || initRec.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize failed: code=%d session=%q body=%s", initRec.Code, initRec.Header().Get("Mcp-Session-Id"), initRec.Body.String())
	}

	// 2. tools/call 支持强类型参数（整数 days、布尔 online_only、数组 ips）
	callReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_ip_router_status","arguments":{"ip":"10.133.3.149","days":14}}}`))
	callReq.Header.Set("Authorization", "Bearer "+mcpToken)
	callRec := httptest.NewRecorder()
	s.serveAPI(callRec, callReq)
	if callRec.Code != http.StatusOK || !strings.Contains(callRec.Body.String(), `"router_verdict":"confirmed"`) {
		t.Fatalf("tools/call check_ip_router_status failed: %d %s", callRec.Code, callRec.Body.String())
	}

	batchCall := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_router_devices","arguments":{"category":"router","online_only":false,"limit":10}}}`))
	batchCall.Header.Set("Authorization", "Bearer "+mcpToken)
	batchRec := httptest.NewRecorder()
	s.serveAPI(batchRec, batchCall)
	if batchRec.Code != http.StatusOK || !strings.Contains(batchRec.Body.String(), `"TL-XDR3010"`) {
		t.Fatalf("tools/call list_router_devices failed: %d %s", batchRec.Code, batchRec.Body.String())
	}

	// 3. DELETE 会话返回 204，GET 返回 405
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer "+mcpToken)
	delRec := httptest.NewRecorder()
	s.serveAPI(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /mcp expected 204, got %d", delRec.Code)
	}
}

func TestOpenAPIDocsDownloadAndAssetSync(t *testing.T) {
	guideBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "api", "open-api-and-mcp-guide.md"))
	if err != nil {
		t.Fatalf("read guide doc: %v", err)
	}
	if string(guideBytes) != embeddedOpenAPIGuideMarkdown {
		t.Fatalf("embedded open-api-and-mcp-guide.md is out of sync with docs/api/open-api-and-mcp-guide.md")
	}
	yamlBytes, err := os.ReadFile(filepath.Join("..", "..", "schemas", "open-api-v1.openapi.yaml"))
	if err != nil {
		t.Fatalf("read open-api yaml: %v", err)
	}
	if string(yamlBytes) != embeddedOpenAPISpecYAML {
		t.Fatalf("embedded open-api-v1.openapi.yaml is out of sync with schemas/open-api-v1.openapi.yaml")
	}

	s, openToken, _ := newTestOpenAPIServer(t)
	req := httptest.NewRequest(http.MethodGet, "http://222.204.3.184:8088/api/v1/open/docs/guide.md", nil)
	req.Host = "222.204.3.184:8088"
	req.Header.Set("Authorization", "Bearer "+openToken)
	rec := httptest.NewRecorder()
	s.serveAPI(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "http://222.204.3.184:8088/api/v1/mcp") {
		t.Fatalf("guide download unexpected: code=%d body_len=%d", rec.Code, rec.Body.Len())
	}

	reqYaml := httptest.NewRequest(http.MethodGet, "http://222.204.3.184:8088/api/v1/open/docs/openapi.yaml", nil)
	reqYaml.Host = "222.204.3.184:8088"
	reqYaml.Header.Set("Authorization", "Bearer "+openToken)
	recYaml := httptest.NewRecorder()
	s.serveAPI(recYaml, reqYaml)
	if recYaml.Code != http.StatusOK || !strings.Contains(recYaml.Body.String(), "http://222.204.3.184:8088/api/v1") {
		t.Fatalf("openapi yaml download unexpected: code=%d", recYaml.Code)
	}
}

func TestOpenAPIFastModeBooleansRateLimitAndCallLogs(t *testing.T) {
	s, openToken, mcpToken := newTestOpenAPIServer(t)
	s.apiTokens.rateLimitRPM = 3

	// 1. include_history=false 跳过历史查询，并返回 n8n 友好布尔字段
	reqFast := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.4.55&include_history=false", nil)
	reqFast.Header.Set("Authorization", "Bearer "+openToken)
	recFast := httptest.NewRecorder()
	s.serveAPI(recFast, reqFast)
	if recFast.Code != http.StatusOK {
		t.Fatalf("fast mode status=%d body=%s", recFast.Code, recFast.Body.String())
	}
	var fastResp OpenIPRouterStatusResponse
	if err := json.Unmarshal(recFast.Body.Bytes(), &fastResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if fastResp.Query.IncludeHistory || fastResp.History.RecordCount != 0 || fastResp.UsingRouter {
		t.Fatalf("expected fast mode with 0 history and using_router=false, got %+v", fastResp)
	}

	// 2. 确认路由器返回 using_router=true, suspected_router=true
	reqRouter := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.3.149&include_history=false", nil)
	reqRouter.Header.Set("Authorization", "Bearer "+openToken)
	recRouter := httptest.NewRecorder()
	s.serveAPI(recRouter, reqRouter)
	var routerResp OpenIPRouterStatusResponse
	_ = json.Unmarshal(recRouter.Body.Bytes(), &routerResp)
	if !routerResp.UsingRouter || !routerResp.SuspectedRouter || routerResp.UsingSharedProxy {
		t.Fatalf("expected using_router=true, got %+v", routerResp)
	}

	// 3. 第 3 次请求通过，第 4 次触发 429 限流并带 Retry-After
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.5.88&include_history=false", nil)
	req3.Header.Set("Authorization", "Bearer "+openToken)
	rec3 := httptest.NewRecorder()
	s.serveAPI(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("3rd request expected 200, got %d", rec3.Code)
	}

	req4 := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.5.88&include_history=false", nil)
	req4.Header.Set("Authorization", "Bearer "+openToken)
	rec4 := httptest.NewRecorder()
	s.serveAPI(rec4, req4)
	if rec4.Code != http.StatusTooManyRequests || rec4.Header().Get("Retry-After") == "" {
		t.Fatalf("4th request expected 429 with Retry-After, got code=%d retry=%q", rec4.Code, rec4.Header().Get("Retry-After"))
	}

	// 4. MCP 调用也会记录 tool_name 到调用流水
	mcpReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"check_ip_router_status","arguments":{"ip":"10.133.3.149"}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpRec := httptest.NewRecorder()
	s.serveAPI(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp call status=%d", mcpRec.Code)
	}

	logs, err := s.apiTokens.ListCallLogs(context.Background(), "", 20)
	if err != nil || len(logs) < 5 {
		t.Fatalf("expected >=5 call logs, got len=%d err=%v", len(logs), err)
	}
	if logs[0].ToolName != "check_ip_router_status" || logs[1].StatusCode != http.StatusTooManyRequests {
		t.Fatalf("unexpected call log entries: %+v", logs[:2])
	}
}

func TestClassifyOnlineIPVerdictsHandlesCandidateAndRouterPending(t *testing.T) {
	cases := []struct {
		name           string
		item           store.OnlineIPItem
		wantRouter     string
		wantShared     string
		wantEvContains string
	}{
		{
			name: "手机疑似共享 candidate 不被吞掉",
			item: store.OnlineIPItem{
				IP:            "10.133.10.1",
				DeviceType:    "phone",
				RiskStatus:    "suspected",
				SharedOutcome: "candidate",
				RiskReason:    "疑似共享",
			},
			wantRouter:     openVerdictNone,
			wantShared:     openVerdictSuspected,
			wantEvContains: "疑似共享",
		},
		{
			name: "已确认路由器同时命中 candidate 共享时不得吞掉 sharedVerdict",
			item: store.OnlineIPItem{
				IP:              "10.133.10.2",
				DeviceType:      "router",
				IsRouter:        true,
				RouterStatus:    "confirmed",
				RouterBrand:     "TP-Link",
				RouterModel:     "TL-XDR3010",
				ConfidenceScore: 0.95,
				RiskStatus:      "router",
				SharedOutcome:   "candidate",
			},
			wantRouter: openVerdictConfirmed,
			wantShared: openVerdictSuspected,
		},
		{
			name: "待复核路由 router_pending（无 router_assessments）视为疑似路由器与疑似共享",
			item: store.OnlineIPItem{
				IP:            "10.133.10.3",
				DeviceType:    "unknown",
				IsRouter:      false,
				RiskStatus:    "router",
				SharedOutcome: "router_pending",
				RiskReason:    "待复核路由",
			},
			wantRouter:     openVerdictSuspected,
			wantShared:     openVerdictSuspected,
			wantEvContains: "待复核路由",
		},
		{
			name: "已确认路由器叠加 router_pending 保持路由器 confirmed 且共享 suspected",
			item: store.OnlineIPItem{
				IP:              "10.133.10.4",
				DeviceType:      "router",
				IsRouter:        true,
				RouterStatus:    "confirmed",
				ConfidenceScore: 0.95,
				RiskStatus:      "router",
				SharedOutcome:   "router_pending",
			},
			wantRouter: openVerdictConfirmed,
			wantShared: openVerdictSuspected,
		},
		{
			name: "白名单豁免 exempt 保持 none",
			item: store.OnlineIPItem{
				IP:            "10.133.10.5",
				DeviceType:    "phone",
				RiskStatus:    "exempt",
				SharedOutcome: "exempt",
			},
			wantRouter: openVerdictNone,
			wantShared: openVerdictNone,
		},
		{
			name: "confirmed + authenticated_router 即使 router_assessments 滞后也输出双 confirmed",
			item: store.OnlineIPItem{
				IP:            "210.35.150.93",
				DeviceType:    "router",
				RouterStatus:  "candidate",
				RiskStatus:    "confirmed",
				SharedOutcome: "confirmed",
				SharedBasis:   "authenticated_router",
				RiskReason:    "确认路由器共享",
			},
			wantRouter:     openVerdictConfirmed,
			wantShared:     openVerdictConfirmed,
			wantEvContains: "确认路由器共享",
		},
		{
			name: "confirmed + persistent_router_oui_nat 输出路由器 confirmed 与共享 confirmed",
			item: store.OnlineIPItem{
				IP:            "10.186.4.6",
				DeviceType:    "router",
				IsRouter:      true,
				RiskStatus:    "confirmed",
				SharedOutcome: "confirmed",
				SharedBasis:   "persistent_router_oui_nat",
				RiskReason:    "确认路由器共享",
			},
			wantRouter:     openVerdictConfirmed,
			wantShared:     openVerdictConfirmed,
			wantEvContains: "确认路由器共享",
		},
		{
			name: "confirmed + persistent_cross_ttl_nat 仅确认共享代理不虚报硬件路由器",
			item: store.OnlineIPItem{
				IP:            "222.204.16.46",
				DeviceType:    "",
				IsRouter:      false,
				RiskStatus:    "confirmed",
				SharedOutcome: "confirmed",
				SharedBasis:   "persistent_cross_ttl_nat",
				RiskReason:    "确认共享上网",
			},
			wantRouter:     openVerdictNone,
			wantShared:     openVerdictConfirmed,
			wantEvContains: "确认共享上网",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routerVerdict, sharedVerdict, _, _, ev := classifyOnlineIPVerdicts(tc.item)
			if routerVerdict != tc.wantRouter || sharedVerdict != tc.wantShared {
				t.Fatalf("got (router=%q, shared=%q), want (router=%q, shared=%q)", routerVerdict, sharedVerdict, tc.wantRouter, tc.wantShared)
			}
			if tc.wantEvContains != "" && !strings.Contains(strings.Join(ev, " "), tc.wantEvContains) {
				t.Fatalf("expected evidence containing %q, got %v", tc.wantEvContains, ev)
			}
		})
	}
}

func TestAssessmentToHistoricalRecordSupportsLikelyAndRouterPendingSharedSummary(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   string
	}{
		{"confirmed", openVerdictConfirmed},
		{"likely", openVerdictSuspected},
		{"candidate", openVerdictSuspected},
		{"router_pending", openVerdictSuspected},
	} {
		rec := assessmentToHistoricalRecord(evidence.RouterAssessment{
			AssessmentID: "ra-" + tc.status,
			IP:           "10.133.11.1",
			Status:       "likely",
			SharedSummary: &evidence.RouterSharedSummary{
				Status: tc.status,
			},
		}, "", false)
		if rec.SharedProxyVerdict != tc.want {
			t.Fatalf("SharedSummary.Status=%q got %q want %q", tc.status, rec.SharedProxyVerdict, tc.want)
		}
	}
}

func TestFetchHistoricalSharedObservationsMatchesRealPostgresSchema(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	since := now.Add(-7 * 24 * time.Hour)
	cols := []string{
		"observation_id", "ip", "account_id",
		"outcome", "basis", "reason", "observed_at",
	}

	forbidBigTableMatcher := sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(func(expected, actual string) error {
		if strings.Contains(actual, "shared_behavior_observations") {
			return errors.New("开放查询历史共享记录严禁 JOIN 或扫描 32GB 的 shared_behavior_observations 巨表")
		}
		return sqlmock.QueryMatcherRegexp.Match(expected, actual)
	}))

	t.Run("按 IP 查询单表直查 shared_access_findings 命中部分索引", func(t *testing.T) {
		db, mock, err := sqlmock.New(forbidBigTableMatcher)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		mock.ExpectQuery(`(?s)SELECT f\.observation_id,\s*COALESCE\(host\(f\.ip\), ''\),\s*COALESCE\(f\.account_id, ''\),\s*COALESCE\(f\.outcome, ''\),\s*COALESCE\(f\.basis, ''\),\s*COALESCE\(f\.reason, ''\),\s*f\.observed_at\s*FROM shared_access_findings f\s*WHERE f\.ip = \$1::inet\s*AND f\.observed_at >= \$2\s*AND f\.outcome IN \('confirmed', 'candidate', 'router_pending'\)\s*ORDER BY f\.observed_at DESC, f\.observation_id DESC\s*LIMIT 20`).
			WithArgs("10.133.20.1", since).
			WillReturnRows(sqlmock.NewRows(cols).
				AddRow("obs-ip-1", "10.133.20.1", "acct-1", "candidate", "ieee1905_association", "多端并发 TTL", now.Add(-time.Hour)).
				AddRow("obs-ip-2", "10.133.20.1", "acct-2", "router_pending", "", "待复核路由器共享", now.Add(-3*time.Hour)))

		s := &Server{readDB: db}
		records, qErr := s.fetchHistoricalSharedObservations(context.Background(), "10.133.20.1", "", since, "acct-1", true)
		if qErr != nil {
			t.Fatalf("unexpected error: %v", qErr)
		}
		if len(records) != 2 {
			t.Fatalf("expected 2 records, got %+v", records)
		}
		if records[0].SharedProxyVerdict != openVerdictSuspected || records[0].RouterVerdict != openVerdictNone || records[0].Confidence != 60 || records[0].MatchesCurrentAccount == nil || !*records[0].MatchesCurrentAccount {
			t.Fatalf("unexpected candidate ip record: %+v", records[0])
		}
		if records[1].SharedProxyVerdict != openVerdictSuspected || records[1].RouterVerdict != openVerdictSuspected || records[1].Confidence != 75 || records[1].MatchesCurrentAccount == nil || *records[1].MatchesCurrentAccount {
			t.Fatalf("unexpected router_pending ip record: %+v", records[1])
		}
		if !strings.Contains(strings.Join(records[1].EvidenceSummary, " "), "待复核路由器共享") {
			t.Fatalf("expected reason in evidence summary, got %v", records[1].EvidenceSummary)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("按账号查询单表直查 shared_access_findings 命中部分索引", func(t *testing.T) {
		db, mock, err := sqlmock.New(forbidBigTableMatcher)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		mock.ExpectQuery(`(?s)SELECT f\.observation_id,\s*COALESCE\(host\(f\.ip\), ''\),\s*COALESCE\(f\.account_id, ''\),\s*COALESCE\(f\.outcome, ''\),\s*COALESCE\(f\.basis, ''\),\s*COALESCE\(f\.reason, ''\),\s*f\.observed_at\s*FROM shared_access_findings f\s*WHERE f\.account_id <> ''\s*AND f\.account_id = \$1\s*AND f\.observed_at >= \$2\s*AND f\.outcome IN \('confirmed', 'candidate', 'router_pending'\)\s*ORDER BY f\.observed_at DESC, f\.observation_id DESC\s*LIMIT 30`).
			WithArgs("202600008888", since).
			WillReturnRows(sqlmock.NewRows(cols).
				AddRow("obs-acct-1", "10.133.21.9", "202600008888", "confirmed", "authenticated_router", "认证出口命中路由器共享", now.Add(-5*time.Hour)).
				AddRow("obs-acct-2", "10.133.21.10", "202600008888", "candidate", "ttl_path", "", now.Add(-10*time.Hour)))

		s := &Server{readDB: db}
		records, qErr := s.fetchHistoricalSharedObservations(context.Background(), "", "202600008888", since, "202600008888", false)
		if qErr != nil {
			t.Fatalf("unexpected error: %v", qErr)
		}
		if len(records) != 2 {
			t.Fatalf("expected 2 records, got %+v", records)
		}
		if records[0].RouterVerdict != openVerdictConfirmed || records[0].SharedProxyVerdict != openVerdictConfirmed || records[0].Confidence != 90 {
			t.Fatalf("unexpected confirmed account record: %+v", records[0])
		}
		if records[1].RouterVerdict != openVerdictNone || records[1].SharedProxyVerdict != openVerdictSuspected || records[1].Confidence != 60 {
			t.Fatalf("unexpected candidate account record: %+v", records[1])
		}
		if !strings.Contains(strings.Join(records[0].EvidenceSummary, " "), "authenticated_router") || !strings.Contains(strings.Join(records[0].EvidenceSummary, " "), "认证出口命中路由器共享") {
			t.Fatalf("unexpected evidence summary: %v", records[0].EvidenceSummary)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("数据库报错返回错误而非静默吞错", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		mock.ExpectQuery(`FROM shared_access_findings f`).
			WithArgs("202600007777", since).
			WillReturnError(errors.New("simulated db error"))

		s := &Server{readDB: db}
		if _, qErr := s.fetchHistoricalSharedObservations(context.Background(), "", "202600007777", since, "202600007777", false); qErr == nil {
			t.Fatal("expected query error to be returned")
		}
	})
}

func TestOpenAPIAccountHistoryRouterAndSharedWithoutCurrentAuthBindings(t *testing.T) {
	s, openToken, _ := newTestOpenAPIServer(t)
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	// 1. 按 IP 查历史路由也应携带 IncludeExpired=true，避免漏掉 24h TTL 外但在窗口内的历史记录。
	reader := s.reader.(*fakeOpenAPIReader)
	ipReq := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.133.9.200&days=7", nil)
	ipReq.Header.Set("Authorization", "Bearer "+openToken)
	ipRec := httptest.NewRecorder()
	s.serveAPI(ipRec, ipReq)
	if ipRec.Code != http.StatusOK || !reader.lastRouterQuery.IncludeExpired || !reader.lastRouterQuery.SkipEndpointLibraries || !reader.lastRouterQuery.SkipSharedSummary || reader.lastRouterQuery.SkipAuthBindings {
		t.Fatalf("by-ip history query should set IncludeExpired=true, SkipEndpointLibraries=true, SkipSharedSummary=true, SkipAuthBindings=false, code=%d query=%+v", ipRec.Code, reader.lastRouterQuery)
	}

	// 2. 离线账号历史路由评估：AuthBindings 为空，通过 AccountID 精确查询命中。
	reader.accountAssessments = map[string][]evidence.RouterAssessment{
		"offline-hist-router-acct": {
			{
				AssessmentID:    "ra-offline-no-live-binding",
				EndpointID:      "mac:9c:47:82:fa:15:fb",
				IP:              "10.133.99.88",
				MAC:             "9c:47:82:fa:15:fb",
				Brand:           "Huawei",
				Model:           "AX6",
				Status:          "confirmed",
				ConfirmedRouter: true,
				Confidence:      94,
				Sources:         []string{"dhcp", "ssdp"},
				FirstSeen:       now.Add(-48 * time.Hour).Format(time.RFC3339),
				LastSeen:        nowStr,
				AuthBindings:    nil,
			},
		},
		"202600001111": {
			{
				AssessmentID:    "ra-online-acct-expired-hist",
				EndpointID:      "mac:aa:bb:cc:dd:ee:01",
				IP:              "10.133.4.55",
				MAC:             "aa:bb:cc:dd:ee:01",
				Brand:           "Xiaomi",
				Model:           "AX3000",
				Status:          "confirmed",
				ConfirmedRouter: true,
				Confidence:      91,
				Sources:         []string{"dhcp", "ssdp"},
				FirstSeen:       now.Add(-72 * time.Hour).Format(time.RFC3339),
				LastSeen:        now.Add(-36 * time.Hour).Format(time.RFC3339),
				AuthBindings:    nil,
			},
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-account?account_id=offline-hist-router-acct&days=7", nil)
	req.Header.Set("Authorization", "Bearer "+openToken)
	rec := httptest.NewRecorder()
	s.serveAPI(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp OpenAccountRouterStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if reader.lastRouterQuery.AccountID != "offline-hist-router-acct" || reader.lastRouterQuery.Keyword != "" || !reader.lastRouterQuery.IncludeExpired ||
		!reader.lastRouterQuery.SkipAuthBindings || !reader.lastRouterQuery.SkipEndpointLibraries || !reader.lastRouterQuery.SkipSharedSummary {
		t.Fatalf("expected AccountID query with IncludeExpired=true, empty Keyword and all Skip* flags, got %+v", reader.lastRouterQuery)
	}
	if resp.Online || !resp.UsingRouter || resp.RouterVerdict != openVerdictConfirmed || resp.VerdictScope != "history" {
		t.Fatalf("expected historical confirmed router verdict, got %+v", resp)
	}
	if resp.History.RecordCount != 1 || resp.History.Records[0].AccountID != "offline-hist-router-acct" || resp.History.Records[0].Brand != "Huawei" {
		t.Fatalf("unexpected history records: %+v", resp.History)
	}

	// 3. 在线账号查历史路由评估：透传 SeedEndpoints/SeedMACs，且无 AuthBindings 的历史评估同步标记 MatchesCurrentAccount=true。
	onlineReq := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-account?account_id=202600001111&days=7", nil)
	onlineReq.Header.Set("Authorization", "Bearer "+openToken)
	onlineRec := httptest.NewRecorder()
	s.serveAPI(onlineRec, onlineReq)
	if onlineRec.Code != http.StatusOK {
		t.Fatalf("online account status=%d body=%s", onlineRec.Code, onlineRec.Body.String())
	}
	var onlineResp OpenAccountRouterStatusResponse
	if err := json.Unmarshal(onlineRec.Body.Bytes(), &onlineResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(reader.lastRouterQuery.SeedMACs) != 1 || reader.lastRouterQuery.SeedMACs[0] != "aa:bb:cc:dd:ee:01" ||
		len(reader.lastRouterQuery.SeedEndpoints) != 1 || reader.lastRouterQuery.SeedEndpoints[0] != "mac:aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected SeedEndpoints/SeedMACs propagated from online devices, got %+v", reader.lastRouterQuery)
	}
	if !onlineResp.Online || onlineResp.History.RecordCount != 1 || onlineResp.History.Records[0].MatchesCurrentAccount == nil || !*onlineResp.History.Records[0].MatchesCurrentAccount {
		t.Fatalf("expected MatchesCurrentAccount=true on online account historical router record, got %+v", onlineResp.History)
	}
}

func TestAPITokenSecurityCacheReadDBAndGracefulClose(t *testing.T) {
	writeDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer writeDB.Close()
	readDB, readMock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer readDB.Close()

	mgr := newAPITokenManagerWithReadDB(writeDB, readDB, "")
	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	// 1. 随机无效密钥绝不写入 m.cache，防止未认证请求无限撑爆内存 OOM。
	for i := 0; i < 12; i++ {
		raw := fmt.Sprintf("ps_live_invalid_%06d", i)
		readMock.ExpectQuery(`FROM api_tokens\s+WHERE token_hash = \$1`).
			WithArgs(hashAPIToken(raw)).
			WillReturnError(errors.New("sql: no rows in result set"))
		if _, ok := mgr.Verify(context.Background(), raw, "10.0.0.9"); ok {
			t.Fatalf("invalid token %s unexpectedly accepted", raw)
		}
	}
	mgr.mu.RLock()
	cacheLen := len(mgr.cache)
	mgr.mu.RUnlock()
	if cacheLen != 0 {
		t.Fatalf("expected 0 cached entries for invalid tokens, got %d", cacheLen)
	}

	// 2. DB 瞬时超时/错误绝不把合法 Token 写入 5s 负缓存；DB 恢复后立即验证通过并走 readDB。
	validRaw := "ps_live_valid_token_for_read_pool_test"
	validHash := hashAPIToken(validRaw)
	readMock.ExpectQuery(`FROM api_tokens\s+WHERE token_hash = \$1`).
		WithArgs(validHash).
		WillReturnError(context.DeadlineExceeded)
	if _, ok := mgr.Verify(context.Background(), validRaw, "10.0.0.10"); ok {
		t.Fatal("expected Verify to fail on DB timeout")
	}

	cols := []string{
		"token_id", "name", "description", "token_prefix", "token_hash", "scopes",
		"created_by", "created_at", "expires_at", "revoked_at", "revoked_by",
		"last_used_at", "last_used_ip", "total_requests", "error_requests",
	}
	readMock.ExpectQuery(`FROM api_tokens\s+WHERE token_hash = \$1`).
		WithArgs(validHash).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			"tok_read_1", "n8n", "", "ps_live_valid...", validHash, []byte(`["open-api:read"]`),
			"admin", now.Add(-time.Hour), nil, nil, "", nil, "", int64(0), int64(0),
		))
	rec, ok := mgr.Verify(context.Background(), validRaw, "10.0.0.10")
	if !ok || rec.TokenID != "tok_read_1" {
		t.Fatalf("expected immediate recovery after transient DB error, ok=%v rec=%+v", ok, rec)
	}
	if err := readMock.ExpectationsWereMet(); err != nil {
		t.Fatalf("readDB expectations: %v", err)
	}

	// 3. 吊销代次防 TOCTOU：查询开始后若 invalidateCacheLocked 推进 cacheGen，回写不会污染缓存。
	mgr.mu.Lock()
	mgr.invalidateCacheLocked(validHash)
	genBefore := mgr.cacheGen
	mgr.mu.Unlock()
	if genBefore == 0 {
		t.Fatal("expected cacheGen to increment on invalidation")
	}

	// 4. 优雅关闭后再次 RecordCall 不 panic 且后台写协程正常退出。
	mgr.close()
	mgr.close()
	mgr.RecordCall(APITokenCallLog{TokenID: "tok_read_1", Endpoint: "/open/routers", StatusCode: 200})
}

func TestOpenAPIShortPrefixExactLookupNoTruncationAndError503(t *testing.T) {
	s, openToken, mcpToken := newTestOpenAPIServer(t)
	reader := s.reader.(*fakeOpenAPIReader)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	// 构造 60 条短前缀冲突 IP（10.1.1.1xx）与 60 条短前缀冲突账号（202301xxxx），目标放在最后一位（超过旧 Limit 20/50）。
	for i := 100; i < 160; i++ {
		reader.onlineIPs = append(reader.onlineIPs, store.OnlineIPItem{
			IP:         fmt.Sprintf("10.1.1.%d", i),
			IPFamily:   "ipv4",
			AccountID:  fmt.Sprintf("202301%04d", i),
			EndpointID: fmt.Sprintf("mac:00:11:22:33:44:%02x", i%256),
			MAC:        fmt.Sprintf("00:11:22:33:44:%02x", i%256),
			RiskStatus: "normal",
			StartedAt:  nowStr,
			LastSeen:   nowStr,
		})
	}
	reader.onlineIPs = append(reader.onlineIPs, store.OnlineIPItem{
		IP:              "10.1.1.1",
		IPFamily:        "ipv4",
		AccountID:       "202301",
		EndpointID:      "mac:aa:11:22:33:44:99",
		MAC:             "aa:11:22:33:44:99",
		DeviceType:      "router",
		IsRouter:        true,
		RouterStatus:    "confirmed",
		RouterBrand:     "TP-Link",
		ConfidenceScore: 0.92,
		RiskStatus:      "confirmed",
		SharedOutcome:   "confirmed",
		SharedBasis:     "persistent_router_oui_nat",
		StartedAt:       nowStr,
		LastSeen:        nowStr,
	})

	// 1. 短前缀 IP 精确查询不被前 20 条截断漏判
	reqIP := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.1.1.1&include_history=false", nil)
	reqIP.Header.Set("Authorization", "Bearer "+openToken)
	recIP := httptest.NewRecorder()
	s.serveAPI(recIP, reqIP)
	if recIP.Code != http.StatusOK {
		t.Fatalf("by-ip short prefix got %d: %s", recIP.Code, recIP.Body.String())
	}
	var ipResp OpenIPRouterStatusResponse
	if err := json.Unmarshal(recIP.Body.Bytes(), &ipResp); err != nil {
		t.Fatal(err)
	}
	if !ipResp.Current.Online || !ipResp.UsingRouter || ipResp.Current.AccountID != "202301" {
		t.Fatalf("short prefix IP truncated or misclassified: %+v", ipResp)
	}

	// 2. 短前缀账号精确查询不被前 50 条截断漏判
	reqAcct := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-account?account_id=202301&include_history=false", nil)
	reqAcct.Header.Set("Authorization", "Bearer "+openToken)
	recAcct := httptest.NewRecorder()
	s.serveAPI(recAcct, reqAcct)
	if recAcct.Code != http.StatusOK {
		t.Fatalf("by-account short prefix got %d: %s", recAcct.Code, recAcct.Body.String())
	}
	var acctResp OpenAccountRouterStatusResponse
	if err := json.Unmarshal(recAcct.Body.Bytes(), &acctResp); err != nil {
		t.Fatal(err)
	}
	if !acctResp.Online || acctResp.OnlineDeviceCount != 1 || !acctResp.UsingRouter {
		t.Fatalf("short prefix account truncated or misclassified: %+v", acctResp)
	}

	// 3. MCP batch_check_router_status 支持去重和 include_history=false（不触发 ListRouterObservations）
	reader.mu.Lock()
	reader.routerCalls = 0
	reader.mu.Unlock()
	mcpBatch := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"batch_check_router_status","arguments":{"ips":["10.1.1.1","10.1.1.1"],"account_ids":["202301","202301"],"include_history":false}}}`))
	mcpBatch.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpRec := httptest.NewRecorder()
	s.serveAPI(mcpRec, mcpBatch)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp batch got %d: %s", mcpRec.Code, mcpRec.Body.String())
	}
	var mcpPayload struct {
		Result struct {
			IsError           bool                          `json:"isError"`
			StructuredContent OpenBatchRouterStatusResponse `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &mcpPayload); err != nil {
		t.Fatal(err)
	}
	if mcpPayload.Result.IsError || len(mcpPayload.Result.StructuredContent.IPs) != 1 || len(mcpPayload.Result.StructuredContent.Accounts) != 1 {
		t.Fatalf("expected deduped 1 ip and 1 account without error, got %+v", mcpPayload.Result)
	}
	reader.mu.Lock()
	callsAfterFastBatch := reader.routerCalls
	reader.mu.Unlock()
	if callsAfterFastBatch != 0 {
		t.Fatalf("expected 0 router history queries when include_history=false, got %d", callsAfterFastBatch)
	}

	// 4. 底层查询超时/报错不再静默返回假 200，必须返回 503 / MCP isError=true
	reader.routerErr = context.DeadlineExceeded
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/open/router-status/by-ip?ip=10.1.1.1&days=7", ""},
		{http.MethodGet, "/api/v1/open/router-status/by-account?account_id=202301&days=7", ""},
		{http.MethodPost, "/api/v1/open/router-status/batch", `{"ips":["10.1.1.1"],"days":7}`},
		{http.MethodGet, "/api/v1/open/routers?online_only=false", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+openToken)
		w := httptest.NewRecorder()
		s.serveAPI(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s expected 503 on timeout instead of fake 200, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	mcpErrReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"check_ip_router_status","arguments":{"ip":"10.1.1.1","days":7}}}`))
	mcpErrReq.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpErrRec := httptest.NewRecorder()
	s.serveAPI(mcpErrRec, mcpErrReq)
	var mcpErrPayload struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpErrRec.Body.Bytes(), &mcpErrPayload); err != nil || !mcpErrPayload.Result.IsError {
		t.Fatalf("expected MCP isError=true on backend timeout, got %s", mcpErrRec.Body.String())
	}
}

func TestOpenAPIAccountDualStackMergesPhysicalDevice(t *testing.T) {
	s, openToken, mcpToken := newTestOpenAPIServer(t)
	reader := s.reader.(*fakeOpenAPIReader)

	earlier := "2026-12-17T08:00:00Z"
	later := "2026-12-17T08:30:00Z"

	// 场景 1：现场账号 402700240073 单台手机双栈在线（IPv6 在前、IPv4 在后，MAC 格式大小写/横杠不同）
	reader.onlineIPs = append(reader.onlineIPs,
		store.OnlineIPItem{
			IP:              "240c:c901:2:ce32:60c4:76ff:fe00:d6",
			IPFamily:        "ipv6",
			AccountID:       "402700240073",
			CampusID:        "ncu-main",
			EndpointID:      "mac:62:c4:76:00:00:d6",
			MAC:             "62-C4-76-00-00-D6",
			VLAN:            "",
			NASIP:           "10.0.0.2",
			DeviceType:      "unknown",
			ConfidenceScore: 0.65,
			RiskStatus:      "normal",
			StartedAt:       later,
			LastSeen:        later,
		},
		store.OnlineIPItem{
			IP:              "10.202.65.154",
			IPFamily:        "ipv4",
			AccountID:       "402700240073",
			CampusID:        "ncu-main",
			EndpointID:      "mac:62:c4:76:00:00:d6",
			MAC:             "62:c4:76:00:00:d6",
			VLAN:            "3210",
			NASIP:           "10.0.0.2",
			DeviceType:      "phone",
			Brand:           "Apple",
			Model:           "iPhone 15",
			ConfidenceScore: 0.88,
			RiskStatus:      "normal",
			StartedAt:       earlier,
			LastSeen:        earlier,
		},
		// 场景 2：同 MAC 双栈在线，其中 IPv6 为疑似共享，IPv4 为已确认路由器且含重叠证据
		store.OnlineIPItem{
			IP:              "240c:c901:2:ce32:aa:bb:cc:dd",
			IPFamily:        "ipv6",
			AccountID:       "402700249999",
			CampusID:        "ncu-main",
			EndpointID:      "mac:aa:bb:cc:11:22:33",
			MAC:             "",
			VLAN:            "3399",
			DeviceType:      "unknown",
			ConfidenceScore: 0.72,
			RiskStatus:      "suspected",
			SharedOutcome:   "candidate",
			RiskReason:      "共享特征：并发多端特征",
			StartedAt:       earlier,
			LastSeen:        earlier,
		},
		store.OnlineIPItem{
			IP:              "10.202.66.10",
			IPFamily:        "ipv4",
			AccountID:       "402700249999",
			CampusID:        "ncu-main",
			EndpointID:      "mac:aa:bb:cc:11:22:33",
			MAC:             "aa:bb:cc:11:22:33",
			NASIP:           "10.0.0.9",
			DeviceType:      "router",
			Brand:           "TP-Link",
			Model:           "TL-XDR5430",
			ConfidenceScore: 0.94,
			IsRouter:        true,
			RouterStatus:    "confirmed",
			RouterBrand:     "TP-Link",
			RouterModel:     "TL-XDR5430",
			RiskStatus:      "confirmed",
			SharedOutcome:   "confirmed",
			RiskReason:      "命中路由器协议指纹与 OUI 特征",
			StartedAt:       later,
			LastSeen:        later,
		},
	)

	// 1. GET /api/v1/open/router-status/by-account 验证普通双栈手机合并为 1 台设备
	reqPhone := httptest.NewRequest(http.MethodGet, "/api/v1/open/router-status/by-account?account_id=402700240073&include_history=false", nil)
	reqPhone.Header.Set("Authorization", "Bearer "+openToken)
	recPhone := httptest.NewRecorder()
	s.serveAPI(recPhone, reqPhone)
	if recPhone.Code != http.StatusOK {
		t.Fatalf("by-account dual-stack phone got %d: %s", recPhone.Code, recPhone.Body.String())
	}
	var phoneResp OpenAccountRouterStatusResponse
	if err := json.Unmarshal(recPhone.Body.Bytes(), &phoneResp); err != nil {
		t.Fatal(err)
	}
	if !phoneResp.Online || phoneResp.OnlineDeviceCount != 1 || len(phoneResp.OnlineDevices) != 1 {
		t.Fatalf("expected 1 merged device for 402700240073, got count=%d len=%d resp=%+v", phoneResp.OnlineDeviceCount, len(phoneResp.OnlineDevices), phoneResp)
	}
	if !strings.Contains(phoneResp.Summary, "1 台设备") {
		t.Fatalf("expected summary to mention 1 台设备, got %q", phoneResp.Summary)
	}
	dev := phoneResp.OnlineDevices[0]
	if dev.IP != "10.202.65.154" || dev.IPFamily != "ipv4" {
		t.Fatalf("expected primary ip to prefer ipv4, got ip=%q family=%q", dev.IP, dev.IPFamily)
	}
	if dev.IPv4 != "10.202.65.154" || dev.IPv6 != "240c:c901:2:ce32:60c4:76ff:fe00:d6" {
		t.Fatalf("expected both ipv4 and ipv6 populated, got ipv4=%q ipv6=%q", dev.IPv4, dev.IPv6)
	}
	if len(dev.IPs) != 2 || dev.IPs[0] != "10.202.65.154" || dev.IPs[1] != "240c:c901:2:ce32:60c4:76ff:fe00:d6" {
		t.Fatalf("unexpected merged ips: %+v", dev.IPs)
	}
	if dev.DeviceType != "phone" || dev.Brand != "Apple" || dev.Model != "iPhone 15" || dev.VLAN != "3210" || dev.NASIP != "10.0.0.2" {
		t.Fatalf("expected non-empty metadata preserved, got %+v", dev)
	}
	if dev.StartedAt != earlier || dev.LastSeen != later {
		t.Fatalf("expected started_at=%s last_seen=%s, got started_at=%s last_seen=%s", earlier, later, dev.StartedAt, dev.LastSeen)
	}
	if dev.Confidence != 88 {
		t.Fatalf("expected max confidence 88, got %d", dev.Confidence)
	}

	// 2. POST /api/v1/open/router-status/batch 验证批量查询同时合并普通双栈与高风险双栈
	batchReq := httptest.NewRequest(http.MethodPost, "/api/v1/open/router-status/batch", strings.NewReader(`{"account_ids":["402700240073","402700249999"],"include_history":false}`))
	batchReq.Header.Set("Authorization", "Bearer "+openToken)
	batchRec := httptest.NewRecorder()
	s.serveAPI(batchRec, batchReq)
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch dual-stack got %d: %s", batchRec.Code, batchRec.Body.String())
	}
	var batchResp OpenBatchRouterStatusResponse
	if err := json.Unmarshal(batchRec.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if len(batchResp.Accounts) != 2 {
		t.Fatalf("expected 2 account responses, got %d", len(batchResp.Accounts))
	}
	if batchResp.Accounts[0].OnlineDeviceCount != 1 || len(batchResp.Accounts[0].OnlineDevices) != 1 || !strings.Contains(batchResp.Accounts[0].Summary, "1 台设备") {
		t.Fatalf("unexpected batch phone account: %+v", batchResp.Accounts[0])
	}
	riskAcct := batchResp.Accounts[1]
	if riskAcct.OnlineDeviceCount != 1 || len(riskAcct.OnlineDevices) != 1 || !strings.Contains(riskAcct.Summary, "1 台设备") {
		t.Fatalf("expected 1 merged risk device, got %+v", riskAcct)
	}
	if !riskAcct.UsingRouter || !riskAcct.UsingSharedProxy || riskAcct.RouterVerdict != openVerdictConfirmed || riskAcct.SharedProxyVerdict != openVerdictConfirmed {
		t.Fatalf("expected highest verdicts preserved after merge, got %+v", riskAcct)
	}
	riskDev := riskAcct.OnlineDevices[0]
	if riskDev.IP != "10.202.66.10" || riskDev.IPFamily != "ipv4" || riskDev.IPv4 != "10.202.66.10" || riskDev.IPv6 != "240c:c901:2:ce32:aa:bb:cc:dd" || len(riskDev.IPs) != 2 {
		t.Fatalf("unexpected merged risk device IPs: %+v", riskDev)
	}
	if riskDev.Confidence != 94 || riskDev.Brand != "TP-Link" || riskDev.Model != "TL-XDR5430" || riskDev.VLAN != "3399" || riskDev.NASIP != "10.0.0.9" || riskDev.MAC != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected merged risk device metadata: %+v", riskDev)
	}
	if len(riskDev.EvidenceSummary) != 2 {
		t.Fatalf("expected 2 deduped evidence items, got %+v", riskDev.EvidenceSummary)
	}

	// 3. MCP check_account_router_status 同样返回合并后的物理设备数
	mcpReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"check_account_router_status","arguments":{"account_id":"402700240073","include_history":false}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpRec := httptest.NewRecorder()
	s.serveAPI(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp check_account_router_status got %d: %s", mcpRec.Code, mcpRec.Body.String())
	}
	var mcpPayload struct {
		Result struct {
			IsError           bool                            `json:"isError"`
			StructuredContent OpenAccountRouterStatusResponse `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &mcpPayload); err != nil {
		t.Fatal(err)
	}
	if mcpPayload.Result.IsError || mcpPayload.Result.StructuredContent.OnlineDeviceCount != 1 || len(mcpPayload.Result.StructuredContent.OnlineDevices) != 1 {
		t.Fatalf("expected MCP account query to return 1 merged device, got %+v", mcpPayload.Result)
	}
}

func TestOpenAPIRoutersListAndMCPDualStackDedup(t *testing.T) {
	s, openToken, mcpToken := newTestOpenAPIServer(t)
	reader := s.reader.(*fakeOpenAPIReader)

	earlier := "2026-12-17T08:00:00Z"
	mid := "2026-12-17T08:15:00Z"
	later := "2026-12-17T08:30:00Z"

	// 清空默认夹具，仅保留同一台双栈物理路由器（在线 IPv6 + 在线 IPv4 + 历史不同 IP 的 router_assessment）
	reader.onlineIPs = []store.OnlineIPItem{
		{
			IP:              "240c:c901:2:ce32:aa:bb:cc:11",
			IPFamily:        "ipv6",
			AccountID:       "20260001",
			CampusID:        "ncu-main",
			EndpointID:      "mac:aa:bb:cc:dd:ee:ff",
			MAC:             "",
			VLAN:            "",
			DeviceType:      "unknown",
			ConfidenceScore: 0.72,
			RiskStatus:      "suspected",
			SharedOutcome:   "candidate",
			RiskReason:      "共享特征：并发多端特征",
			StartedAt:       earlier,
			LastSeen:        earlier,
		},
		{
			IP:              "10.133.9.10",
			IPFamily:        "ipv4",
			AccountID:       "20260001",
			CampusID:        "ncu-main",
			EndpointID:      "mac:aa:bb:cc:dd:ee:ff",
			MAC:             "AA-BB-CC-DD-EE-FF",
			VLAN:            "3010",
			NASIP:           "10.0.0.1",
			DeviceType:      "router",
			Brand:           "TP-Link",
			Model:           "TL-XDR5430",
			ConfidenceScore: 0.92,
			IsRouter:        true,
			RouterStatus:    "confirmed",
			RouterBrand:     "TP-Link",
			RouterModel:     "TL-XDR5430",
			RiskStatus:      "confirmed",
			SharedOutcome:   "confirmed",
			RiskReason:      "命中路由器协议指纹",
			StartedAt:       mid,
			LastSeen:        mid,
		},
	}
	reader.assessments = []evidence.RouterAssessment{
		{
			AssessmentID:    "ra-dual-stack-hist",
			EndpointID:      "mac:aa:bb:cc:dd:ee:ff",
			IP:              "10.133.9.99",
			MAC:             "aa:bb:cc:dd:ee:ff",
			Status:          "confirmed",
			ConfirmedRouter: true,
			Brand:           "TP-Link",
			Model:           "TL-XDR5430",
			Confidence:      95,
			AuthBindings:    []evidence.RouterAuthBinding{{AccountID: "old_account"}},
			VLANs:           []string{"3010"},
			Evidence:        []evidence.RouterEvidence{{Explanation: "历史 OUI 与管理口指纹"}},
			FirstSeen:       earlier,
			LastSeen:        later,
		},
	}

	// 1. GET /api/v1/open/routers?online_only=true：双栈在线路由器合并为 1 条
	reqOnline := httptest.NewRequest(http.MethodGet, "/api/v1/open/routers?online_only=true", nil)
	reqOnline.Header.Set("Authorization", "Bearer "+openToken)
	recOnline := httptest.NewRecorder()
	s.serveAPI(recOnline, reqOnline)
	if recOnline.Code != http.StatusOK {
		t.Fatalf("routers online_only=true got %d: %s", recOnline.Code, recOnline.Body.String())
	}
	var onlineResp OpenRouterListResponse
	if err := json.Unmarshal(recOnline.Body.Bytes(), &onlineResp); err != nil {
		t.Fatal(err)
	}
	if len(onlineResp.Items) != 1 || onlineResp.Page.Total != 1 {
		t.Fatalf("expected 1 merged router item, got len=%d page=%+v", len(onlineResp.Items), onlineResp.Page)
	}
	if onlineResp.Counts.Total != 1 || onlineResp.Counts.Online != 1 || onlineResp.Counts.RouterConfirmed != 1 || onlineResp.Counts.SharedConfirmed != 1 {
		t.Fatalf("unexpected online counts: %+v", onlineResp.Counts)
	}
	item := onlineResp.Items[0]
	if !item.Online || item.IP != "10.133.9.10" || item.IPFamily != "ipv4" || item.IPv4 != "10.133.9.10" || item.IPv6 != "240c:c901:2:ce32:aa:bb:cc:11" {
		t.Fatalf("unexpected online merged item IPs: %+v", item)
	}
	if len(item.IPs) != 2 || item.IPs[0] != "10.133.9.10" || item.IPs[1] != "240c:c901:2:ce32:aa:bb:cc:11" {
		t.Fatalf("unexpected online merged ips slice: %+v", item.IPs)
	}
	if item.RouterVerdict != openVerdictConfirmed || item.SharedProxyVerdict != openVerdictConfirmed || item.Confidence != 92 || len(item.EvidenceSummary) != 2 {
		t.Fatalf("unexpected online merged item verdicts/evidence: %+v", item)
	}

	// 2. GET /api/v1/open/routers?online_only=false：与历史评估按物理终端合并去重，仍为 1 条
	reqAll := httptest.NewRequest(http.MethodGet, "/api/v1/open/routers?online_only=false", nil)
	reqAll.Header.Set("Authorization", "Bearer "+openToken)
	recAll := httptest.NewRecorder()
	s.serveAPI(recAll, reqAll)
	if recAll.Code != http.StatusOK {
		t.Fatalf("routers online_only=false got %d: %s", recAll.Code, recAll.Body.String())
	}
	var allResp OpenRouterListResponse
	if err := json.Unmarshal(recAll.Body.Bytes(), &allResp); err != nil {
		t.Fatal(err)
	}
	if len(allResp.Items) != 1 || allResp.Page.Total != 1 {
		t.Fatalf("expected 1 deduped item with online_only=false, got len=%d page=%+v items=%+v", len(allResp.Items), allResp.Page, allResp.Items)
	}
	if allResp.Counts.Total != 1 || allResp.Counts.Online != 1 || allResp.Counts.RouterConfirmed != 1 || allResp.Counts.SharedConfirmed != 1 {
		t.Fatalf("unexpected counts with online_only=false: %+v", allResp.Counts)
	}
	merged := allResp.Items[0]
	if !merged.Online || merged.AccountID != "20260001" || merged.IP != "10.133.9.10" || merged.IPFamily != "ipv4" {
		t.Fatalf("expected online fields preserved after merging history, got %+v", merged)
	}
	if merged.IPv4 != "10.133.9.10" || merged.IPv6 != "240c:c901:2:ce32:aa:bb:cc:11" || len(merged.IPs) != 3 {
		t.Fatalf("expected ipv4/ipv6/ips merged and deduped, got ipv4=%q ipv6=%q ips=%+v", merged.IPv4, merged.IPv6, merged.IPs)
	}
	if merged.Confidence != 95 || merged.LastSeen != later || len(merged.EvidenceSummary) != 3 {
		t.Fatalf("expected max confidence/last_seen and merged evidence, got %+v", merged)
	}

	// 3. MCP list_router_devices（online_only=false）同样仅返回 1 条且含 ipv4/ipv6/ips
	mcpReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"list_router_devices","arguments":{"online_only":false,"limit":10}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+mcpToken)
	mcpRec := httptest.NewRecorder()
	s.serveAPI(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp list_router_devices got %d: %s", mcpRec.Code, mcpRec.Body.String())
	}
	var mcpPayload struct {
		Result struct {
			IsError           bool                   `json:"isError"`
			StructuredContent OpenRouterListResponse `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &mcpPayload); err != nil {
		t.Fatal(err)
	}
	sc := mcpPayload.Result.StructuredContent
	if mcpPayload.Result.IsError || len(sc.Items) != 1 || sc.Page.Total != 1 || sc.Counts.Total != 1 || sc.Counts.Online != 1 || sc.Counts.RouterConfirmed != 1 {
		t.Fatalf("unexpected MCP list_router_devices response: %+v", mcpPayload.Result)
	}
	if sc.Items[0].IPv4 != "10.133.9.10" || sc.Items[0].IPv6 != "240c:c901:2:ce32:aa:bb:cc:11" || len(sc.Items[0].IPs) != 3 {
		t.Fatalf("unexpected MCP item dual-stack fields: %+v", sc.Items[0])
	}
}
