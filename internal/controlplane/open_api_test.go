package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-sentinel/internal/evidence"
	"proxy-sentinel/internal/store"
)

type fakeOpenAPIReader struct {
	store.Reader
	onlineIPs   []store.OnlineIPItem
	assessments []evidence.RouterAssessment
}

func (f *fakeOpenAPIReader) ListOnlineIPs(_ context.Context, query store.OnlineIPQuery) (store.OnlineIPListResponse, error) {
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
	out := make([]evidence.RouterAssessment, 0, len(f.assessments))
	for _, a := range f.assessments {
		if query.IP != "" && !strings.EqualFold(a.IP, query.IP) {
			continue
		}
		if query.Keyword != "" {
			kw := strings.ToLower(query.Keyword)
			matched := strings.Contains(strings.ToLower(a.IP+" "+a.MAC+" "+a.Brand+" "+a.Model), kw)
			if !matched {
				for _, b := range a.AuthBindings {
					if strings.Contains(strings.ToLower(b.AccountID), kw) {
						matched = true
						break
					}
				}
			}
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
